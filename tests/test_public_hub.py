"""The public shared capture: features, handles, one reader for several, replay."""

from __future__ import annotations

import subprocess
import sys
import threading
import time
from dataclasses import replace
from typing import Any

import pytest

from bdo_toolkit import BDOEvent, EventFilter, LiveCaptureOptions, ProfileError, hub
from bdo_toolkit import _capture_hub, _item_module, _observation_session
from bdo_toolkit import _tracked_capture as live_module
from bdo_toolkit._capture_runtime import CaptureStats
from bdo_toolkit._captured_packets import CapturedPacket
from bdo_toolkit._hub import FrameHub
from bdo_toolkit._item_module import SharedItemModule
from bdo_toolkit._origin.tracker import DepositOriginTracker
from bdo_toolkit.agris._module import AgrisModule
from bdo_toolkit.raw import RawMessage
from bdo_toolkit.raw._module import RawModule
from bdo_toolkit.xp._module import XPModule

from _support.framing import framing_profile
from test_agris_profiles import LAYOUT as AGRIS
from test_frame_core import frame as raw_frame
from test_hub import (  # noqa: F401  (core: every test runs on both cores)
    FIN, GAME, SYN, HubCapture, Wire, agris, captures, core, drain, feed, make_hub, once, until, xp,
)
from test_item_module import character_load, kinds, receipt, storage
from test_xp import LAYOUT as XP

PORTS = (8884, 8885, 8889)


@pytest.fixture
def profile() -> Any:
    return replace(framing_profile(), xp=XP, agris=AGRIS)


def read(handle: hub.FeatureHandle[Any], count: int) -> list[Any]:
    items = [handle.poll(5) for _ in range(count)]
    assert None not in items
    return items


def rest(handle: hub.FeatureHandle[Any]) -> list[Any]:
    items = []
    while (item := handle.poll(0)) is not None:
        items.append(item)
    return items


def session(wire: Wire) -> list[Any]:
    balances = agris(99960, 99920)
    return [wire.flag(SYN), wire.send(character_load()), wire.send(xp(100)), wire.send(balances[0]),
            wire.send(receipt(7003)), wire.send(storage()), wire.send(xp(140)),
            wire.send(balances[1]), wire.send(receipt(7004))]


# Features and handles ---------------------------------------------------------


@pytest.fixture
def quick_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    """A short origin window, so a held storage event is not waited out."""
    monkeypatch.setattr(DepositOriginTracker, "STALE_SECONDS", 0.2)
    monkeypatch.setattr(_item_module, "_STALE_CHECK_SECONDS", 0.05)


def test_four_features_read_one_capture(captures: list[HubCapture], profile: Any, core: str,
                                        quick_origin: None) -> None:
    shared = hub.CaptureHub(profile=profile)
    raw, xp_handle = shared.raw(), shared.xp()
    assert shared.state == "stopped" and not shared.running
    wire = Wire()
    sent = session(wire)
    with shared:
        assert shared.state == "capturing"
        # Attached while it runs: these start with the next packet.
        balance = shared.agris(expected_maximum_points=100_000)
        items = shared.items()
        for packet in sent:
            captures[0].callback(packet)
        until(lambda: shared.health.packets_processed == len(sent))
        assert sorted(kinds(read(items, 4))) == ["inventory_snapshot", "item_received", "item_received",
                                                 "storage_record"]
        assert items.status.state == "tracking" and items.status.detail.state_reliable
        assert isinstance(items.status.detail, hub.ItemModuleDetail)
        assert {handle.feature for handle in shared.handles} == {"raw", "xp", "agris", "items"}
    assert [row.net_xp for row in rest(xp_handle)] == [0, 40]
    assert [row.remaining_points for row in rest(balance)] == [99960, 99920]
    assert all(isinstance(row, RawMessage) for row in rest(raw))
    assert raw.closed and xp_handle.closed and shared.state == "stopped"
    health = shared.health
    assert isinstance(health, hub.HubHealth) and health.capture_is_clean and health.core == core
    assert shared.error is None and shared.stop_reason == "requested"


def test_a_handle_iterates_until_the_hub_stops(captures: list[HubCapture], profile: Any) -> None:
    shared = hub.CaptureHub(profile=profile)
    items = shared.items(event_filter=EventFilter(event_types={"item_received"}))
    wire = Wire()
    seen: list[Any] = []
    reader = threading.Thread(target=lambda: seen.extend(items))
    with shared:
        reader.start()
        for packet in session(wire):
            captures[0].callback(packet)
        until(lambda: len(seen) == 2)
    reader.join(5)
    assert not reader.is_alive()
    assert [event.item_id for event in seen] == [7003, 7004]


def test_the_same_feature_twice_gives_two_independent_handles(captures: list[HubCapture], profile: Any) -> None:
    shared = hub.CaptureHub(profile=profile)
    first, second = shared.xp(), shared.xp()
    wire = Wire()
    with shared:
        captures[0].callback(wire.flag(SYN))
        captures[0].callback(wire.send(xp(100)))
        assert read(first, 1)[0].current_xp == read(second, 1)[0].current_xp
        first.close()
        captures[0].callback(wire.send(xp(130)))
        assert read(second, 1)[0].net_xp == 30
        assert first.poll(0) is None and first.closed
        assert shared.running and shared.handles == (second,)


def test_raw_with_opcodes_delivers_only_those(captures: list[HubCapture]) -> None:
    shared = hub.CaptureHub()
    chosen, everything = shared.raw(opcodes=[0x1111, 0x2222]), shared.raw()
    wire = Wire()
    with shared:
        captures[0].callback(wire.flag(SYN))
        for opcode in (0x1111, 0x7777, 0x2222, 0x7778, 0x1111):
            captures[0].callback(wire.send(raw_frame(opcode, 20)))
        assert [message.opcode for message in read(chosen, 3)] == [0x1111, 0x2222, 0x1111]
        assert len(read(everything, 5)) == 5
        assert chosen.poll(0) is None
    for bad in ([], [70000], [True], "1111"):
        with pytest.raises((ValueError, TypeError)):
            shared.raw(opcodes=bad)  # type: ignore[arg-type]


@once
def test_a_feature_the_profile_cannot_serve_raises_at_the_call(profile: Any) -> None:
    without = hub.CaptureHub()
    with pytest.raises(ProfileError, match="needs an opcode profile"):
        without.xp()
    with pytest.raises(ProfileError):
        without.items()
    # Agris needs no profile: it discovers.
    assert without.agris(expected_maximum_points=100_000).status.state == "waiting"
    bare = hub.CaptureHub(profile=replace(profile, xp=None, specs={}))
    with pytest.raises(ProfileError, match="no XP layout"):
        bare.xp()
    with pytest.raises(ProfileError, match="no item layout"):
        bare.items()
    assert bare.handles == ()
    with pytest.raises(ProfileError):
        hub.CaptureHub(profile=replace(profile, active=False))
    with pytest.raises(FileNotFoundError):
        hub.CaptureHub(profile="no-such-profile.local")


@once
def test_the_features_take_what_their_sessions_take(captures: list[HubCapture], profile: Any) -> None:
    diagnostics: list[Any] = []
    observations: list[Any] = []
    shared = hub.CaptureHub(profile=profile, live_options=LiveCaptureOptions(packet_queue_size=64),
                            capture_seconds=30.0)
    items = shared.items(event_filter=EventFilter(event_types={"item_received"}),
                         origin_observer=observations.append, on_diagnostic=diagnostics.append,
                         queue_size=8)
    assert items.status.state == "waiting"
    with pytest.raises(ValueError, match="queue_size"):
        shared.xp(queue_size=0)
    with pytest.raises(TypeError):
        shared.xp(shared=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="timeout"):
        items.poll(-1)


# Isolation ----------------------------------------------------------------------


def test_one_feature_failing_leaves_the_others_running(captures: list[HubCapture], profile: Any) -> None:
    def broken(frame: Any) -> None:
        raise ZeroDivisionError("a bug in one feature")

    shared = hub.CaptureHub(profile=profile)
    xp_handle = shared.xp()
    failing = shared.items()
    failing._module.on_frame = broken  # type: ignore[union-attr,method-assign]
    wire = Wire()
    with shared:
        captures[0].callback(wire.flag(SYN))
        captures[0].callback(wire.send(xp(100)))
        captures[0].callback(wire.send(receipt()))
        captures[0].callback(wire.send(xp(130)))
        assert [row.net_xp for row in read(xp_handle, 2)] == [0, 30]
        with pytest.raises(ZeroDivisionError):
            failing.poll(5)
        assert failing.status.state == "failed" and "ZeroDivisionError" in (failing.status.reason or "")
        assert failing.closed and shared.running


def test_a_failed_shared_feature_is_delivered_once_through_the_hub(
    captures: list[HubCapture], profile: Any,
) -> None:
    def broken(frame: Any) -> None:
        raise ZeroDivisionError("a bug in one feature")

    shared = hub.CaptureHub(profile=profile)
    xp_handle, failing = shared.xp(shared=True), shared.items(shared=True)
    wire = Wire()
    with shared:
        captures[0].callback(wire.flag(SYN))
        captures[0].callback(wire.send(receipt(7001)))
        first = shared.poll(5)
        assert first is not None and first[0] is failing and kinds([first[1]]) == ["item_received"]
        failing._module.on_frame = broken  # type: ignore[union-attr,method-assign]
        captures[0].callback(wire.send(xp(100)))
        captures[0].callback(wire.send(receipt(7002)))
        captures[0].callback(wire.send(xp(130)))
        got = [shared.poll(5) for _ in range(3)]
        assert all(entry is not None for entry in got)
        told = [entry[1] for entry in got if entry[0] is failing]  # type: ignore[index]
        assert len(told) == 1 and isinstance(told[0], hub.ModuleInterrupted)
        assert told[0].cause == "failed" and told[0].module == "items"
        assert "ZeroDivisionError: a bug in one feature" in told[0].reason
        assert [entry[1].net_xp for entry in got if entry[0] is xp_handle] == [0, 30]  # type: ignore[index]
        # Once, and the others go on.
        captures[0].callback(wire.send(xp(150)))
        after = shared.poll(5)
        assert after is not None and after[0] is xp_handle and after[1].net_xp == 50
        assert shared.poll(0.05) is None and failing.status.state == "failed" and shared.running
    assert shared.poll(0) is None and shared.error is None


def test_closing_a_handle_leaves_the_others_running(captures: list[HubCapture], profile: Any) -> None:
    shared = hub.CaptureHub(profile=profile)
    raw, xp_handle = shared.raw(), shared.xp()
    wire = Wire()
    with shared:
        captures[0].callback(wire.flag(SYN))
        captures[0].callback(wire.send(xp(100)))
        read(raw, 1)
        raw.close()
        raw.close()
        captures[0].callback(wire.send(xp(120)))
        assert [row.net_xp for row in read(xp_handle, 2)] == [0, 20]
        assert raw.poll(0) is None and raw.closed
        until(lambda: shared.health.packets_processed == 3)
    late = shared.handles
    assert late == (xp_handle,)
    with pytest.raises(RuntimeError, match="has stopped"):
        shared.raw()


# One reader for several features --------------------------------------------------


def test_one_thread_reads_shared_features_in_stream_order(captures: list[HubCapture], profile: Any,
                                                          quick_origin: None) -> None:
    shared = hub.CaptureHub(profile=profile)
    xp_handle, items = shared.xp(shared=True), shared.items(shared=True)
    balance = shared.agris(expected_maximum_points=100_000, shared=True)
    own = shared.raw()
    wire = Wire()
    sent = session(wire)
    with shared:
        with pytest.raises(RuntimeError, match="read it with the hub"):
            items.poll(0)
        assert shared.poll(0) is None
        for packet in sent:
            captures[0].callback(packet)
        until(lambda: shared.health.packets_processed == len(sent))
        got = [shared.poll(5) for _ in range(8)]
        assert shared.poll(0.01) is None
    order = [(handle.feature, item.event_type if isinstance(item, BDOEvent) else type(item).__name__)
             for handle, item in got]  # type: ignore[misc]
    # The order in which the features delivered. The storage record comes
    # where the item feature released it, after its origin was decided.
    assert order[:4] == [
        ("items", "inventory_snapshot"), ("xp", "XPReading"), ("agris", "AgrisBalance"),
        ("items", "item_received"),
    ]
    assert [row for row in order if row[0] != "items"] == [
        ("xp", "XPReading"), ("agris", "AgrisBalance"), ("xp", "XPReading"), ("agris", "AgrisBalance")]
    assert [name for feature, name in order if feature == "items"][1:] == [
        "item_received", "storage_record", "item_received"] or [
        name for feature, name in order if feature == "items"][1:] == [
        "item_received", "item_received", "storage_record"]
    assert {id(handle) for handle, _ in got} == {id(xp_handle), id(items), id(balance)}  # type: ignore[misc]
    # The feature read through its own handle is not in the hub's stream.
    assert len(rest(own)) == 8
    assert list(shared) == []


def test_a_flood_on_one_shared_feature_does_not_crowd_out_another(
    captures: list[HubCapture], profile: Any,
) -> None:
    shared = hub.CaptureHub(profile=profile, live_options=LiveCaptureOptions(packet_queue_size=10_000))
    raw, items = shared.raw(queue_size=4, shared=True), shared.items(shared=True)
    wire = Wire()
    with shared:
        captures[0].callback(wire.flag(SYN))
        for _ in range(200):
            captures[0].callback(wire.send(raw_frame(0x7777, 20)))
        captures[0].callback(wire.send(receipt(7003)))
        for _ in range(200):
            captures[0].callback(wire.send(raw_frame(0x7777, 20)))
        captures[0].callback(wire.send(receipt(7004)))
        until(lambda: shared.health.packets_processed == 403)
        got = []
        while (entry := shared.poll(0.2)) is not None:
            got.append(entry)
        # Raw is read on: its own bound was hit, only it was interrupted.
        captures[0].callback(wire.send(raw_frame(0x7777, 20)))
        resumed = [shared.poll(5), shared.poll(5)]
    events = [item for handle, item in got if handle is items]
    assert [event.item_id for event in events] == [7003, 7004]
    raws = [item for handle, item in got if handle is raw]
    assert sum(isinstance(item, RawMessage) for item in raws) == 4
    interrupted = [item for item in raws if isinstance(item, hub.ModuleInterrupted)]
    assert len(interrupted) == 1 and interrupted[0].cause == "reader_overflow"
    assert isinstance(resumed[0][1], hub.ModuleResumed) and resumed[0][1].withheld > 300  # type: ignore[index]
    assert isinstance(resumed[1][1], RawMessage)  # type: ignore[index]


def test_the_hub_iterates_shared_features_from_another_thread(captures: list[HubCapture], profile: Any,
                                                              quick_origin: None) -> None:
    shared = hub.CaptureHub(profile=profile)
    shared.xp(shared=True)
    shared.items(shared=True)
    seen: list[Any] = []
    reader = threading.Thread(target=lambda: seen.extend(shared))
    wire = Wire()
    with shared:
        reader.start()
        for packet in session(wire):
            captures[0].callback(packet)
        until(lambda: len(seen) == 6)
    reader.join(5)
    assert not reader.is_alive()
    assert sorted(handle.feature for handle, _ in seen) == ["items"] * 4 + ["xp"] * 2
    assert [item.net_xp for handle, item in seen if handle.feature == "xp"] == [0, 40]


# Replay -------------------------------------------------------------------------


def test_replay_gives_each_feature_what_its_module_gets_alone(
    captures: list[HubCapture], tmp_path: Any, profile: Any,
) -> None:
    saved = tmp_path / "shared.pcap"
    recorder = hub.CaptureHub(save_pcap=saved)
    wire = Wire()
    wire.at = 1_000_000.0
    sent = session(wire)
    wire.lose()
    sent += [wire.send(xp(300)), wire.send(receipt(7005))]
    wire.wait(2.0)
    sent += [wire.send(raw_frame(0x7777, 20)), wire.send(receipt(7006)), wire.flag(FIN)]
    wire.positions[GAME] = 90_000
    sent += [wire.flag(SYN), wire.send(character_load()), wire.send(xp(5)), wire.send(receipt(7007))]
    with recorder:
        for packet in sent:
            captures[0].callback(packet)
        until(lambda: recorder.health.packets_processed == len(sent))

    features = {"raw": {}, "xp": {}, "agris": {"expected_maximum_points": 100_000}, "items": {}}
    together = list(hub.replay(saved, profile=profile, features=features, ports=PORTS))  # type: ignore[arg-type]

    makers = {
        "raw": lambda: RawModule(),
        "xp": lambda: XPModule(profile.xp),
        "agris": lambda: AgrisModule(expected_maximum_points=100_000, layout=profile.agris),
        "items": lambda: SharedItemModule(profile),
    }
    from bdo_toolkit._frame_sources import iter_capture_file
    for name, make in makers.items():
        frames, module = FrameHub(PORTS, isolate=True), make()
        frames.attach(module)
        for _ in iter_capture_file(saved, frames):
            frames.tick()
        alone = [repr(item) for item in drain(module)]
        assert [repr(item) for feature, item in together if feature == name] == alone, name
        assert alone
        only = list(hub.replay(saved, profile=profile, features={name: features[name]}, ports=PORTS))  # type: ignore[dict-item]
        assert [repr(item) for _, item in only] == alone
    assert any(isinstance(item, hub.ModuleInterrupted) for _, item in together)
    assert any(isinstance(item, hub.ModuleResumed) for _, item in together)
    # In stream order across features: the first XP reading comes after the
    # character load and before the first receipt.
    named = [(feature, getattr(item, "event_type", type(item).__name__)) for feature, item in together
             if feature != "raw"]
    assert named[:4] == [("items", "inventory_snapshot"), ("xp", "XPReading"), ("agris", "AgrisBalance"),
                         ("items", "item_received")]


@once
def test_replay_checks_its_arguments(tmp_path: Any, profile: Any) -> None:
    with pytest.raises(ValueError, match="unknown feature"):
        hub.replay(tmp_path / "x.pcap", features=["loot"])  # type: ignore[list-item]
    with pytest.raises(TypeError, match="expected_maximum_points"):
        hub.replay(tmp_path / "x.pcap", profile=profile)
    with pytest.raises(TypeError, match="no argument 'colour'"):
        hub.replay(tmp_path / "x.pcap", features={"raw": {"colour": 1}})
    with pytest.raises(ProfileError):
        hub.replay(tmp_path / "x.pcap", features=["xp"])
    with pytest.raises(FileNotFoundError):
        list(hub.replay(tmp_path / "x.pcap", features=["raw"]))


def test_a_failing_feature_ends_alone_in_replay(captures: list[HubCapture], tmp_path: Any, profile: Any) -> None:
    saved = tmp_path / "shared.pcap"
    recorder = hub.CaptureHub(save_pcap=saved)
    wire = Wire()
    sent = session(wire)
    with recorder:
        for packet in sent:
            captures[0].callback(packet)
        until(lambda: recorder.health.packets_processed == len(sent))

    def broken(observation: Any) -> None:
        raise ZeroDivisionError("a bug in the caller's callback")

    replayed = hub.replay(saved, profile=profile, ports=PORTS,
                          features={"xp": {}, "items": {"on_diagnostic": broken, "origin_observer": broken,
                                                        "event_filter": EventFilter(item_ids={1})}})
    got = []
    try:
        for entry in replayed:
            got.append(entry)
    except ZeroDivisionError:
        failed = True
    else:
        failed = False
    assert [item.net_xp for feature, item in got if feature == "xp"] == [0, 40]
    assert failed or all(feature == "xp" for feature, _ in got)


# Imports ------------------------------------------------------------------------


@once
def test_importing_the_hub_loads_no_capture_backend_and_no_solare() -> None:
    code = ("import sys, bdo_toolkit.hub as hub\n"
            "loaded = [name for name in sys.modules if name == 'scapy' or name.startswith('scapy.')"
            " or 'solare' in name]\n"
            "assert not loaded, loaded\n"
            "import bdo_toolkit\n"
            "assert bdo_toolkit.hub is hub and bdo_toolkit.solare.replay_solare\n"
            "from bdo_toolkit import solare\n"
            "assert 'bdo_toolkit.solare' in sys.modules\n")
    subprocess.run([sys.executable, "-c", code], check=True, timeout=120)


@once
def test_the_public_names_are_exported() -> None:
    assert set(hub.__all__) >= {"CaptureHub", "FeatureHandle", "HubHealth", "ItemModuleDetail",
                                "ModuleInterrupted", "ModuleResumed", "ModuleStatus", "replay"}
    for name in hub.__all__:
        assert getattr(hub, name) is not None


# Changing the profile -------------------------------------------------------------


def test_a_profile_change_restarts_the_features_that_read_it(captures: list[HubCapture], profile: Any) -> None:
    shared = hub.CaptureHub(profile=profile)
    raw, xp_handle, items = shared.raw(), shared.xp(), shared.items()
    balance = shared.agris(expected_maximum_points=100_000)
    wire = Wire()
    sent = session(wire)
    with shared:
        for packet in sent:
            captures[0].callback(packet)
        until(lambda: shared.health.packets_processed == len(sent))
        assert [row.net_xp for row in rest(xp_handle)] == [0, 40]
        assert len(rest(balance)) == 2 and len(rest(raw)) == 8

        shared.set_profile(replace(profile))
        assert shared.profile is not profile

        # What the item feature still held is released before the break.
        held = rest(items)
        assert sorted(kinds(held[:-1])) == ["inventory_snapshot", "item_received", "item_received",
                                            "storage_record"]
        for handle, notice in ((xp_handle, read(xp_handle, 1)[0]), (items, held[-1]),
                               (balance, read(balance, 1)[0])):
            assert isinstance(notice, hub.ModuleInterrupted) and notice.cause == "profile_changed"
            assert notice.module == handle.feature
            assert handle.status.state == "interrupted" and handle.poll(0) is None
        assert held[-1].previous.events == 4 and items.status.previous == held[-1].previous
        assert not items.status.detail.state_reliable
        assert raw.poll(0) is None and raw.status.state == "tracking"

        more = [wire.send(xp(500)), wire.send(agris(99000)[0]), wire.send(receipt(7009)), wire.send(xp(530))]
        for packet in more:
            captures[0].callback(packet)
        resumed, first, second = read(xp_handle, 3)
        assert isinstance(resumed, hub.ModuleResumed) and resumed.cause == "profile_changed"
        assert not resumed.connection_changed
        # Nothing learned under the old profile is carried over: a new baseline.
        assert (first.net_xp, first.delta_xp, second.net_xp) == (0, None, 30)
        assert kinds(read(items, 2)) == ["ModuleResumed", "item_received"]
        assert items.status.detail.events == 1
        assert [type(item).__name__ for item in read(balance, 2)] == ["ModuleResumed", "AgrisBalance"]
        assert len(read(raw, 4)) == 4
        assert shared.health.packets_processed == len(sent) + len(more)
        assert len(shared.handles) == 4


def test_a_profile_that_drops_a_layout_leaves_the_feature_waiting(captures: list[HubCapture], profile: Any) -> None:
    shared = hub.CaptureHub(profile=profile)
    xp_handle, items = shared.xp(), shared.items(shared=True)
    balance = shared.agris(expected_maximum_points=100_000)
    wire = Wire()
    with shared:
        captures[0].callback(wire.flag(SYN))
        captures[0].callback(wire.send(xp(100)))
        assert read(xp_handle, 1)[0].net_xp == 0

        shared.set_profile(replace(profile, xp=None, agris=None))
        assert isinstance(read(xp_handle, 1)[0], hub.ModuleInterrupted)
        status = xp_handle.status
        assert status.state == "waiting" and "no XP layout" in (status.reason or "")
        assert status.previous.reading.current_xp == 100
        # Agris was attached on a layout: it waits, it does not fall back to discovery.
        assert isinstance(read(balance, 1)[0], hub.ModuleInterrupted)
        assert balance.status.state == "waiting" and "Agris" in (balance.status.reason or "")
        captures[0].callback(wire.send(xp(130)))
        captures[0].callback(wire.send(receipt(7003)))
        entry = shared.poll(5)
        assert entry is not None and entry[0] is items and isinstance(entry[1], hub.ModuleInterrupted)
        assert kinds([shared.poll(5)[1], shared.poll(5)[1]]) == ["ModuleResumed", "item_received"]  # type: ignore[index]
        assert xp_handle.poll(0.05) is None

        # Still not served: no second notice, the reason is current.
        shared.set_profile(replace(profile, xp=None))
        assert xp_handle.poll(0.05) is None and xp_handle.status.state == "waiting"
        assert isinstance(shared.poll(5)[1], hub.ModuleInterrupted)  # type: ignore[index]
        assert [type(item).__name__ for item in read(balance, 0)] == []
        captures[0].callback(wire.send(agris(99000)[0]))
        assert [type(item).__name__ for item in read(balance, 2)] == ["ModuleResumed", "AgrisBalance"]

        # A later profile serves it again.
        shared.set_profile(profile)
        assert xp_handle.status.state == "interrupted"
        captures[0].callback(wire.send(xp(160)))
        resumed, reading = read(xp_handle, 2)
        assert isinstance(resumed, hub.ModuleResumed) and reading.net_xp == 0 and reading.current_xp == 160
        assert isinstance(read(balance, 1)[0], hub.ModuleInterrupted)
        xp_handle.close()
        shared.set_profile(replace(profile))
        assert xp_handle.closed and xp_handle.poll(0) is None


def test_agris_in_discovery_is_not_restarted_by_a_profile_change(captures: list[HubCapture], profile: Any) -> None:
    shared = hub.CaptureHub(profile=replace(profile, agris=None))
    balance, raw = shared.agris(expected_maximum_points=100_000), shared.raw(opcodes=[0x7777])
    with shared:
        shared.set_profile(profile)
        shared.set_profile(replace(profile, xp=None))
        assert balance.poll(0.05) is None and raw.poll(0) is None
        assert balance.status.state == "waiting" and balance.status.reason is None


def test_an_invalid_profile_changes_nothing(captures: list[HubCapture], profile: Any, tmp_path: Any) -> None:
    shared = hub.CaptureHub(profile=profile)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        captures[0].callback(wire.flag(SYN))
        captures[0].callback(wire.send(xp(100)))
        read(xp_handle, 1)
        broken = tmp_path / "broken.local"
        broken.write_text("{ not a profile", encoding="utf-8")
        for bad, error in ((replace(profile, active=False), ProfileError), (broken, ProfileError),
                           (tmp_path / "missing.local", FileNotFoundError), (None, TypeError), (7, TypeError)):
            with pytest.raises(error):
                shared.set_profile(bad)  # type: ignore[arg-type]
        assert shared.profile is profile
        captures[0].callback(wire.send(xp(125)))
        assert read(xp_handle, 1)[0].net_xp == 25
        assert xp_handle.status.state == "tracking"


def test_a_profile_change_from_another_thread_loses_no_packet(captures: list[HubCapture], profile: Any) -> None:
    shared = hub.CaptureHub(profile=profile, live_options=LiveCaptureOptions(packet_queue_size=100_000))
    raw, xp_handle = shared.raw(queue_size=100_000), shared.xp(queue_size=100_000)
    wire = Wire()
    count = 3000
    packets = [wire.flag(SYN)] + [wire.send(xp(100 + step // 5)) for step in range(count)]
    swaps = 0

    def swapping() -> None:
        nonlocal swaps
        while not done.is_set():
            shared.set_profile(replace(profile))
            swaps += 1
            done.wait(0.003)

    done = threading.Event()
    with shared:
        swapper = threading.Thread(target=swapping)
        swapper.start()
        for number, packet in enumerate(packets):
            captures[0].callback(packet)
            if number % 200 == 0:
                done.wait(0.005)
        until(lambda: shared.health.packets_processed == len(packets), seconds=30)
        done.set()
        swapper.join(10)
        assert not swapper.is_alive() and swaps > 3
        # Every message was framed and reached Raw, whatever was swapped meanwhile.
        messages = rest(raw)
        assert len(messages) == count and all(isinstance(message, RawMessage) for message in messages)
        assert shared.health.capture_is_clean and shared.health.messages_observed == count
        got = rest(xp_handle)
        readings = [item for item in got if not isinstance(item, (hub.ModuleInterrupted, hub.ModuleResumed))]
        notices = [type(item).__name__ for item in got if isinstance(item, (hub.ModuleInterrupted, hub.ModuleResumed))]
        # Interrupted and resumed alternate; no reading crosses a swap.
        assert notices[::2] == ["ModuleInterrupted"] * len(notices[::2])
        assert notices[1::2] == ["ModuleResumed"] * len(notices[1::2])
        assert readings and all(reading.net_xp >= 0 for reading in readings)
        assert xp_handle.status.state in ("tracking", "interrupted")


def test_a_profile_set_before_start_is_the_one_used(captures: list[HubCapture], profile: Any) -> None:
    shared = hub.CaptureHub()
    shared.set_profile(profile)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        captures[0].callback(wire.flag(SYN))
        captures[0].callback(wire.send(xp(100)))
        assert read(xp_handle, 1)[0].current_xp == 100
    shared.set_profile(replace(profile))
    assert xp_handle.closed


# Reopening the capture ------------------------------------------------------------


class Reopenable(HubCapture):
    """A fake capture whose start can be made to fail."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.prepared = False
        self.started_at: float | None = None

    def prepare_reopen(self) -> None:
        self.prepared = True

    def start(self) -> None:
        self.started_at = time.monotonic()
        if self.failures:
            raise self.failures.pop(0)
        super().start()

    failures: list[BaseException] = []


class Captures(list):  # type: ignore[type-arg]
    """The captures made so far, and the errors the next starts will raise."""

    def __init__(self) -> None:
        super().__init__()
        self.failures: list[BaseException] = []
        self.stats: CaptureStats | None = None


@pytest.fixture
def reopened(monkeypatch: pytest.MonkeyPatch) -> Captures:
    made = Captures()

    def factory(**options: Any) -> Reopenable:
        made.append(Reopenable(**options))
        made[-1].failures = made.failures
        if made.stats is not None:
            made[-1].stats = made.stats
        return made[-1]  # type: ignore[no-any-return]

    monkeypatch.setattr(live_module, "LivePacketCapture", factory)
    monkeypatch.setattr(_capture_hub, "REOPEN_WAIT_SECONDS", (0.05, 0.1, 0.15, 0.2, 0.25))
    monkeypatch.setattr(_observation_session, "_STATS_SECONDS", 0.05)
    return made


def test_a_lost_capture_is_opened_again_and_every_feature_is_told(reopened: Captures, profile: Any) -> None:
    shared = hub.CaptureHub(profile=profile)
    raw, xp_handle, items = shared.raw(), shared.xp(), shared.items()
    balance = shared.agris(expected_maximum_points=100_000, shared=True)
    wire = Wire()
    sent = session(wire)
    with shared:
        first = reopened[0]
        for packet in sent:
            first.callback(packet)
        until(lambda: shared.health.packets_processed == len(sent))
        epoch = rest(raw)[-1].connection_epoch
        assert [row.net_xp for row in rest(xp_handle)] == [0, 40]
        assert shared.state == "capturing" and shared.capture_error is None
        assert shared.health.capture_restarts == 0

        # Two packets are accepted, then the adapter goes away.
        first.callback(wire.send(xp(170)))
        first.callback(wire.send(receipt(7005)))
        reopened.failures.append(OSError("no such adapter"))
        first.running = False
        until(lambda: shared.state == "reopening")
        assert first.stop_calls == 1 and not first.prepared
        assert "stopped unexpectedly" in str(shared.capture_error) or "no such adapter" in str(shared.capture_error)
        assert shared.running and shared.error is None

        # What was captured before is delivered, then the one notice.
        tail = rest(xp_handle)
        assert tail[0].net_xp == 70 and isinstance(tail[1], hub.ModuleInterrupted) and len(tail) == 2
        assert tail[1].cause == "capture_restarted" and "opened again" in tail[1].reason
        for handle in (raw, items):
            notices = [item for item in rest(handle) if isinstance(item, hub.ModuleInterrupted)]
            assert [notice.cause for notice in notices] == ["capture_restarted"], handle.feature
        told = [shared.poll(5) for _ in range(3)]
        assert all(entry is not None and entry[0] is balance for entry in told)
        assert [type(entry[1]).__name__ for entry in told] == [  # type: ignore[index]
            "AgrisBalance", "AgrisBalance", "ModuleInterrupted"]
        assert told[2][1].cause == "capture_restarted"  # type: ignore[index]

        until(lambda: shared.state == "capturing")
        assert len(reopened) == 3 and reopened[1].prepared and reopened[2].prepared
        second = reopened[2]
        assert shared.capture_error is None and shared.health.capture_restarts == 1
        assert not shared.health.capture_is_clean

        # The game connection goes on mid-stream: it is a new connection here.
        more = [wire.send(xp(200)), wire.send(receipt(7006)), wire.send(xp(230)),
                wire.send(agris(98000)[0])]
        for packet in more:
            second.callback(packet)
        resumed, start, later = read(xp_handle, 3)
        assert isinstance(resumed, hub.ModuleResumed) and resumed.cause == "capture_restarted"
        assert resumed.connection_changed
        assert (start.net_xp, start.delta_xp, later.net_xp) == (0, None, 30)
        assert kinds(read(items, 2)) == ["ModuleResumed", "item_received"]
        messages = read(raw, 5)
        assert isinstance(messages[0], hub.ModuleResumed)
        assert {message.connection_epoch for message in messages[1:]} == {epoch + 1}
        assert [type(entry[1]).__name__ for entry in (shared.poll(5), shared.poll(5))] == [  # type: ignore[index]
            "ModuleResumed", "AgrisBalance"]
        assert shared.health.messages_observed == 8 + 2 + 4
        assert shared.health.packets_processed == len(sent) + 2 + len(more)
    assert shared.state == "stopped" and second.stop_calls == 1 and shared.error is None


def test_attempts_are_spaced_and_go_on_until_one_works(reopened: Captures, profile: Any) -> None:
    shared = hub.CaptureHub(profile=profile)
    xp_handle = shared.xp()
    with shared:
        reopened.failures.extend(OSError(f"attempt {number}") for number in range(6))
        reopened[0].running = False
        until(lambda: shared.state == "reopening")
        lost = time.monotonic()
        until(lambda: len(reopened) >= 3)
        assert "attempt" in str(shared.capture_error)
        until(lambda: shared.state == "capturing", seconds=10)
        assert len(reopened) == 8 and shared.health.capture_restarts == 1
        starts = [capture.started_at - lost for capture in reopened[1:]]  # type: ignore[operator]
        waits = [later - earlier for earlier, later in zip([0.0, *starts], starts)]
        # 0.05, 0.1, 0.15, 0.2, then 0.25 for every further attempt.
        for wait, least in zip(waits, (0.05, 0.1, 0.15, 0.2, 0.25, 0.25, 0.25)):
            assert least - 0.03 <= wait < least + 0.6, waits
        # One loss, one notice, however many attempts.
        assert [type(item).__name__ for item in rest(xp_handle)] == ["ModuleInterrupted"]
        # A second loss is a second restart.
        reopened[-1].error = RuntimeError("the driver was restarted")
        until(lambda: shared.health.capture_restarts == 2, seconds=10)
        assert shared.state == "capturing" and rest(xp_handle) == []


def test_stop_during_the_wait_returns_promptly(reopened: Captures, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_capture_hub, "REOPEN_WAIT_SECONDS", (30.0, 30.0))
    shared = hub.CaptureHub()
    raw = shared.raw()
    shared.start()
    reopened[0].running = False
    until(lambda: shared.state == "reopening")
    began = time.monotonic()
    shared.stop()
    assert time.monotonic() - began < 2.0
    assert shared.state == "stopped" and shared.error is None and len(reopened) == 1
    assert [type(item).__name__ for item in rest(raw)] == ["ModuleInterrupted"]
    assert raw.closed


def test_a_failed_first_start_still_raises(reopened: Captures) -> None:
    reopened.failures.append(PermissionError("Npcap is not installed"))
    shared = hub.CaptureHub()
    raw = shared.raw()
    with pytest.raises(PermissionError, match="Npcap"):
        shared.start()
    assert len(reopened) == 1 and shared.state == "stopped"
    assert isinstance(shared.error, PermissionError)
    with pytest.raises(PermissionError):
        raw.poll(1)


@pytest.mark.parametrize("failure", ["error", "stopped"])
def test_without_reopen_a_backend_failure_reaches_every_handle_and_ends_the_hub(
    reopened: Captures, profile: Any, failure: str,
) -> None:
    shared = hub.CaptureHub(profile=profile, reopen=False)
    raw, mixed = shared.raw(), shared.xp(shared=True)
    shared.start()
    if failure == "error":
        reopened[0].error = OSError("the adapter went away")
        kind, text = OSError, "went away"
    else:
        reopened[0].running = False
        kind, text = Exception, "stopped unexpectedly"
    with pytest.raises(kind, match=text):
        raw.poll(5)
    with pytest.raises(kind, match=text):
        shared.poll(5)
    assert shared.error is not None and shared.state == "stopped"
    with pytest.raises(kind, match=text):
        shared.stop()
    assert mixed.closed
    assert len(reopened) == 1 and shared.health.capture_restarts == 0
    with pytest.raises(TypeError):
        hub.CaptureHub(reopen=1)  # type: ignore[arg-type]


def test_counters_that_stop_answering_reopen_the_capture(
    reopened: Captures, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_observation_session, "_STATS_SECONDS", 0.02)
    shared = hub.CaptureHub()
    with shared:
        first = reopened[0]
        until(lambda: shared.health.pcap_received == 0)
        time.sleep(0.2)
        assert shared.state == "capturing" and len(reopened) == 1
        # Still "running", but the driver no longer answers.
        first.stats = CaptureStats(received=None, dropped=None, interface_dropped=None)
        until(lambda: shared.health.capture_restarts == 1)
        assert first.stop_calls == 1 and shared.state == "capturing"
    # A capture whose counters were never readable is not judged by them.
    never = hub.CaptureHub()
    made = len(reopened)
    reopened.stats = CaptureStats()
    with never:
        time.sleep(0.3)
        assert never.state == "capturing" and len(reopened) == made + 1


def test_the_capture_file_goes_on_after_a_reopen_until_the_link_type_changes(
    reopened: Captures, tmp_path: Any, profile: Any,
) -> None:
    saved = tmp_path / "long.pcap"
    shared = hub.CaptureHub(profile=profile, save_pcap=saved)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        for packet in (wire.flag(SYN), wire.send(xp(100))):
            reopened[0].callback(packet)
        until(lambda: shared.health.packets_processed == 2)
        reopened[0].running = False
        until(lambda: shared.health.capture_restarts == 1)
        reopened[1].callback(wire.send(xp(120)))
        until(lambda: shared.health.packets_processed == 3)
        assert shared.health.saving_stopped is None
        reopened[1].running = False
        until(lambda: shared.health.capture_restarts == 2)
        # The new adapter hands over packets without an Ethernet header.
        for value in (150, 180):
            ethernet = wire.send(xp(value))
            reopened[2].callback(CapturedPacket(101, ethernet.timestamp, ethernet.data[14:]))
        until(lambda: shared.health.packets_processed == 5)
        assert "link types 1 and 101" in (shared.health.saving_stopped or "")
        assert shared.running and shared.state == "capturing"
        got = rest(xp_handle)
        assert [item.current_xp for item in got if hasattr(item, "current_xp")] == [100, 120, 150, 180]
    from bdo_toolkit.raw import replay_raw
    with replay_raw(saved) as replayed:
        assert len(list(replayed)) == 2


def test_features_can_be_attached_and_the_profile_changed_while_reopening(
    reopened: Captures, profile: Any, monkeypatch: pytest.MonkeyPatch,
) -> None:
    shared = hub.CaptureHub(profile=profile)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        reopened.failures.extend(OSError("gone") for _ in range(3))
        reopened[0].running = False
        until(lambda: shared.state == "reopening")
        late = shared.raw()
        shared.set_profile(replace(profile))
        xp_handle.close()
        again = shared.xp()
        until(lambda: shared.state == "capturing", seconds=10)
        reopened[-1].callback(wire.send(xp(100)))
        assert isinstance(read(late, 1)[0], RawMessage)
        assert read(again, 1)[0].net_xp == 0
        assert [type(item).__name__ for item in rest(xp_handle)] == ["ModuleInterrupted"]


def test_a_lost_capture_that_cannot_be_stopped_is_reported_until_it_can(reopened: Captures) -> None:
    def stuck() -> None:
        first.stop_calls += 1
        first.running = False
        if first.stop_calls < 4:
            first.cleanup_incomplete = True
            raise RuntimeError("the capture thread did not end")
        first.stopped, first.cleanup_incomplete = True, False

    shared = hub.CaptureHub()
    shared.start()
    first = reopened[0]
    first.stop = stuck  # type: ignore[method-assign]
    assert not shared.health.cleanup_incomplete
    first.running = False
    until(lambda: shared.health.capture_restarts == 1)
    # The hub goes on with a new capture and says the old one is not released.
    assert shared.state == "capturing" and shared.health.cleanup_incomplete
    assert not shared.health.capture_is_clean and first.stop_calls == 1
    with pytest.raises(RuntimeError, match="did not end"):
        shared.stop()
    # The decode thread tried at its end, and stop() once more.
    assert shared.health.cleanup_incomplete and first.stop_calls == 3 and reopened[1].stopped
    # stop() can be called again, and the flag clears once the capture lets go.
    with pytest.raises(RuntimeError):
        shared.stop()
    assert first.stop_calls == 4 and first.stopped and not shared.health.cleanup_incomplete
