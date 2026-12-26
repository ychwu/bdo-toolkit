"""The item decoder on a shared hub: breaks, recovery and the state flag."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from bdo_toolkit import BDOEvent, EventFilter, replay_pcap
from bdo_toolkit._capture_hub import CaptureHub
from bdo_toolkit._hub import FrameHub, ModuleInterrupted, ModuleResumed
from bdo_toolkit._item_module import SharedItemModule
from bdo_toolkit._protocol import FlowKey
from bdo_toolkit.agris._module import AgrisModule
from bdo_toolkit.raw._module import RawModule
from bdo_toolkit.xp._module import XPModule

from _support.framing import framing_message, framing_profile
from test_agris_profiles import LAYOUT as AGRIS
from test_frame_core import frame as raw_frame
from test_hub import (  # noqa: F401  (core: every test runs on both cores)
    FIN, GAME, OTHER, RST, SYN, HubCapture, Wire, agris, captures, core, drain, feed, make_hub,
    settle_gap, split, until, xp,
)
from test_xp import LAYOUT as XP


def receipt(item: int = 7003) -> bytes:
    message = bytearray(framing_message(0x2222))
    message[12:16] = bytes.fromhex("85fa5745")
    message[32:36] = item.to_bytes(4, "little")
    return bytes(message)


def character_load() -> bytes:
    message = bytearray(framing_message(0x2222))
    message[12:16] = b"\x00" * 4
    return bytes(message)


def storage() -> bytes:
    return framing_message(0x3333)


def kinds(items: list[Any]) -> list[str]:
    return [item.event_type if isinstance(item, BDOEvent) else type(item).__name__ for item in items]


def started(wire: Wire, **options: Any) -> tuple[FrameHub, SharedItemModule]:
    hub, module = make_hub(), SharedItemModule(framing_profile(), **options)
    hub.attach(module)
    assert module.status.state == "waiting"
    feed(hub, wire.flag(SYN), wire.send(character_load()), wire.send(receipt()))
    assert kinds(drain(module)) == ["inventory_snapshot", "item_received"]
    assert module.status.state == "tracking" and module.status.detail.state_reliable
    return hub, module


def test_a_gap_is_reported_and_state_stays_flagged_until_the_next_character_load() -> None:
    wire = Wire()
    hub, module = started(wire)
    wire.lose()
    feed(hub, wire.send(receipt(7004)))
    lost_at = wire.at
    settle_gap(wire, hub)

    interrupted, resumed, behind = drain(module)

    assert isinstance(interrupted, ModuleInterrupted) and isinstance(resumed, ModuleResumed)
    assert (interrupted.module, interrupted.cause) == ("items", "tcp_gap")
    assert interrupted.previous.state_reliable and interrupted.previous.events == 2
    assert not resumed.connection_changed
    # Receipts are events of their own: the one behind the hole still counts.
    assert behind.item_id == 7004
    detail = module.status.detail
    assert not detail.state_reliable and lost_at < detail.unreliable_since <= wire.at
    since = detail.unreliable_since

    feed(hub, wire.send(receipt(7005)))
    assert kinds(drain(module)) == ["item_received"]
    assert module.status.detail.unreliable_since == since

    feed(hub, wire.send(character_load()))
    assert kinds(drain(module)) == ["inventory_snapshot"]
    assert module.status.detail.state_reliable and module.status.detail.unreliable_since is None


def test_a_gap_on_a_connection_without_item_events_is_no_break() -> None:
    wire = Wire()
    hub, module = started(wire)
    feed(hub, wire.flag(SYN, OTHER), wire.send(raw_frame(1, 30), OTHER))
    wire.lose(flow=OTHER)
    feed(hub, wire.send(raw_frame(2, 30), OTHER))
    settle_gap(wire, hub, OTHER)
    assert hub.tcp_gap_resets == 1
    feed(hub, wire.send(receipt()))
    assert kinds(drain(module)) == ["item_received"]
    assert module.status.detail.state_reliable


@pytest.mark.parametrize("ending", [FIN, RST, SYN])
def test_a_reconnect_is_a_break_with_a_changed_connection(ending: int) -> None:
    wire = Wire()
    hub, module = started(wire)
    closing = wire.flag(ending)
    feed(hub, closing)
    if ending != SYN:
        wire.positions[GAME] = 90_000
        feed(hub, wire.flag(SYN))
    assert module.status.state == "interrupted"
    feed(hub, wire.send(receipt()), wire.send(character_load()))
    interrupted, resumed, first, load = drain(module)
    assert interrupted.cause == "connection_closed" and interrupted.observed_at == closing.timestamp
    assert resumed.connection_changed
    assert kinds([first, load]) == ["item_received", "inventory_snapshot"]
    assert module.status.detail.state_reliable


def test_an_eviction_is_a_break_and_the_dropped_connection_gives_nothing_more() -> None:
    wire = Wire()
    hub, module = started(wire)
    wire.lose()
    feed(hub, wire.send(receipt(7004)))
    for port in range(64):
        feed(hub, wire.flag(SYN, FlowKey("192.0.2.1", 8884, "192.0.2.2", 50000 + port)))
    assert hub.evictions == 1
    assert [item.cause for item in drain(module)] == ["flow_evicted"]
    assert not module.status.detail.state_reliable
    wire.positions[GAME] = 70_000
    feed(hub, wire.flag(SYN), wire.send(receipt(7005)))
    resumed, event = drain(module)
    assert resumed.connection_changed and event.item_id == 7005


def test_a_loss_that_names_no_connection_is_a_break_once() -> None:
    wire = Wire()
    hub, module = started(wire)
    idle = SharedItemModule(framing_profile())
    hub.attach(idle)
    for _ in range(3):
        hub.lost_packets("the capture driver dropped 3 packets")
    feed(hub, wire.send(receipt()))
    interrupted, resumed, event = drain(module)
    assert (interrupted.cause, interrupted.reason) == ("packet_loss", "the capture driver dropped 3 packets")
    assert not resumed.connection_changed and event.item_id == 7003
    assert not module.status.detail.state_reliable
    assert kinds(drain(idle)) == ["item_received"]  # Had delivered nothing to interrupt.


def test_a_slow_reader_interrupts_only_its_own_module() -> None:
    wire, hub = Wire(), make_hub()
    slow, fast = SharedItemModule(framing_profile(), queue_size=4), SharedItemModule(framing_profile())
    hub.attach(slow)
    hub.attach(fast)
    feed(hub, wire.flag(SYN), wire.send(character_load()),
         *(wire.send(receipt(7100 + step)) for step in range(9)))

    assert len(drain(fast)) == 10 and fast.status.detail.state_reliable
    assert slow.status.state == "interrupted" and slow.reader.overflows == 1
    events, notices = split(drain(slow))
    assert len(events) == 4 and [item.cause for item in notices] == ["reader_overflow"]
    assert not slow.status.detail.state_reliable

    feed(hub, wire.send(receipt(7200)), wire.send(character_load()))
    resumed, event, load = drain(slow)
    assert isinstance(resumed, ModuleResumed) and not resumed.connection_changed
    assert event.item_id == 7200 and slow.status.detail.state_reliable
    assert len(drain(fast)) == 2


def test_a_held_storage_event_is_released_before_the_break_is_reported() -> None:
    wire = Wire()
    hub, module = started(wire)
    feed(hub, wire.send(storage()))
    assert drain(module) == []  # Waiting for origin evidence.
    wire.lose()
    feed(hub, wire.send(receipt(7004)))
    settle_gap(wire, hub)
    items = drain(module)
    assert kinds(items) == ["storage_record", "ModuleInterrupted", "ModuleResumed", "item_received"]
    assert module._collector.holds_events() is False


def test_held_storage_events_time_out_on_a_live_hub_tick_and_on_packet_time_in_replay() -> None:
    for live in (True, False):
        wire = Wire()
        hub = FrameHub((8884, 8885, 8889), live=live, isolate=True)
        module = SharedItemModule(framing_profile())
        hub.attach(module)
        feed(hub, wire.flag(SYN), wire.send(storage()))
        assert drain(module) == [] and module._collector.holds_events()
        assert (module.next_tick() is not None) == live
        hub.tick(wire.at + 0.1)
        assert drain(module) == []
        hub.tick(wire.at + 3.0)
        assert kinds(drain(module)) == (["storage_record"] if live else [])
        # In replay only the capture's own events move the timers.
        wire.wait(3.0)
        feed(hub, wire.send(receipt()))
        assert kinds(drain(module)) == ["item_received"]
        hub.finish()
        assert kinds(drain(module)) == ([] if live else ["storage_record"])


def test_the_item_module_asks_only_for_the_profile_opcodes() -> None:
    module = SharedItemModule(framing_profile(), event_filter=EventFilter(event_types={"item_received"}))
    assert module.opcodes() == frozenset({0x1111, 0x2222, 0x3333})
    assert module.windows() == {}
    # With origin on it also asks for the messages after a storage message.
    with_origin = SharedItemModule(framing_profile())
    assert with_origin.opcodes() == frozenset({0x1111, 0x2222, 0x3333})
    assert with_origin.windows() == {0x3333: 32}


@pytest.fixture
def combined_profile() -> Any:
    return replace(framing_profile(), xp=XP, agris=AGRIS)


def test_four_modules_on_one_hub_each_get_what_they_get_alone(combined_profile: Any) -> None:
    def traffic(wire: Wire) -> list[Any]:
        balances = agris(99960, 99920, 99900)
        packets = [wire.flag(SYN), wire.send(character_load()), wire.send(xp(100)),
                   wire.send(balances[0]), wire.send(receipt(7003)), wire.send(storage()),
                   wire.send(xp(150)), wire.send(receipt(7004))]
        wire.lose()
        packets += [wire.send(xp(300)), wire.send(receipt(7005)), wire.send(balances[1])]
        wire.wait(2.0)
        packets += [wire.send(raw_frame(0x7777, 20)), wire.send(storage()), wire.send(receipt(7006))]
        packets += [wire.flag(FIN)]
        wire.positions[GAME] = 90_000
        packets += [wire.flag(SYN), wire.send(character_load()), wire.send(xp(5)),
                    wire.send(balances[2]), wire.send(receipt(7007))]
        return packets

    makers = {
        "raw": lambda: RawModule(),
        "xp": lambda: XPModule(combined_profile.xp),
        "agris": lambda: AgrisModule(expected_maximum_points=100000, layout=combined_profile.agris),
        "items": lambda: SharedItemModule(combined_profile),
    }

    def run(names: list[str]) -> dict[str, list[str]]:
        wire = Wire()
        wire.at = 1_000_000.0
        hub = make_hub()
        modules = {name: makers[name]() for name in names}
        for module in modules.values():
            hub.attach(module)
        feed(hub, *traffic(wire))
        hub.finish()
        return {name: [repr(item) for item in drain(module)] for name, module in modules.items()}

    together = run(list(makers))
    for name in makers:
        assert together[name] == run([name])[name], name
    assert sum("item_received" in row for row in together["items"]) == 5
    assert sum("ModuleInterrupted" in row for row in together["items"]) == 2
    assert any("XPReading" in row for row in together["xp"])
    assert any("AgrisBalance" in row for row in together["agris"])


def test_four_modules_share_one_live_capture_and_the_saved_file_replays_the_same(
    captures: list[HubCapture], tmp_path: Any, combined_profile: Any, core: str,
) -> None:
    saved = tmp_path / "shared.pcap"
    hub = CaptureHub(save_pcap=saved)
    modules = {
        "raw": RawModule(),
        "xp": XPModule(combined_profile.xp),
        "agris": AgrisModule(expected_maximum_points=100_000, layout=combined_profile.agris),
        "items": SharedItemModule(combined_profile),
    }
    for module in modules.values():
        hub.attach(module)
    wire = Wire()
    balances = agris(99960, 99920)
    sent = [wire.flag(SYN), wire.send(character_load()), wire.send(xp(100)), wire.send(balances[0]),
            wire.send(receipt(7003)), wire.send(storage()), wire.send(xp(140)),
            wire.send(balances[1]), wire.send(receipt(7004))]
    with hub:
        for item in sent:
            captures[0].callback(item)
        until(lambda: hub.health.packets_processed == len(sent))
        assert modules["items"].status.detail.state_reliable
    live = drain(modules["items"])
    assert kinds(live) == ["inventory_snapshot", "item_received", "item_received", "storage_record"]
    assert [row.net_xp for row in drain(modules["xp"])] == [0, 40]
    assert [row.remaining_points for row in drain(modules["agris"])] == [99960, 99920]
    assert len(drain(modules["raw"])) == 8
    assert hub.health.capture_is_clean and hub.health.core == core

    def fields(event: BDOEvent) -> dict[str, Any]:
        # The file stores microseconds.
        return {name: value for name, value in event.to_dict().items() if name != "timestamp"}

    replayed = list(replay_pcap(saved, opcode_profile=combined_profile, ports=(8884, 8885, 8889)))
    assert sorted(map(repr, map(fields, replayed))) == sorted(map(repr, map(fields, live)))
