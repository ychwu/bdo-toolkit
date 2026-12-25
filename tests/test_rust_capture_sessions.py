"""Live sessions on the compiled capture, driven by a scripted driver."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from dataclasses import replace
from typing import Any

import pytest

from bdo_toolkit import CaptureIntegrityError, LiveCaptureOptions, _capture_hub, _rust_capture, hub
from bdo_toolkit import _tracked_capture as live_module
from bdo_toolkit._captured_packets import CapturedPacket
from bdo_toolkit._hub import ModuleInterrupted, ModuleResumed
from bdo_toolkit._rust_capture import CaptureDriverError
from bdo_toolkit.raw import LiveRawSession, RawMessage
from bdo_toolkit.xp import LiveXPSession

from _support.frame_core import core_available
from _support.framing import framing_profile
from test_agris_profiles import LAYOUT as AGRIS
from test_frame_core import frame as raw_frame
from test_hub import SYN, HubCapture, Wire, until, xp
from test_item_module import character_load, kinds, storage
from test_public_hub import read, rest, session
from test_rust_capture import driver, play, stamped  # noqa: F401  (driver is a fixture)
from test_xp import LAYOUT as XP

pytestmark = pytest.mark.skipif(not core_available(), reason="compiled frame core is not built")


@pytest.fixture
def profile() -> Any:
    return replace(framing_profile(), xp=XP, agris=AGRIS)


def on_the_clock(packets: list[CapturedPacket]) -> list[CapturedPacket]:
    """The packets with the times a driver's microsecond stamp gives them."""
    return [CapturedPacket(item.link_type, stamped(item.timestamp), item.data) for item in packets]


def readings(shared: hub.CaptureHub, handles: dict[str, Any]) -> dict[str, list[Any]]:
    assert shared.state == "stopped"
    return {
        "xp": [(row.current_xp, row.net_xp, row.observed_at) for row in rest(handles["xp"])],
        "agris": [(row.remaining_points, row.observed_at) for row in rest(handles["agris"])],
        "items": sorted(kinds(rest(handles["items"]))),
        "raw": [(row.opcode, row.payload, row.observed_at) for row in rest(handles["raw"])
                if isinstance(row, RawMessage)],
    }


def four_features(profile: Any) -> tuple[hub.CaptureHub, dict[str, Any]]:
    shared = hub.CaptureHub(profile=profile)
    return shared, {"raw": shared.raw(), "xp": shared.xp(),
                    "agris": shared.agris(expected_maximum_points=100_000), "items": shared.items()}


# The public hub ---------------------------------------------------------------


def test_the_hub_reads_the_same_from_either_capture(driver: Any, profile: Any,  # noqa: F811
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    sent = on_the_clock(session(Wire()))

    shared, handles = four_features(profile)
    with shared:
        assert shared.endpoint is not None and shared.endpoint.interface == "scripted0"
        play(driver, *sent)
        until(lambda: shared.health.packets_processed == len(sent))
    compiled = readings(shared, handles)
    health = shared.health
    assert health.capture == "rust" and health.core == "rust" and health.capture_is_clean
    assert health.packets_accepted == len(sent) and health.pcap_received == 0
    assert health.capture_buffer_bytes == 64 * 1024 * 1024
    assert driver.closed == 1 and shared.error is None

    made: list[HubCapture] = []
    monkeypatch.setattr(_rust_capture, "_scripted_driver", None)
    monkeypatch.setattr(live_module, "LivePacketCapture",
                        lambda **options: made.append(HubCapture(**options)) or made[-1])
    shared, handles = four_features(profile)
    with shared:
        for packet in sent:
            made[0].callback(packet)
        until(lambda: shared.health.packets_processed == len(sent))
    assert shared.health.capture == "python"
    assert readings(shared, handles) == compiled
    assert compiled["xp"] and compiled["agris"] and compiled["items"] and compiled["raw"]


def test_a_live_hub_on_the_compiled_capture_loads_no_scapy() -> None:
    code = """
import sys
from bdo_toolkit import _framecore, _rust_capture, hub
from bdo_toolkit._captured_packets import segment_packet

driver = _framecore.ScriptedDriver("scripted0", "192.0.2.2", 101)
_rust_capture._scripted_driver = driver
shared = hub.CaptureHub()
raw = shared.raw()
flow = dict(source_ip="192.0.2.1", source_port=8889, destination_ip="192.0.2.2", destination_port=40000)
with shared:
    driver.packet(1700000000, 0, segment_packet(sequence=999, payload=b"", syn=True, **flow))
    driver.packet(1700000000, 500, segment_packet(sequence=1000, payload=bytes([7, 0, 0, 0x34, 0x12, 1, 2]), **flow))
    message = raw.poll(10)
    assert message is not None and message.opcode == 0x1234, message
    assert shared.health.capture == "rust"
loaded = [name for name in sys.modules if name == "scapy" or name.startswith("scapy.")]
assert not loaded, loaded
"""
    # The child chooses for itself: the compiled core, whatever this run uses.
    environment = {**os.environ, "BDO_TOOLKIT_CORE": "rust"}
    environment.pop("BDO_TOOLKIT_CAPTURE", None)
    subprocess.run([sys.executable, "-c", code], check=True, timeout=120, env=environment)


def test_a_lost_adapter_reopens_the_hub(driver: Any, profile: Any,  # noqa: F811
                                        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_capture_hub, "REOPEN_WAIT_SECONDS", (0.05, 0.05))
    shared = hub.CaptureHub(profile=profile)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        play(driver, wire.flag(SYN), wire.send(xp(100)), wire.send(xp(120)))
        assert [row.net_xp for row in read(xp_handle, 2)] == [0, 20]
        driver.fail("The interface disappeared (error code ERROR_DEVICE_REMOVED)")
        notice = read(xp_handle, 1)[0]
        assert isinstance(notice, ModuleInterrupted) and notice.cause == "capture_restarted"
        assert "interface disappeared" in notice.reason
        until(lambda: shared.health.capture_restarts == 1 and shared.state == "capturing")
        assert shared.capture_error is None and len(driver.opened) == 2 and driver.closed == 1
        # A new connection: nothing from before the break continues.
        again = Wire()
        again.at = wire.at + 5
        play(driver, again.flag(SYN), again.send(xp(500)), again.send(xp(530)))
        resumed, first, second = read(xp_handle, 3)
        assert isinstance(resumed, ModuleResumed) and resumed.cause == "capture_restarted"
        assert (first.net_xp, second.net_xp) == (0, 30)
        assert shared.health.packets_processed == 6
    assert driver.closed == 2 and shared.error is None


def test_a_failed_reopen_is_tried_again(driver: Any, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    monkeypatch.setattr(_capture_hub, "REOPEN_WAIT_SECONDS", (0.05, 0.05))
    shared = hub.CaptureHub()
    raw = shared.raw()
    with shared:
        driver.fail_open("no_adapter", "the adapter is gone")
        driver.fail("The interface disappeared")
        until(lambda: shared.state == "reopening" and isinstance(shared.capture_error, ValueError))
        assert isinstance(read(raw, 1)[0], ModuleInterrupted)
        time.sleep(0.2)
        assert shared.running and shared.state == "reopening"
        driver.fail_open()
        until(lambda: shared.state == "capturing")
        assert shared.health.capture_restarts == 1


def test_a_feature_attached_while_packets_arrive_misses_nothing_after_its_first(driver: Any) -> None:  # noqa: F811
    shared = hub.CaptureHub()
    first = shared.raw(opcodes=[0x1000], queue_size=10)
    wire = Wire()
    packets = [wire.flag(SYN)] + [wire.send(raw_frame(0x2000 + index, 20)) for index in range(3000)]
    with shared:
        sender = threading.Thread(target=lambda: play(driver, *packets))
        sender.start()
        late = shared.raw(queue_size=5000)
        sender.join()
        until(lambda: shared.health.packets_processed == len(packets))
    opcodes = [row.opcode for row in rest(late) if isinstance(row, RawMessage)]
    assert first.poll(0) is None
    # Whatever its first message is, every later one follows without a hole.
    assert opcodes == list(range(opcodes[0] if opcodes else 0x2000 + 3000, 0x2000 + 3000))


def test_the_drivers_drops_reach_the_features_as_a_loss(driver: Any, profile: Any) -> None:  # noqa: F811
    shared = hub.CaptureHub(profile=profile)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        play(driver, wire.flag(SYN), wire.send(xp(100)))
        read(xp_handle, 1)
        driver.set_stats((10, 4, 0))
        notice = read(xp_handle, 1)[0]
        assert isinstance(notice, ModuleInterrupted) and notice.cause == "packet_loss"
        assert "dropped 4 packets" in notice.reason
        until(lambda: shared.health.pcap_dropped == 4)
        assert not shared.health.capture_is_clean and shared.running


def test_stop_does_not_wait_for_the_wire(driver: Any) -> None:  # noqa: F811
    shared = hub.CaptureHub()
    shared.raw()
    shared.start()
    time.sleep(0.2)
    began = time.monotonic()
    shared.stop()
    assert time.monotonic() - began < 1.0
    assert driver.closed == 1 and shared.state == "stopped"


def test_a_failed_open_raises_from_the_hubs_start(driver: Any) -> None:  # noqa: F811
    driver.fail_open("no_driver", "live capture needs Npcap, and it could not be loaded")
    shared = hub.CaptureHub()
    with pytest.raises(OSError, match="needs Npcap"):
        shared.start()
    assert not shared.running and driver.closed == 0


# Standalone sessions ----------------------------------------------------------


def test_a_standalone_session_reads_through_the_compiled_capture(driver: Any, profile: Any) -> None:  # noqa: F811
    wire = Wire()
    with LiveXPSession(profile=profile) as live:
        play(driver, wire.flag(SYN), wire.send(xp(100)), wire.send(raw_frame(0x7777, 30)),
             wire.send(xp(145)))
        rows = [live.poll(5), live.poll(5)]
        assert [row.net_xp for row in rows if row is not None] == [0, 45]
        until(lambda: live.health.packets_processed == 4)
        assert live.health.capture == "rust" and live.health.capture_is_clean
    assert live.stop_reason == "requested" and driver.closed == 1


def test_a_standalone_session_fails_closed_on_a_lost_adapter_and_on_drops(driver: Any) -> None:  # noqa: F811
    live = LiveRawSession()
    live.start()
    driver.fail("The interface disappeared")
    until(lambda: live.error is not None)
    with pytest.raises(CaptureDriverError, match="interface disappeared"):
        live.stop()
    assert driver.closed == 1

    dropping = LiveRawSession()
    dropping.start()
    driver.set_stats((10, 1, 0))
    until(lambda: dropping.error is not None, seconds=10)
    with pytest.raises(CaptureIntegrityError, match="dropped packets"):
        dropping.stop()


def test_a_rejected_packet_raises_what_the_python_capture_raises(driver: Any,  # noqa: F811
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    wire = Wire()
    opening = wire.flag(SYN)
    broken = bytearray(wire.send(raw_frame(0x1111, 20)).data)
    broken[14 + 6] |= 0x20  # more fragments follow
    live = LiveRawSession()
    live.start()
    play(driver, opening)
    driver.packet(1_700_000_000, 0, bytes(broken))
    until(lambda: live.error is not None)
    with pytest.raises(ValueError) as compiled:
        live.stop()

    made: list[HubCapture] = []
    monkeypatch.setattr(_rust_capture, "_scripted_driver", None)
    monkeypatch.setattr(live_module, "LivePacketCapture",
                        lambda **options: made.append(HubCapture(**options)) or made[-1])
    live = LiveRawSession()
    live.start()
    made[0].callback(opening)
    made[0].callback(CapturedPacket(1, 1_700_000_000.0, bytes(broken)))
    until(lambda: live.error is not None)
    with pytest.raises(ValueError) as reference:
        live.stop()
    assert str(compiled.value) == str(reference.value) and "fragmented" in str(reference.value)


def test_a_gap_expires_on_the_wall_clock_once_the_wire_is_quiet(driver: Any, profile: Any) -> None:  # noqa: F811
    shared = hub.CaptureHub(profile=profile)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        play(driver, wire.flag(SYN), wire.send(xp(100)))
        read(xp_handle, 1)
        wire.lose()
        play(driver, wire.send(xp(130)))
        notice = xp_handle.poll(10)
        assert isinstance(notice, ModuleInterrupted) and notice.cause == "tcp_gap"
        assert shared.health.tcp_gap_resets == 1


def test_options_reach_the_driver(driver: Any) -> None:  # noqa: F811
    driver.add_name("Ethernet", "device-of-ethernet")
    options = LiveCaptureOptions(interface="Ethernet", local_ip="10.1.2.3", ports=(9001,))
    with hub.CaptureHub(live_options=options) as shared:
        endpoint = shared.endpoint
    assert endpoint is not None and endpoint.to_dict() == {
        "interface": "Ethernet", "local_ip": "10.1.2.3",
        "bpf_filter": "tcp and (src port 9001) and dst host 10.1.2.3"}
    assert driver.opened == [("device-of-ethernet", endpoint.bpf_filter, 64 * 1024 * 1024)]


# Grind and live item capture --------------------------------------------------


def grind_packets() -> list[CapturedPacket]:
    import test_grind

    return on_the_clock([CapturedPacket(1, float(item.time), bytes(item))
                         for item in test_grind.packets(test_grind.traffic())])


def grind_rows(owner: Any) -> list[Any]:
    return [repr(row) for row in owner.events()]


def test_grind_reads_the_same_from_either_capture(driver: Any, tmp_path: Any,  # noqa: F811
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    import test_grind
    grind_profile = test_grind.profile.__wrapped__(tmp_path)
    sent = grind_packets()
    owner = test_grind.session(grind_profile)
    with owner:
        play(driver, *sent)
        until(lambda: owner.health.packets_processed == len(sent))
        assert owner.health.capture == "rust" and owner.health.capture_is_clean
    compiled = grind_rows(owner)
    assert owner.stop_reason == "requested" and driver.closed == 1
    assert owner.status.xp.reading.net_xp == 130
    assert owner.status.agris.balance.remaining_points == 99920

    made: list[HubCapture] = []
    monkeypatch.setattr(_rust_capture, "_scripted_driver", None)
    monkeypatch.setattr(live_module, "LivePacketCapture",
                        lambda **options: made.append(HubCapture(**options)) or made[-1])
    owner = test_grind.session(grind_profile)
    with owner:
        for packet in sent:
            made[0].callback(packet)
        until(lambda: owner.health.packets_processed == len(sent))
        assert owner.health.capture == "python"
    assert grind_rows(owner) == compiled and len(compiled) >= 7


def test_grind_fails_closed_on_a_gap_and_on_a_lost_adapter(driver: Any, tmp_path: Any) -> None:  # noqa: F811
    import test_grind

    grind_profile = test_grind.profile.__wrapped__(tmp_path)
    sent = grind_packets()
    owner = test_grind.session(grind_profile)
    owner.start()
    play(driver, *sent[:3], *sent[4:])
    until(lambda: owner.error is not None, seconds=10)
    with pytest.raises(CaptureIntegrityError):
        owner.stop()

    owner = test_grind.session(grind_profile)
    owner.start()
    driver.fail("The interface disappeared")
    until(lambda: owner.error is not None)
    with pytest.raises(CaptureDriverError, match="interface disappeared"):
        owner.stop()


def test_live_item_capture_reads_the_same_from_either_capture(driver: Any, tmp_path: Any,  # noqa: F811
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    import test_grind
    from bdo_toolkit import LiveCaptureSession
    from bdo_toolkit import capture as capture_module

    grind_profile = test_grind.profile.__wrapped__(tmp_path)
    sent = grind_packets()

    def rows(live: Any) -> list[Any]:
        found = []
        while (event := live.poll(0.5)) is not None:
            found.append(repr(event))
        return found

    live = LiveCaptureSession(opcode_profile=grind_profile)
    with live:
        play(driver, *sent)
        until(lambda: live.health.packets_accepted == len(sent))
        compiled = rows(live)
        health = live.health
        assert health.capture == "rust" and health.capture_is_clean
        assert live.endpoint is not None and live.endpoint.interface == "scripted0"
    assert driver.closed == 1 and live.error is None

    class ItemCapture(HubCapture):
        buffer_error = None

    made: list[HubCapture] = []
    monkeypatch.setattr(_rust_capture, "_scripted_driver", None)
    monkeypatch.setattr(capture_module, "LivePacketCapture",
                        lambda **options: made.append(ItemCapture(**options)) or made[-1])
    live = LiveCaptureSession(opcode_profile=grind_profile)
    with live:
        for packet in sent:
            made[0].callback(packet)
        reference = rows(live)
        assert live.health.capture == "python"
    assert compiled == reference and len(compiled) >= 2


def test_live_item_capture_ends_on_a_lost_adapter(driver: Any, tmp_path: Any) -> None:  # noqa: F811
    import test_grind
    from bdo_toolkit import LiveCaptureSession

    live = LiveCaptureSession(opcode_profile=test_grind.profile.__wrapped__(tmp_path))
    live.start()
    driver.fail("The interface disappeared")
    with pytest.raises(CaptureDriverError, match="interface disappeared"):
        list(live.events())
    assert live.stopped and live.stop_reason == "error" and driver.closed == 1


# Saving -----------------------------------------------------------------------


@pytest.mark.parametrize("suffix", [".pcap", ".pcapng"])
def test_the_saved_file_is_the_one_the_python_capture_writes(driver: Any, tmp_path: Any,  # noqa: F811
                                                             suffix: str) -> None:
    from bdo_toolkit._captured_packets import open_captured_packet_writer

    wire = Wire()
    sent = on_the_clock([wire.flag(SYN)] + [wire.send(raw_frame(0x1000 + index, 20 + index))
                                           for index in range(40)])
    reference = tmp_path / f"python{suffix}"
    writer = open_captured_packet_writer(reference)
    for packet in sent:
        writer.write(packet)
    writer.close()

    saved = tmp_path / "folder" / f"compiled{suffix}"
    with LiveRawSession(save_pcap=saved) as live:
        play(driver, *sent)
        until(lambda: live.health.packets_processed == len(sent))
        assert live.health.capture == "rust"
        if suffix == ".pcap":
            # Every packet is in the file as soon as it is read.
            assert saved.read_bytes() == reference.read_bytes()
    assert saved.read_bytes() == reference.read_bytes()

    empty = tmp_path / f"empty{suffix}"
    with LiveRawSession(save_pcap=empty):
        pass
    nothing = tmp_path / f"nothing{suffix}"
    open_captured_packet_writer(nothing).close()
    assert empty.read_bytes() == nothing.read_bytes()


@pytest.mark.parametrize("suffix", [".pcap", ".pcapng"])
def test_a_saved_capture_replays_to_the_live_readings(driver: Any, profile: Any, tmp_path: Any,  # noqa: F811
                                                      suffix: str) -> None:
    from bdo_toolkit.raw import replay_raw
    from bdo_toolkit.xp import replay_xp

    saved = tmp_path / f"session{suffix}"
    sent = on_the_clock(session(Wire()))
    shared = hub.CaptureHub(profile=profile, save_pcap=saved)
    handles = {"raw": shared.raw(), "xp": shared.xp()}
    with shared:
        play(driver, *sent)
        until(lambda: shared.health.packets_processed == len(sent))
    assert shared.health.capture == "rust" and shared.health.saving_stopped is None
    live_raw = [(row.opcode, row.payload, row.observed_at) for row in rest(handles["raw"])
                if isinstance(row, RawMessage)]
    live_xp = [(row.current_xp, row.net_xp, row.observed_at) for row in rest(handles["xp"])]
    with replay_raw(saved) as replayed:
        assert [(row.opcode, row.payload, row.observed_at) for row in replayed] == live_raw
    with replay_xp(saved, profile=profile) as replayed:
        assert [(row.current_xp, row.net_xp, row.observed_at) for row in replayed] == live_xp
    assert live_raw and live_xp


def test_an_existing_capture_file_is_never_overwritten(driver: Any, tmp_path: Any) -> None:  # noqa: F811
    saved = tmp_path / "kept.pcap"
    saved.write_bytes(b"kept")
    live = LiveRawSession(save_pcap=saved)
    with pytest.raises(FileExistsError):
        live.start()
    assert saved.read_bytes() == b"kept" and driver.opened == []
    from bdo_toolkit import _framecore

    with pytest.raises(FileExistsError):
        _framecore.CaptureFile(saved)
    with pytest.raises(ValueError, match="must end in"):
        _framecore.CaptureFile(tmp_path / "capture.txt")


def test_the_file_goes_on_after_a_reopen_until_the_link_type_changes(driver: Any, profile: Any,  # noqa: F811
                                                                     tmp_path: Any,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    from bdo_toolkit.raw import replay_raw

    monkeypatch.setattr(_capture_hub, "REOPEN_WAIT_SECONDS", (0.05, 0.05))
    saved = tmp_path / "long.pcap"
    shared = hub.CaptureHub(profile=profile, save_pcap=saved)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        play(driver, wire.flag(SYN), wire.send(xp(100)))
        until(lambda: shared.health.packets_processed == 2)
        driver.fail("The interface disappeared")
        until(lambda: shared.health.capture_restarts == 1 and shared.state == "capturing")
        play(driver, wire.send(xp(120)))
        until(lambda: shared.health.packets_processed == 3)
        assert shared.health.saving_stopped is None
        # The next adapter hands over packets without an Ethernet header.
        driver.set_link_type(101)
        driver.fail("The interface disappeared")
        until(lambda: shared.health.capture_restarts == 2 and shared.state == "capturing")
        for value in (150, 180):
            packet = wire.send(xp(value))
            driver.packet(int(packet.timestamp), 0, packet.data[14:])
        until(lambda: shared.health.packets_processed == 5)
        assert "link types 1 and 101" in (shared.health.saving_stopped or "")
        assert shared.running and shared.state == "capturing"
        values = [row.current_xp for row in rest(xp_handle) if hasattr(row, "current_xp")]
        assert values == [100, 120, 150, 180]
    with replay_raw(saved) as replayed:
        assert len(list(replayed)) == 2


def test_grind_saves_through_the_compiled_capture(driver: Any, tmp_path: Any) -> None:  # noqa: F811
    import test_grind
    from bdo_toolkit import replay_pcap

    grind_profile = test_grind.profile.__wrapped__(tmp_path)
    saved = tmp_path / "grind.pcapng"
    sent = grind_packets()
    owner = test_grind.session(grind_profile, save_pcap=saved)
    with owner:
        play(driver, *sent)
        until(lambda: owner.health.packets_processed == len(sent))
        assert owner.health.capture == "rust"
    live = [(row.item_id, row.quantity) for row in owner.events() if hasattr(row, "item_id")]
    replayed = [(row.item_id, row.quantity)
                for row in replay_pcap(saved, opcode_profile=grind_profile)
                if row.event_type == "item_received" and row.source == "Mob Drop"]
    assert live == replayed and live


# The quiet recheck --------------------------------------------------------------


def test_a_quiet_automatic_adapter_is_looked_up_again_and_kept(driver: Any,  # noqa: F811
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_rust_capture, "QUIET_RECHECK_SECONDS", 0.15)
    shared = hub.CaptureHub()
    shared.raw()
    with shared:
        until(lambda: driver.route_lookups >= 4)
        # A lookup that fails changes nothing either.
        driver.fail_default("no_adapter", "no route")
        before = driver.route_lookups
        until(lambda: driver.route_lookups >= before + 2)
        assert shared.state == "capturing" and shared.health.capture_restarts == 0
        assert len(driver.opened) == 1 and shared.capture_error is None


def test_packets_put_the_recheck_off(driver: Any, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    monkeypatch.setattr(_rust_capture, "QUIET_RECHECK_SECONDS", 0.4)
    shared = hub.CaptureHub()
    shared.raw()
    wire = Wire()
    with shared:
        play(driver, wire.flag(SYN))
        for index in range(12):
            time.sleep(0.1)
            play(driver, wire.send(raw_frame(0x1000 + index, 20)))
        assert driver.route_lookups == 1, "only the lookup that chose the adapter"


def test_a_moved_default_route_reopens_the_hub_on_the_new_adapter(driver: Any, profile: Any,  # noqa: F811
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_rust_capture, "QUIET_RECHECK_SECONDS", 0.15)
    monkeypatch.setattr(_capture_hub, "REOPEN_WAIT_SECONDS", (0.05, 0.05))
    shared = hub.CaptureHub(profile=profile)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        play(driver, wire.flag(SYN), wire.send(xp(100)))
        read(xp_handle, 1)
        driver.set_default("scripted1", "192.0.2.9")
        notice = read(xp_handle, 1)[0]
        assert isinstance(notice, ModuleInterrupted) and notice.cause == "capture_restarted"
        assert "default route moved from scripted0 to scripted1" in notice.reason
        until(lambda: shared.health.capture_restarts == 1 and shared.state == "capturing")
        assert [opened[0] for opened in driver.opened] == ["scripted0", "scripted1"]
        assert shared.endpoint is not None and shared.endpoint.local_ip == "192.0.2.9"
        time.sleep(0.5)
        assert shared.health.capture_restarts == 1, "the same adapter is not opened again"


def test_a_named_adapter_is_never_looked_up_again(driver: Any, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    monkeypatch.setattr(_rust_capture, "QUIET_RECHECK_SECONDS", 0.1)
    driver.add_name("Ethernet", "device-of-ethernet")
    driver.set_default("scripted1", "192.0.2.9")
    shared = hub.CaptureHub(live_options=LiveCaptureOptions(interface="Ethernet"))
    shared.raw()
    with shared:
        time.sleep(0.6)
        assert driver.route_lookups == 0 and shared.health.capture_restarts == 0


def test_a_standalone_session_ends_when_the_default_route_moves(driver: Any,  # noqa: F811
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_rust_capture, "QUIET_RECHECK_SECONDS", 0.15)
    live = LiveRawSession()
    live.start()
    driver.set_default("scripted1", None)
    until(lambda: live.error is not None)
    with pytest.raises(CaptureDriverError, match="default route moved"):
        live.stop()


def test_a_new_address_on_the_same_adapter_reopens_the_hub(driver: Any, profile: Any,  # noqa: F811
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_rust_capture, "QUIET_RECHECK_SECONDS", 0.15)
    monkeypatch.setattr(_capture_hub, "REOPEN_WAIT_SECONDS", (0.05, 0.05))
    shared = hub.CaptureHub(profile=profile)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        play(driver, wire.flag(SYN), wire.send(xp(100)))
        read(xp_handle, 1)
        # Kept while the old address is one of several, while the adapter
        # has none for a moment, and while the lookup fails.
        driver.set_addresses(["192.0.2.9", "192.0.2.2"])
        before = driver.route_lookups
        until(lambda: driver.route_lookups >= before + 2)
        driver.set_addresses([])
        until(lambda: driver.route_lookups >= before + 4)
        driver.fail_addresses("the adapters could not be listed")
        until(lambda: driver.route_lookups >= before + 6)
        assert shared.health.capture_restarts == 0 and shared.state == "capturing"
        driver.set_default("scripted0", "192.0.2.9")
        driver.set_addresses(None)
        notice = read(xp_handle, 1)[0]
        assert isinstance(notice, ModuleInterrupted) and notice.cause == "capture_restarted"
        assert "local address of scripted0 changed from 192.0.2.2 to 192.0.2.9" in notice.reason
        until(lambda: shared.health.capture_restarts == 1 and shared.state == "capturing")
        assert [opened[0] for opened in driver.opened] == ["scripted0", "scripted0"]
        assert shared.endpoint is not None and shared.endpoint.local_ip == "192.0.2.9"
        assert shared.endpoint.bpf_filter.endswith("dst host 192.0.2.9")
        time.sleep(0.5)
        assert shared.health.capture_restarts == 1, "the address it now has is kept"


@pytest.mark.parametrize("options", [{"local_ip": "192.0.2.2"}, {"auto_local_ip": False}])
def test_an_address_the_caller_chose_is_never_compared(driver: Any, options: dict[str, Any],  # noqa: F811
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_rust_capture, "QUIET_RECHECK_SECONDS", 0.1)
    shared = hub.CaptureHub(live_options=LiveCaptureOptions(**options))
    shared.raw()
    with shared:
        driver.set_addresses(["192.0.2.9"])
        before = driver.route_lookups
        until(lambda: driver.route_lookups >= before + 3)
        assert shared.health.capture_restarts == 0 and shared.capture_error is None


def test_a_standalone_session_ends_when_its_automatic_address_changes(driver: Any,  # noqa: F811
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_rust_capture, "QUIET_RECHECK_SECONDS", 0.15)
    live = LiveRawSession()
    live.start()
    driver.set_addresses(["192.0.2.9"])
    until(lambda: live.error is not None)
    with pytest.raises(CaptureDriverError, match="local address of scripted0 changed from 192.0.2.2 to 192.0.2.9"):
        live.stop()


# Failures that must not leave anything waiting ----------------------------------


@pytest.mark.parametrize("capture", ["rust", "python"])
def test_a_failed_core_closes_every_handle(driver: Any, profile: Any, capture: str,  # noqa: F811
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    from bdo_toolkit import _framecore

    made: list[HubCapture] = []
    if capture == "python":
        monkeypatch.setattr(_rust_capture, "_scripted_driver", None)
        monkeypatch.setattr(live_module, "LivePacketCapture",
                            lambda **options: made.append(HubCapture(**options)) or made[-1])
    shared = hub.CaptureHub(profile=profile)
    raw, xp_handle = shared.raw(), shared.xp()
    together = shared.agris(expected_maximum_points=100_000, shared=True)
    shared.start()
    with pytest.raises(_framecore.CoreError):
        shared._hub.frames.capture_core._fail_for_test()  # type: ignore[attr-defined]
    if made:
        made[0].callback(Wire().flag(SYN))
    began = time.monotonic()
    for handle in (raw, xp_handle):
        with pytest.raises(_framecore.CoreError):
            handle.poll(6)
        with pytest.raises(_framecore.CoreError):
            handle.poll()
        assert handle.closed
    with pytest.raises(_framecore.CoreError):
        shared.poll(6)
    assert together.closed and time.monotonic() - began < 3
    assert shared.state == "stopped" and isinstance(shared.error, _framecore.CoreError)
    with pytest.raises(RuntimeError, match="stopped"):
        shared.raw()
    with pytest.raises(_framecore.CoreError):
        shared.stop()


def test_a_capture_file_that_cannot_be_written_stops_saving_not_the_hub(driver: Any, profile: Any,  # noqa: F811
                                                                        tmp_path: Any) -> None:
    from bdo_toolkit.raw import replay_raw

    saved = tmp_path / "full.pcap"
    shared = hub.CaptureHub(profile=profile, save_pcap=saved)
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        play(driver, wire.flag(SYN), wire.send(xp(100)))
        read(xp_handle, 1)
        shared._hub._capture_file.file._fail_for_test()  # type: ignore[attr-defined,union-attr]
        play(driver, wire.send(xp(120)), wire.send(xp(150)))
        assert [row.current_xp for row in read(xp_handle, 2)] == [120, 150]
        until(lambda: shared.health.saving_stopped is not None)
        assert "could not write the capture file" in (shared.health.saving_stopped or "")
        time.sleep(0.3)
        assert shared.health.capture_restarts == 0 and shared.state == "capturing"
        assert shared.capture_error is None and len(driver.opened) == 1
    assert shared.error is None
    # What was written before the failure is a readable file.
    with replay_raw(saved) as replayed:
        assert len(list(replayed)) == 1


def test_the_python_capture_also_stops_saving_when_a_write_fails(profile: Any, tmp_path: Any,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[HubCapture] = []
    monkeypatch.setattr(live_module, "LivePacketCapture",
                        lambda **options: made.append(HubCapture(**options)) or made[-1])
    shared = hub.CaptureHub(profile=profile, save_pcap=tmp_path / "full.pcap")
    xp_handle = shared.xp()
    wire = Wire()
    with shared:
        made[0].callback(wire.flag(SYN))
        made[0].callback(wire.send(xp(100)))
        read(xp_handle, 1)

        def full(packet: Any) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(shared._hub._saved._writer, "write", full)  # type: ignore[union-attr]
        made[0].callback(wire.send(xp(120)))
        assert read(xp_handle, 1)[0].current_xp == 120
        assert "No space left" in (shared.health.saving_stopped or "")
        assert shared.state == "capturing" and shared.health.capture_restarts == 0


def test_a_standalone_session_ends_when_its_capture_file_cannot_be_written(driver: Any,  # noqa: F811
                                                                           tmp_path: Any) -> None:
    live = LiveRawSession(save_pcap=tmp_path / "full.pcap")
    live.start()
    wire = Wire()
    live._capture_file.file._fail_for_test()  # type: ignore[union-attr]
    play(driver, wire.flag(SYN), wire.send(raw_frame(0x1111, 20)))
    until(lambda: live.error is not None)
    with pytest.raises(OSError, match="could not write the capture file"):
        live.stop()


def test_the_counters_are_read_while_only_other_traffic_arrives(driver: Any) -> None:  # noqa: F811
    from bdo_toolkit import _framecore
    from test_frame_core import new_core

    core = new_core(server_ports=(8889,), clock="service")
    capture = _framecore.LiveCapture(core, ports=[8889], use_bpf=False, driver=driver)
    capture.start(5.0)
    wire = Wire()
    from test_hub import GAME

    elsewhere = replace(GAME, source_port=443)
    stop = threading.Event()

    def flood() -> None:
        # Never a pause long enough for the read to time out.
        while not stop.is_set():
            if driver.pending < 200:
                play(driver, *[wire.send(raw_frame(0x1111, 20), elsewhere) for _ in range(200)])

    sender = threading.Thread(target=flood)
    sender.start()
    try:
        time.sleep(0.3)
        driver.set_stats((500, 7, 0))
        until(lambda: capture.stats() == (500, 7, 0), seconds=3)
        assert capture.packets == 0
    finally:
        stop.set()
        sender.join()
        capture.stop(5.0)


def test_a_feature_cannot_be_attached_from_a_callback_on_the_decode_thread(driver: Any,  # noqa: F811
                                                                           profile: Any) -> None:
    raised: list[BaseException] = []
    threads: list[Any] = []
    shared = hub.CaptureHub(profile=profile)
    raw = shared.raw()

    def callback() -> None:
        # What a caller's item callback would do, on the hub's own thread.
        threads.append(threading.current_thread())
        try:
            shared.xp()
        except BaseException as exc:
            raised.append(exc)

    with shared:
        shared._hub.between_packets(callback)  # type: ignore[attr-defined]
        assert threads and threads[0] is not threading.current_thread()
        assert len(raised) == 1 and isinstance(raised[0], RuntimeError)
        assert "decode thread" in str(raised[0]) and "another thread" in str(raised[0])
        # Nothing was half attached, and the hub goes on.
        assert shared._handles == [raw]  # type: ignore[attr-defined]
        late = shared.xp()
        assert late.status.state != "failed" and shared.state == "capturing"


# The time the modules are given -----------------------------------------------------


def storage_of(warehouse: int) -> bytes:
    message = bytearray(storage())
    message[12:16] = warehouse.to_bytes(4, "little")
    return bytes(message)


def test_items_from_a_capture_far_ahead_equal_items_from_the_python_capture(
        driver: Any, profile: Any, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    """A login's storage rows are a snapshot only while they arrive close
    together in packet time. The capture frames the rest of the login, and
    seconds more, between a take and the tick after it: the module must
    still be given the time of what it has seen."""
    from bdo_toolkit._hub import FrameHub

    wire = Wire()
    opening = [wire.flag(SYN), wire.send(character_load())]
    for warehouse in range(1, 5):
        wire.wait(0.05)
        opening.append(wire.send(storage_of(warehouse)))
    later = []
    for warehouse in range(5, 13):
        wire.wait(0.05)
        later.append(wire.send(storage_of(warehouse)))
    wire.wait(8.0)
    later.append(wire.send(xp(100)))
    opening, later = on_the_clock(opening), on_the_clock(later)
    sent = [*opening, *later]

    def items_of(shared: hub.CaptureHub, handle: Any) -> list[tuple[Any, ...]]:
        assert shared.state == "stopped" and shared.error is None
        return [(row.event_type, row.storage_id, row.timestamp) for row in rest(handle)]

    made: list[HubCapture] = []
    with monkeypatch.context() as patch:
        patch.setattr(_rust_capture, "_scripted_driver", None)
        patch.setenv("BDO_TOOLKIT_CAPTURE", "python")
        patch.setattr(live_module, "LivePacketCapture",
                      lambda **options: made.append(HubCapture(**options)) or made[-1])
        shared = hub.CaptureHub(profile=profile)
        handle = shared.items()
        with shared:
            assert shared.health.capture == "python"
            for packet in sent:
                made[0].callback(packet)
            until(lambda: shared.health.packets_processed == len(sent))
        expected = items_of(shared, handle)
    assert [row[0] for row in expected] == ["inventory_snapshot", *["storage_snapshot"] * 12]

    caught_up, ahead = FrameHub.caught_up, []

    def run_ahead(self: FrameHub) -> None:
        if not ahead and self.messages >= len(opening) - 1:
            # Everything of the opening is dispatched. Before the tick, the
            # capture frames the rest.
            ahead.append(True)
            play(driver, *later)
            until(lambda: self.capture_core.counters()["packets"] == len(sent))
        caught_up(self)

    monkeypatch.setattr(FrameHub, "caught_up", run_ahead)
    shared = hub.CaptureHub(profile=profile)
    handle = shared.items()
    with shared:
        assert shared.health.capture == "rust"
        play(driver, *opening)
        until(lambda: shared.health.packets_processed == len(sent))
    assert ahead and items_of(shared, handle) == expected
