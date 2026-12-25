"""The compiled capture, driven by a scripted driver: no adapter is opened."""

from __future__ import annotations

import os
import random
import re
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from bdo_toolkit import _core, _rust_capture
from bdo_toolkit._capture_backend import build_bpf_filter
from bdo_toolkit._capture_options import PacketCaptureOptions
from bdo_toolkit._captured_packets import CapturedPacket
from bdo_toolkit._rust_capture import CaptureDriverError, RustPacketCapture

from _support.frame_core import core_available
from test_frame_core import frame, new_core, random_capture
from test_hub import GAME, OTHER, SYN, Wire, until
from test_raw_cores import select

pytestmark = pytest.mark.skipif(not core_available(), reason="compiled frame core is not built")

PORTS = (8884, 8885, 8889)
REPOSITORY = Path(__file__).resolve().parents[1]
SENDING = ("send", "inject", "queue", "dump", "loop", "break", "offline", "dead")


def stamp(timestamp: float) -> tuple[int, int]:
    seconds = int(timestamp)
    return seconds, round((timestamp - seconds) * 1_000_000)


def stamped(timestamp: float) -> float:
    """The time the capture gives a packet the driver stamped like this."""
    seconds, micros = stamp(timestamp)
    return seconds + micros / 1e6


def play(driver: Any, *packets: CapturedPacket) -> None:
    for item in packets:
        driver.packet(*stamp(item.timestamp), item.data)


def row(record: Any) -> tuple[Any, ...]:
    names = sorted(name for name in dir(record) if not name.startswith("_"))
    return (type(record).__name__, *((name, getattr(record, name)) for name in names))


@pytest.fixture
def driver(monkeypatch: pytest.MonkeyPatch) -> Any:
    select(monkeypatch, "rust")
    from bdo_toolkit import _framecore

    scripted = _framecore.ScriptedDriver("scripted0", "192.0.2.2")
    monkeypatch.setattr(_rust_capture, "_scripted_driver", scripted)
    return scripted


def service_core(**options: Any) -> Any:
    core = new_core(server_ports=PORTS, clock="service", **options)
    core.set_wanted(None)
    return core


def capture_on(core: Any, **options: Any) -> RustPacketCapture:
    return RustPacketCapture(capture_options=PacketCaptureOptions(ports=PORTS, **options), core=core)


def take_all(core: Any, driver: Any) -> list[Any]:
    """Every batch, until the script is read and the wire is quiet."""
    batches: list[Any] = []
    deadline = time.monotonic() + 10
    while True:
        taken, quiet, _ = core.take(0.05)
        batches.extend(taken)
        if quiet and not driver.pending:
            return batches
        assert time.monotonic() < deadline, "the capture did not become quiet"


# Records --------------------------------------------------------------------


@pytest.mark.parametrize("seed", range(12))
def test_captured_packets_become_the_records_feed_gives(driver: Any, seed: int) -> None:
    packets = [(stamped(1_700_000_000 + at), data) for at, data in random_capture(random.Random(seed))]
    reference = new_core(clock="service")
    reference.set_wanted(None)
    expected: list[tuple[Any, ...]] = []
    for at, data in packets:
        expected.extend(row(record) for record in reference.feed(1, at, data))
        due = reference.next_deadline()
        if due is not None and due <= at:
            expected.extend(row(record) for record in reference.service(at))

    core = new_core(clock="service")
    core.set_wanted(None)
    from bdo_toolkit import _framecore

    capture = _framecore.LiveCapture(core, ports=[8884, 8885, 8888, 8889], driver=driver)
    capture.start(5.0)
    for at, data in packets:
        driver.packet(*stamp(at), data)
    batches = take_all(core, driver)
    assert capture.stop(5.0)
    times = {at for at, _ in packets}
    assert all(batch[0] in times for batch in batches)
    assert [row(record) for batch in batches for record in batch[4]] == expected
    assert core.progress() == reference.progress()
    assert core.counters() == reference.counters()


def test_a_batch_names_its_packet_and_keeps_a_rejected_one(driver: Any) -> None:
    core = service_core()
    capture = capture_on(core)
    capture.start()
    wire = Wire()
    first, second = wire.flag(SYN), wire.send(frame(0x1111, 20))
    broken = bytearray(wire.send(frame(0x2222, 20)).data)
    broken[14 + 6] |= 0x20  # more fragments follow
    play(driver, first, second)
    driver.packet(*stamp(wire.at), bytes(broken))
    batches = take_all(core, driver)
    capture.stop()
    assert [batch[0] for batch in batches] == [stamped(first.timestamp), stamped(second.timestamp),
                                               stamped(wire.at)]
    assert [type(record).__name__ for batch in batches for record in batch[4]] == [
        "FlowStart", "Frame", "Rejected"]
    assert [batch[5] for batch in batches] == [None, None, (1, bytes(broken))]
    # The clock and the frame count from before each packet.
    assert [batch[2:4] for batch in batches] == [(None, 0), (stamped(first.timestamp), 0),
                                                 (stamped(second.timestamp), 1)]
    assert capture.packets == 3


# Reading --------------------------------------------------------------------


def test_a_read_error_ends_the_capture_with_the_drivers_text(driver: Any) -> None:
    core = service_core()
    capture = capture_on(core)
    capture.start()
    assert capture.running and capture.error is None
    core.take(0.05)
    began = time.monotonic()
    driver.fail("The interface disappeared (error code ERROR_DEVICE_REMOVED)")
    assert core.take(5.0)[:2] == ([], False)
    assert time.monotonic() - began < 2, "the end must wake the reader"
    until(lambda: not capture.running)
    error = capture.error
    assert isinstance(error, CaptureDriverError) and "interface disappeared" in str(error)
    assert capture.error is error
    with pytest.raises(CaptureDriverError):
        capture.raise_if_failed()
    assert driver.closed == 1, "the reader closes the adapter itself"
    capture.stop()
    assert capture.stopped and not capture.cleanup_incomplete and driver.closed == 1


def test_a_quiet_wire_returns_timeouts(driver: Any) -> None:
    core = service_core()
    capture = capture_on(core)
    capture.start()
    until(lambda: core.take(0.02)[:2] == ([], True))
    began = time.monotonic()
    assert core.take(0.2)[:2] == ([], True)
    assert 0.15 < time.monotonic() - began < 1.0
    # Packets that release nothing are still traffic: the wire is not quiet.
    wire = Wire()
    upstream = replace(GAME, source_port=40000, destination_port=8889)
    sender = threading.Timer(0.05, lambda: play(driver, wire.send(frame(0x1111, 20), upstream)))
    sender.start()
    assert core.take(0.3)[:2] == ([], False)
    sender.join()
    capture.stop()


def test_wake_returns_a_waiting_take_at_once(driver: Any) -> None:
    core = service_core()
    capture = capture_on(core)
    capture.start()
    core.wake()
    began = time.monotonic()
    assert core.take(5.0)[:2] == ([], False)
    assert time.monotonic() - began < 1
    capture.stop()


def test_stop_during_a_read_that_does_not_return_is_bounded_and_can_be_retried(driver: Any) -> None:
    core = service_core()
    capture = capture_on(core)
    capture.start()
    driver.hang(True)
    time.sleep(0.05)
    began = time.monotonic()
    with pytest.raises(RuntimeError, match="cleanup is incomplete"):
        capture.stop()
    assert time.monotonic() - began < 4
    assert capture.cleanup_incomplete and not capture.stopped and driver.closed == 0
    assert capture.cleanup_error is not None
    driver.hang(False)
    capture.stop()
    assert capture.stopped and not capture.cleanup_incomplete and capture.cleanup_error is None
    assert driver.closed == 1, "closed once, by the thread that read it"
    capture.stop()
    assert driver.closed == 1


def test_a_stopped_read_returns_promptly(driver: Any) -> None:
    core = service_core()
    capture = capture_on(core)
    capture.start()
    time.sleep(0.05)
    began = time.monotonic()
    capture.stop()
    assert time.monotonic() - began < 1 and driver.closed == 1 and not capture.running


def test_the_bound_stops_reading_and_releases_without_loss(driver: Any) -> None:
    from bdo_toolkit import _framecore

    core = service_core()
    capture = _framecore.LiveCapture(core, ports=PORTS, driver=driver, max_records=10)
    capture.start(5.0)
    wire = Wire()
    packets = [wire.flag(SYN)] + [wire.send(frame(0x1000 + index, 20)) for index in range(200)]
    play(driver, *packets)
    until(lambda: core.counters()["frames"] >= 9)
    time.sleep(0.2)
    # Full: the rest stays with the driver, where a real one counts what
    # its buffer cannot hold.
    assert core.counters()["frames"] == 9 and driver.pending == len(packets) - 10
    seen: list[int] = []
    while len(seen) < 200:
        taken, _, _ = core.take(1.0)
        assert all(len(batch[4]) <= 10 for batch in taken)
        seen.extend(record.opcode for batch in taken for record in batch[4]
                    if type(record).__name__ == "Frame")
    assert seen == [0x1000 + index for index in range(200)]
    assert capture.stop(5.0)


def test_a_hold_keeps_the_capture_off_the_core(driver: Any) -> None:
    core = service_core()
    capture = capture_on(core)
    capture.start()
    wire = Wire()
    play(driver, wire.flag(SYN), wire.send(frame(0x1111, 20)))
    take_all(core, driver)
    core.hold()
    core.set_wanted([0x2222])
    play(driver, wire.send(frame(0x1111, 20)), wire.send(frame(0x2222, 20)))
    time.sleep(0.1)
    assert core.take(0.0)[0] == [] and core.counters()["frames"] == 1
    core.release()
    opcodes = [record.opcode for batch in take_all(core, driver) for record in batch[4]]
    capture.stop()
    assert opcodes == [0x2222]


# Opening --------------------------------------------------------------------


def test_the_adapter_is_opened_as_today(driver: Any) -> None:
    core = service_core()
    capture = capture_on(core)
    capture.start()
    endpoint = capture.endpoint
    assert endpoint is not None
    assert endpoint.to_dict() == {"interface": "scripted0", "local_ip": "192.0.2.2",
                                  "bpf_filter": build_bpf_filter(PORTS, "192.0.2.2")}
    assert driver.opened == [("scripted0", endpoint.bpf_filter, 64 * 1024 * 1024)]
    assert capture.stats.capture_buffer_bytes == 64 * 1024 * 1024 and capture.buffer_error is None
    assert capture.snapshot_stats().received == 0
    driver.set_stats((12, 3, 1))
    until(lambda: capture.snapshot_stats().received == 12)
    driver.set_stats(None)
    until(lambda: capture.snapshot_stats().received is None)
    driver.set_stats((20, 3, 1))
    until(lambda: capture.snapshot_stats().received == 20)
    final = capture.stop()
    assert (final.received, final.dropped, final.interface_dropped) == (20, 3, 1)
    assert capture.stats is final and capture.snapshot_stats() is final
    with pytest.raises(RuntimeError, match="single-use"):
        capture.start()


@pytest.mark.parametrize(("options", "expected"), [
    ({"interface": "Ethernet"}, ("Ethernet", None, build_bpf_filter(PORTS))),
    ({"interface": "Ethernet", "local_ip": "10.0.0.9"}, ("Ethernet", "10.0.0.9", build_bpf_filter(PORTS, "10.0.0.9"))),
    ({"auto_local_ip": False}, ("scripted0", None, build_bpf_filter(PORTS))),
    ({"local_ip": "10.0.0.9"}, ("scripted0", "10.0.0.9", build_bpf_filter(PORTS, "10.0.0.9"))),
    ({"use_bpf": False}, ("scripted0", "192.0.2.2", None)),
])
def test_the_endpoint_follows_the_options(driver: Any, options: dict[str, Any], expected: tuple[Any, ...]) -> None:
    driver.add_name("Ethernet", "device-of-ethernet")
    capture = capture_on(service_core(), **options)
    capture.start()
    endpoint = capture.endpoint
    capture.stop()
    assert endpoint is not None
    assert (endpoint.interface, endpoint.local_ip, endpoint.bpf_filter) == expected
    device = "device-of-ethernet" if "interface" in options else "scripted0"
    assert driver.opened == [(device, expected[2], 64 * 1024 * 1024)]


def test_without_a_kernel_filter_the_same_packets_pass(driver: Any) -> None:
    core = service_core()
    capture = capture_on(core, use_bpf=False)
    capture.start()
    wire = Wire()
    elsewhere = replace(GAME, destination_ip="192.0.2.77")
    client = replace(GAME, source_port=40000, destination_port=8889)
    play(driver, wire.flag(SYN), wire.send(frame(0x1111, 20)), wire.send(frame(0x2222, 20), elsewhere),
         wire.send(frame(0x3333, 20), client), wire.send(frame(0x4444, 20)))
    driver.packet(*stamp(wire.at), b"\xff" * 60)
    opcodes = [record.opcode for batch in take_all(core, driver) for record in batch[4]
               if type(record).__name__ == "Frame"]
    capture.stop()
    assert opcodes == [0x1111, 0x4444] and capture.packets == 3


@pytest.mark.parametrize(("kind", "raised"), [
    ("no_driver", OSError), ("permission", PermissionError), ("no_adapter", ValueError), ("other", OSError)])
def test_a_failed_open_raises_from_start_and_leaves_nothing_open(driver: Any, kind: str, raised: type) -> None:
    driver.fail_open(kind, f"cannot open ({kind})")
    capture = capture_on(service_core())
    with pytest.raises(raised, match="cannot open"):
        capture.start()
    assert not capture.running and not capture.cleanup_incomplete and driver.closed == 0
    assert isinstance(capture.error, raised)
    with pytest.raises(RuntimeError, match="was not started"):
        capture.stop()


def test_an_unknown_adapter_name_and_no_default_route_raise_from_start(driver: Any) -> None:
    capture = capture_on(service_core(), interface="no such adapter")
    with pytest.raises(ValueError, match="'no such adapter' not found"):
        capture.start()
    driver.fail_default("no_adapter", "no route; pass interface=")
    capture = capture_on(service_core())
    with pytest.raises(ValueError, match="pass interface="):
        capture.start()
    assert driver.opened == []


def test_the_enlarged_buffer_is_best_effort_unless_required(driver: Any) -> None:
    driver.fail_buffer("the driver refused the buffer")
    capture = capture_on(service_core())
    capture.start()
    assert capture.stats.capture_buffer_bytes is None
    assert "refused the buffer" in str(capture.buffer_error)
    capture.stop()
    required = RustPacketCapture(capture_options=PacketCaptureOptions(ports=PORTS), core=service_core(),
                                 require_capture_buffer=True)
    # The type the Python capture raises for it.
    with pytest.raises(RuntimeError, match="failed to configure the enlarged Npcap capture buffer") as raised:
        required.start()
    assert not isinstance(raised.value, OSError)
    until(lambda: driver.closed == 2)


def test_a_link_type_the_core_does_not_read_raises_and_names_the_other_capture(driver: Any) -> None:
    driver.set_link_type(127)
    capture = capture_on(service_core())
    with pytest.raises(OSError, match="BDO_TOOLKIT_CAPTURE=python"):
        capture.start()
    until(lambda: driver.closed == 1)


# Passive by construction ----------------------------------------------------


def test_only_the_listed_capture_functions_exist() -> None:
    from bdo_toolkit import _framecore

    allowed = set(_framecore.PCAP_FUNCTIONS)
    assert len(allowed) == len(_framecore.PCAP_FUNCTIONS) == 19
    for name in allowed:
        assert name.startswith("pcap_") and not any(word in name for word in SENDING), name
    # The built extension names nothing else of the capture library.
    binary = Path(_framecore.__file__).read_bytes()
    # The linker lays the names end to end with no separator, so whatever
    # data follows the last one may look like more of a name: every place
    # the prefix stands must begin with a listed name, and the names of
    # the library's other ways in must be absent altogether.
    names = [name.encode() for name in allowed]
    for found in re.finditer(rb"pcap_", binary):
        here = binary[found.start():found.start() + 32]
        assert any(here.startswith(name) for name in names), here
    for word in (b"sendpacket", b"sendqueue", b"pcap_inject", b"pcap_loop", b"pcap_dispatch",
                 b"pcap_dump", b"pcap_open", b"pcap_fopen", b"pcap_setdirection", b"pcap_setmode",
                 b"pcap_breakloop", b"pcap_next\x00", b"WinDivert", b"OpenProcess", b"ReadProcessMemory",
                 b"WriteProcessMemory"):
        assert word not in binary, word
    sources = REPOSITORY / "rust" / "src"
    if sources.is_dir():
        for source in sources.glob("*.rs"):
            found = set(re.findall(r"pcap_[a-z_]+", source.read_text(encoding="utf-8")))
            assert found <= allowed, (source.name, found - allowed)


def test_the_capture_library_is_loaded_only_by_a_real_capture() -> None:
    code = """
import ctypes, os, sys
from bdo_toolkit import _framecore
core = _framecore.FrameCore(server_ports=[8889], clock="service")
driver = _framecore.ScriptedDriver()
capture = _framecore.LiveCapture(core, ports=[8889], driver=driver)
capture.start(5.0)
assert capture.stop(5.0)
if os.name == "nt":
    assert not ctypes.windll.kernel32.GetModuleHandleW("wpcap.dll"), "wpcap.dll was loaded"
else:
    try:
        _framecore.LiveCapture(core, ports=[8889]).start(5.0)
    except OSError as exc:
        assert "Windows only" in str(exc)
    else:
        raise AssertionError("a capture without Npcap must fail")
assert not [name for name in sys.modules if name == "scapy" or name.startswith("scapy.")]
"""
    subprocess.run([sys.executable, "-c", code], check=True, timeout=120)


# Which capture --------------------------------------------------------------


def reselect(monkeypatch: pytest.MonkeyPatch, core: str, capture: str | None) -> None:
    select(monkeypatch, core)
    monkeypatch.setattr(_core, "_selected_capture", None)
    if capture is None:
        monkeypatch.delenv(_core.CAPTURE_ENVIRONMENT_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(_core.CAPTURE_ENVIRONMENT_VARIABLE, capture)


def test_the_capture_follows_the_core_and_can_be_forced(monkeypatch: pytest.MonkeyPatch) -> None:
    reselect(monkeypatch, "rust", None)
    assert _core.capture_info().name == ("rust" if os.name == "nt" else "python")
    reselect(monkeypatch, "rust", "python")
    info = _core.capture_info()
    assert info.name == "python" and "BDO_TOOLKIT_CAPTURE=python" in info.describe()
    assert not _rust_capture.rust_capture_selected()
    reselect(monkeypatch, "python", None)
    assert _core.capture_info().name == "python"
    reselect(monkeypatch, "python", "rust")
    with pytest.raises(_core.CoreUnavailableError, match="python core"):
        _core.capture_info()
    assert _core.active_capture_summary()[0] == "unavailable"
    reselect(monkeypatch, "rust", "pcap")
    with pytest.raises(_core.CoreUnavailableError, match="must be"):
        _core.capture_info()


# The real driver: tables only, no adapter is opened ---------------------------


@pytest.mark.skipif(os.name != "nt" or not Path(os.environ.get("WINDIR", "C:/Windows"),
                                                "System32", "Npcap", "wpcap.dll").is_file(),
                    reason="Npcap is not installed")
def test_adapter_names_and_the_default_route_agree_with_scapy() -> None:
    from scapy.all import conf  # type: ignore

    from bdo_toolkit import _framecore
    from bdo_toolkit._capture_backend import detect_default_capture_target

    assert "pcap" in _framecore.capture_driver_version().lower()
    target = detect_default_capture_target()
    if target.interface is not None and target.local_ip is not None:
        assert _framecore.capture_default_route() == (target.interface, target.local_ip)
    for interface in conf.ifaces.values():
        for name in {interface.name, interface.description, interface.network_name}:
            if name:
                expected = conf.ifaces.dev_from_name(name).network_name if name != interface.network_name \
                    else interface.network_name
                assert _framecore.capture_resolve(name) == expected, name
    with pytest.raises(ValueError, match="not found"):
        _framecore.capture_resolve("no adapter has this name")


# A module that changes what it wants while the capture is ahead -----------------


OPEN, CLOSE, OWN = 0x0101, 0x0102, 0x0103


class Watcher:
    """Wants three opcodes, and every message between an OPEN and a CLOSE:
    what the item path does while origin holds an operation."""

    def __new__(cls) -> Any:
        from bdo_toolkit._hub import HubModule

        class Module(HubModule):
            name = "watcher"
            widens = True

            def __init__(self) -> None:
                self.everything = False
                self.seen: list[int] = []

            def opcodes(self) -> frozenset[int] | None:
                return None if self.everything else frozenset({OPEN, CLOSE, OWN})

            def attached(self, hub: Any, flows: Any) -> None:
                self.hub = hub

            def on_frame(self, frame: Any) -> None:
                self.seen.append(frame.opcode)
                if frame.opcode in (OPEN, CLOSE):
                    self.everything = frame.opcode == OPEN
                    self.hub.refresh(self)

        return Module()


def watched_packets(seed: int) -> list[CapturedPacket]:
    """Operations that open and close among messages nobody else wants,
    several messages to a packet, some packets apart and some adjacent."""
    chance = random.Random(seed)
    wire = Wire()
    packets = [wire.flag(SYN)]
    for _ in range(400):
        messages = [frame(chance.choice([OPEN, CLOSE, OWN, 0x0200, 0x0201, 0x0202, 0x0203]), chance.randint(5, 40))
                    for _ in range(chance.randint(1, 4))]
        packets.append(wire.send(b"".join(messages)))
    return packets


@pytest.mark.parametrize("seed", range(6))
def test_a_module_that_asks_for_everything_misses_nothing_while_the_capture_is_ahead(
        driver: Any, seed: int) -> None:
    from bdo_toolkit._hub import FrameHub

    packets = watched_packets(seed)
    reference, expected = FrameHub(PORTS, live=True), Watcher()
    reference.attach(expected)
    for item in packets:
        reference.feed(item.link_type, item.timestamp, item.data)
    assert OPEN in expected.seen and 0x0200 in expected.seen and len(set(expected.seen)) == 7

    hub, module = FrameHub(PORTS, live=True), Watcher()
    hub.captured = True
    hub.attach(module)
    capture = capture_on(hub.capture_core)
    capture.start()
    play(driver, *packets)
    # The capture frames every packet before the first one is dispatched.
    until(lambda: capture.packets == len(packets))
    deadline = time.monotonic() + 10
    while len(module.seen) < len(expected.seen) and time.monotonic() < deadline:
        hub.take(0.05)
    hub.take(0.05)
    capture.stop()
    assert module.seen == expected.seen


def test_a_wanted_message_released_by_a_gap_timeout_widens_too(driver: Any) -> None:
    from bdo_toolkit._hub import FrameHub

    wire = Wire()
    before = [wire.flag(SYN), wire.flag(SYN, OTHER), wire.send(frame(OWN, 20))]
    wire.lose()
    behind = wire.send(frame(OPEN, 20))
    wire.wait(2.0)
    # A packet of another connection moves the clock past the gap's
    # deadline: the service it makes due releases the opening message.
    after = [wire.send(frame(0x0200, 20), OTHER),
             *(wire.send(frame(opcode, 20)) for opcode in (0x0201, 0x0202, 0x0203, CLOSE, 0x0200))]

    reference, expected = FrameHub(PORTS, live=True), Watcher()
    reference.attach(expected)
    for item in (*before, behind, *after):
        reference.feed(item.link_type, item.timestamp, item.data)
    assert expected.seen == [OWN, OPEN, 0x0201, 0x0202, 0x0203, CLOSE]

    hub, module = FrameHub(PORTS, live=True), Watcher()
    hub.captured = True
    hub.attach(module)
    capture = capture_on(hub.capture_core)
    capture.start()
    play(driver, *before, behind)
    until(lambda: capture.packets == 4)
    hub.take(0.05)
    hub.take(0.05)
    assert module.seen == [OWN]
    # The reader is caught up; the rest is framed before it reads again.
    play(driver, *after)
    until(lambda: capture.packets == 4 + len(after))
    deadline = time.monotonic() + 10
    while len(module.seen) < len(expected.seen) and time.monotonic() < deadline:
        hub.take(0.05)
    hub.take(0.05)
    capture.stop()
    assert module.seen == expected.seen


# The time the modules are given ---------------------------------------------------


def test_a_tick_after_a_take_is_never_ahead_of_the_frames_that_follow(driver: Any) -> None:
    """The capture goes on framing after a take returned. The tick that
    follows the take must carry the time of what the take returned."""
    from bdo_toolkit._hub import FrameHub, HubModule

    class Timed(HubModule):
        name = "timed"

        def __init__(self) -> None:
            self.ticks: list[float] = []
            self.late: list[tuple[float, float]] = []
            self.frames = 0

        def opcodes(self) -> frozenset[int] | None:
            return frozenset({OWN})

        def on_tick(self, now: float) -> None:
            self.ticks.append(now)

        def on_frame(self, frame: Any) -> None:
            self.frames += 1
            if self.ticks and frame.context.timestamp < self.ticks[-1]:
                self.late.append((frame.context.timestamp, self.ticks[-1]))

    wire = Wire()
    first = [wire.flag(SYN), *(wire.send(frame(OWN, 20)) for _ in range(3))]
    wire.wait(30.0)
    second = [wire.send(frame(OWN, 20)) for _ in range(3)]

    hub, module = FrameHub(PORTS, live=True), Timed()
    hub.captured = True
    hub.attach(module)
    capture = capture_on(hub.capture_core)
    capture.start()
    play(driver, *first)
    until(lambda: capture.packets == len(first))
    hub.take(0.05)
    assert module.frames == 3
    # Between the take and the tick the capture frames thirty seconds more.
    play(driver, *second)
    until(lambda: capture.packets == len(first) + len(second))
    hub.caught_up()
    hub.tick()
    assert module.ticks[-1] == stamped(first[-1].timestamp)
    hub.take(0.05)
    hub.caught_up()
    hub.tick()
    capture.stop()
    assert module.frames == 6 and module.late == []
    assert module.ticks[-1] == stamped(second[-1].timestamp)
