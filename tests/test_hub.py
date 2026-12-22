"""The packet hub: several modules on one framed stream, on both cores."""

from __future__ import annotations

from collections.abc import Callable
from itertools import pairwise
import random
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from bdo_toolkit import CaptureIntegrityError, LiveCaptureOptions
from bdo_toolkit import _observation_session
from bdo_toolkit import _tracked_capture as live_module
from bdo_toolkit._capture_hub import CaptureHub
from bdo_toolkit._capture_runtime import CaptureStats
from bdo_toolkit._captured_packets import CapturedPacket
from bdo_toolkit._frame_sources import PythonFrameSource, RustFrameSource
from bdo_toolkit._hub import FrameHub, HubModule, ModuleInterrupted, ModuleReader, ModuleResumed
from bdo_toolkit._protocol import BDOFrame, FlowKey
from bdo_toolkit.agris import AgrisDiscoveryOptions
from bdo_toolkit.agris._module import AgrisModule
from bdo_toolkit.profiles import AgrisProfileLayout
from bdo_toolkit.raw._module import RawModule
from bdo_toolkit.xp._module import XPModule

from _support.captured import packet
from _support.frame_core import core_available
from test_agris_session import FakeCapture, frames as agris_frames
from test_frame_core import frame as raw_frame, random_capture
from test_raw_cores import RUN_CORES, once, select
from test_xp import LAYOUT as XP, frame as xp_frame

GAME = FlowKey("192.0.2.1", 8889, "192.0.2.2", 40000)
OTHER = FlowKey("192.0.2.1", 8884, "192.0.2.2", 41000)
AGRIS = AgrisProfileLayout(opcode=0x1746, message_length=37, flag=0, remaining_offset=33, maximum_offset=12)
FILLER = 0x7777
SYN, ACK, FIN, RST = 0x02, 0x18, 0x11, 0x04


@pytest.fixture(params=RUN_CORES, autouse=True)
def core(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    select(monkeypatch, request.param)
    return str(request.param)


def xp(current: int, level: int = 19) -> bytes:
    return xp_frame(current, level=level).message


def agris(*remaining: int) -> list[bytes]:
    return [item.message for item in agris_frames(remaining)]


class Wire:
    """Builds the packets of a few connections, with deliberate damage."""

    def __init__(self) -> None:
        self.at = time.time()
        self.positions: dict[FlowKey, int] = {}

    def _next(self, flow: FlowKey, payload: bytes, flags: int) -> CapturedPacket:
        self.at += 0.01
        position = self.positions.setdefault(flow, 5000)
        self.positions[flow] = position + len(payload)
        return packet(flow, self.at, position, payload, flags=flags)

    def send(self, message: bytes, flow: FlowKey = GAME) -> CapturedPacket:
        return self._next(flow, message, ACK)

    def lose(self, count: int = 50, flow: FlowKey = GAME) -> None:
        self.positions[flow] = self.positions.setdefault(flow, 5000) + count

    def flag(self, flags: int, flow: FlowKey = GAME) -> CapturedPacket:
        result = self._next(flow, b"", flags)
        if flags & SYN:
            self.positions[flow] += 1
        return result

    def wait(self, seconds: float) -> None:
        self.at += seconds


def make_hub() -> FrameHub:
    return FrameHub((8884, 8885, 8889), isolate=True)


def feed(hub: FrameHub, *packets: CapturedPacket) -> None:
    for item in packets:
        hub.feed(item.link_type, item.timestamp, item.data)
        hub.tick()


def drain(module: Any) -> list[Any]:
    items = []
    while (item := module.reader.poll(0)) is not None:
        items.append(item)
    return items


def split(items: list[Any]) -> tuple[list[Any], list[Any]]:
    notices = [item for item in items if isinstance(item, (ModuleInterrupted, ModuleResumed))]
    return [item for item in items if item not in notices], notices


def settle_gap(wire: Wire, hub: FrameHub, flow: FlowKey = GAME) -> None:
    """Two seconds on the next message shows that the hole will not be filled."""
    wire.wait(2.0)
    feed(hub, wire.send(raw_frame(FILLER, 20), flow))


# Dispatch -------------------------------------------------------------------


class Recorder(HubModule):
    def __init__(self, opcodes: set[int] | None = None, fail_at: int | None = None) -> None:
        self.name = "recorder"
        self._opcodes = None if opcodes is None else frozenset(opcodes)
        self.calls: list[Any] = []
        self.open: dict[int, FlowKey] | None = None
        self.frames = 0
        self.fail_at = fail_at
        self.error: BaseException | None = None
        self.end: list[BaseException | None] = []

    def opcodes(self) -> frozenset[int] | None:
        return self._opcodes

    def attached(self, hub: FrameHub, flows: Any) -> None:
        self.open = dict(flows)

    def on_flow_start(self, flow: FlowKey, generation: int) -> None:
        self.calls.append(("start", flow, generation))

    def on_frame(self, frame: BDOFrame) -> None:
        self.frames += 1
        if self.frames == self.fail_at:
            raise ZeroDivisionError("a bug in one module")
        context = frame.context
        self.calls.append(("frame", context.flow, context.flow_generation, frame.index,
                           frame.stream_sequence, context.timestamp, frame.message))

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        self.calls.append(("gap", flow, generation))

    def on_evicted(self, flow: FlowKey, generation: int) -> None:
        self.calls.append(("evicted", flow, generation))

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        self.calls.append(("close", flow, generation, cause))

    def failed(self, error: Exception) -> None:
        self.error = error

    def ended(self, error: BaseException | None) -> None:
        self.end.append(error)


def feed_raw(hub: FrameHub, packets: list[tuple[float, bytes]]) -> None:
    for at, data in packets:
        hub.feed(1, at, data)
        hub.tick()


def test_a_module_gets_the_same_frames_whatever_else_is_attached() -> None:
    rng = random.Random(7)
    selected = 0
    for _ in range(40):
        packets = random_capture(rng)
        everything = Recorder()
        hub = make_hub()
        hub.attach(everything)
        feed_raw(hub, packets)
        hub.finish()
        opcodes = sorted({int.from_bytes(call[6][3:5], "little")
                          for call in everything.calls if call[0] == "frame"})
        if len(opcodes) < 2:
            continue
        wanted = {opcodes[0]}
        expected = [call for call in everything.calls
                    if call[0] != "frame" or int.from_bytes(call[6][3:5], "little") in wanted]
        alone, shared, neighbour = Recorder(wanted), Recorder(wanted), Recorder({opcodes[1]})
        for modules in ([alone], [neighbour, shared]):
            hub = make_hub()
            for module in modules:
                hub.attach(module)
            feed_raw(hub, packets)
            hub.finish()
            # Frames nobody asked for are still counted.
            assert hub.messages == everything.frames
        assert alone.calls == shared.calls == expected
        selected += alone.frames
    assert selected > 30


def test_attach_and_detach_leave_the_others_untouched() -> None:
    rng = random.Random(11)
    for _ in range(25):
        packets = random_capture(rng)
        reference, stays = Recorder(), Recorder()
        alone, hub = make_hub(), make_hub()
        alone.attach(reference)
        hub.attach(stays)
        guests: list[Any] = []
        for at, data in packets:
            if rng.random() < 0.3:
                guest = Recorder({rng.randrange(0x10000)} if rng.random() < 0.5 else None)
                guests.append(hub.attach(guest))
            if guests and rng.random() < 0.3:
                hub.detach(guests.pop(rng.randrange(len(guests))))
            before = len(reference.calls)
            feed_raw(alone, [(at, data)])
            feed_raw(hub, [(at, data)])
            assert stays.calls[before:] == reference.calls[before:]
        assert stays.calls == reference.calls


def test_a_late_module_learns_the_open_connections_and_starts_with_the_next_packet() -> None:
    wire, hub = Wire(), make_hub()
    first = Recorder()
    hub.attach(first)
    feed(hub, wire.flag(SYN), wire.send(raw_frame(1, 20)), wire.flag(SYN, OTHER),
         wire.send(raw_frame(1, 20), OTHER), wire.flag(RST, OTHER))
    late = Recorder()
    slot = hub.attach(late)
    assert late.open == {1: GAME}
    feed(hub, wire.send(raw_frame(2, 20)))
    assert [call[6] for call in late.calls] == [raw_frame(2, 20)]
    assert late.calls[0][3] == 1  # Numbering is the stream's, not the module's.
    hub.detach(slot)
    feed(hub, wire.send(raw_frame(3, 20)))
    assert len(late.calls) == 1 and late.end == [None]
    with pytest.raises(ValueError, match="attached before"):
        hub.attach(late)


def test_a_failing_module_is_reported_and_the_others_continue() -> None:
    wire, hub = Wire(), make_hub()
    before, broken, after = Recorder(), Recorder(fail_at=2), Recorder()
    for module in (before, broken, after):
        hub.attach(module)
    feed(hub, *(wire.send(raw_frame(number, 20)) for number in range(5)))
    assert isinstance(broken.error, ZeroDivisionError) and broken.frames == 2
    assert before.calls == after.calls and before.frames == 5
    assert broken.end == []  # Failed, not detached.


def test_a_failing_feature_module_ends_its_reader_with_the_error(monkeypatch: pytest.MonkeyPatch) -> None:
    wire, hub = Wire(), make_hub()
    broken, healthy = XPModule(XP), RawModule()
    hub.attach(broken)
    hub.attach(healthy)
    feed(hub, wire.send(xp(100)))

    def bug(frame: BDOFrame) -> None:
        raise KeyError("a bug")

    monkeypatch.setattr(broken._tracker, "observe", bug)
    feed(hub, wire.send(xp(200)), wire.send(xp(300)))
    assert broken.status.state == "failed" and "a bug" in str(broken.status.reason)
    assert broken.reader.poll(0).current_xp == 100  # type: ignore[union-attr]
    with pytest.raises(KeyError, match="a bug"):
        broken.reader.poll(0)
    assert len(drain(healthy)) == 3


def test_a_standalone_hub_lets_the_error_through() -> None:
    wire = Wire()
    hub = FrameHub((8889,))
    hub.attach(Recorder(fail_at=1))
    with pytest.raises(ZeroDivisionError):
        feed(hub, wire.send(raw_frame(1, 20)))


def test_a_refused_packet_is_counted_and_its_bytes_become_a_gap() -> None:
    wire, hub = Wire(), make_hub()
    raw = RawModule()
    hub.attach(raw)
    feed(hub, wire.flag(SYN), wire.send(raw_frame(1, 40)))
    damaged = wire.send(raw_frame(2, 40))
    damaged.data = damaged.data[:-7]
    feed(hub, damaged, wire.send(raw_frame(3, 40)))
    settle_gap(wire, hub)
    readings, notices = split(drain(raw))
    assert hub.rejected == 1 and hub.tcp_gap_resets == 1
    assert [row.opcode for row in readings] == [1, 3, FILLER]
    assert [type(item) for item in notices] == [ModuleInterrupted, ModuleResumed]


# XP -------------------------------------------------------------------------


def started_xp(wire: Wire) -> tuple[FrameHub, XPModule]:
    hub, module = make_hub(), XPModule(XP)
    hub.attach(module)
    assert module.status.state == "waiting"
    feed(hub, wire.flag(SYN), wire.send(xp(100)), wire.send(xp(250)))
    assert [row.net_xp for row in drain(module)] == [0, 150]
    assert module.status.state == "tracking"
    return hub, module


def test_xp_starts_a_new_segment_after_a_gap() -> None:
    wire = Wire()
    hub, module = started_xp(wire)
    wire.lose()
    feed(hub, wire.send(xp(600)))
    settle_gap(wire, hub)
    feed(hub, wire.send(xp(640)))

    interrupted, resumed, baseline, gained = drain(module)

    assert isinstance(interrupted, ModuleInterrupted) and isinstance(resumed, ModuleResumed)
    assert (interrupted.module, interrupted.cause) == ("xp", "tcp_gap")
    # The finished segment keeps its own total, and nothing is added to it.
    assert interrupted.previous.reading.net_xp == 150
    assert module.status.previous.reading.net_xp == 150
    assert not resumed.connection_changed
    assert (baseline.current_xp, baseline.net_xp, baseline.delta_xp) == (600, 0, None)
    assert (gained.net_xp, gained.delta_xp) == (40, 40)
    assert module.status.state == "tracking"


def test_xp_ignores_a_gap_on_another_connection() -> None:
    wire = Wire()
    hub, module = started_xp(wire)
    feed(hub, wire.flag(SYN, OTHER), wire.send(raw_frame(1, 30), OTHER))
    wire.lose(flow=OTHER)
    feed(hub, wire.send(raw_frame(2, 30), OTHER))
    settle_gap(wire, hub, OTHER)
    assert hub.tcp_gap_resets == 1
    feed(hub, wire.send(xp(300)))
    assert [row.net_xp for row in drain(module)] == [200]


@pytest.mark.parametrize("ending", [FIN, RST, SYN])
def test_xp_says_the_connection_changed_after_a_reconnect(ending: int) -> None:
    wire = Wire()
    hub, module = started_xp(wire)
    closing = wire.flag(ending)
    feed(hub, closing)
    if ending != SYN:
        wire.positions[GAME] = 90_000
        feed(hub, wire.flag(SYN))
    assert module.status.state == "interrupted"
    feed(hub, wire.send(xp(5)))
    interrupted, resumed, baseline = drain(module)
    assert interrupted.cause == "connection_closed" and interrupted.previous.reading.net_xp == 150
    # A notice carries the time of the packet that caused it, not the one before.
    assert interrupted.observed_at == closing.timestamp
    assert resumed.connection_changed and resumed.observed_at == wire.at
    assert (baseline.net_xp, baseline.delta_xp) == (0, None)


def test_xp_recovers_from_an_eviction_without_taking_the_dropped_flow_as_baseline() -> None:
    wire = Wire()
    hub, module = started_xp(wire)
    # A hole with a message behind it: the eviction drains that message.
    wire.lose()
    feed(hub, wire.send(xp(400)))
    for port in range(64):
        feed(hub, wire.flag(SYN, FlowKey("192.0.2.1", 8884, "192.0.2.2", 50000 + port)))
    assert hub.evictions == 1
    notices = drain(module)
    assert [item.cause for item in notices] == ["flow_evicted"]
    assert module.status.state == "interrupted"
    wire.positions[GAME] = 70_000
    feed(hub, wire.flag(SYN), wire.send(xp(410)))
    resumed, baseline = drain(module)
    assert resumed.connection_changed and baseline.net_xp == 0


def test_a_loss_that_names_no_connection_interrupts_whoever_depends_on_one() -> None:
    wire = Wire()
    hub, module = started_xp(wire)
    idle, raw = XPModule(XP), RawModule()
    hub.attach(idle)
    hub.attach(raw)
    hub.lost_packets("the capture driver dropped 3 packets")
    feed(hub, wire.send(xp(300)))
    interrupted, resumed, baseline = drain(module)
    assert (interrupted.cause, interrupted.reason) == ("packet_loss", "the capture driver dropped 3 packets")
    # The same connection, but its history is incomplete.
    assert not resumed.connection_changed and baseline.net_xp == 0
    assert [row.net_xp for row in drain(idle)] == [0]  # Had nothing to interrupt.
    assert [type(item).__name__ for item in drain(raw)] == ["ModuleInterrupted", "ModuleResumed", "RawMessage"]


def test_repeated_breaks_report_one_interruption() -> None:
    wire = Wire()
    hub, module = started_xp(wire)
    for _ in range(3):
        hub.lost_packets("lost")
    assert len(drain(module)) == 1
    assert module.status.previous.reading.net_xp == 150


def test_no_xp_total_crosses_a_break() -> None:
    """Random damage: each segment's total is the gain seen inside it."""
    rng = random.Random(20261215)
    breaks = 0
    for _ in range(60):
        wire, hub, module = Wire(), make_hub(), XPModule(XP, queue_size=10_000)
        hub.attach(module)
        feed(hub, wire.flag(SYN))
        value = 1
        for _ in range(60):
            value += rng.randrange(1, 9)
            choice = rng.random()
            if choice < 0.05:
                wire.lose()
            elif choice < 0.08:
                feed(hub, wire.flag(rng.choice((FIN, RST))))
                wire.positions[GAME] = rng.randrange(1 << 31)
                feed(hub, wire.flag(SYN))
            elif choice < 0.11:
                hub.lost_packets("lost")
            elif choice < 0.2:
                wire.wait(2.0)
            feed(hub, wire.send(xp(value)))
        hub.finish()
        base = last = None
        for item in drain(module):
            if isinstance(item, ModuleInterrupted):
                assert base is not None and item.previous.reading.net_xp == last - base
                base = None
                breaks += 1
            elif not isinstance(item, ModuleResumed):
                if base is None:
                    assert item.net_xp == 0 and item.delta_xp is None
                    base = item.current_xp
                assert item.net_xp == item.current_xp - base
                last = item.current_xp
    assert breaks > 100


# Agris ----------------------------------------------------------------------


def test_agris_with_a_profile_continues_from_the_next_balance() -> None:
    wire, hub = Wire(), make_hub()
    module = AgrisModule(expected_maximum_points=100_000, layout=AGRIS)
    hub.attach(module)
    feed(hub, wire.flag(SYN), *(wire.send(data) for data in agris(99960, 99920)))
    wire.lose()
    feed(hub, *(wire.send(data) for data in agris(99800)))
    settle_gap(wire, hub)
    readings, notices = split(drain(module))
    assert [row.remaining_points for row in readings] == [99960, 99920, 99800]
    assert [item.cause for item in notices] == ["tcp_gap", "tcp_gap"]
    assert notices[0].previous.balance.remaining_points == 99920
    # Only its own opcode reaches the module, yet status counts every message.
    feed(hub, wire.send(raw_frame(1, 30)))
    assert module.status.detail.observed_frames == 3


def test_agris_discovery_learns_again_from_nothing() -> None:
    wire, hub = Wire(), make_hub()
    module = AgrisModule(expected_maximum_points=100_000, options=AgrisDiscoveryOptions(settle_seconds=0))
    hub.attach(module)
    values = [100_000 - 40 * step for step in range(1, 15)]
    feed(hub, wire.flag(SYN), *(wire.send(data) for data in agris(*values[:6])))
    assert [row.remaining_points for row in drain(module)] == values[4:6]
    # Discovery's evidence spans connections, so any gap restarts it.
    feed(hub, wire.flag(SYN, OTHER), wire.send(raw_frame(1, 30), OTHER))
    wire.lose(flow=OTHER)
    feed(hub, wire.send(raw_frame(2, 30), OTHER))
    settle_gap(wire, hub, OTHER)
    assert module.status.state == "interrupted"
    assert module.status.detail.status == "searching" and not module.status.detail.candidates
    feed(hub, *(wire.send(data) for data in agris(*values[6:12])))
    readings, notices = split(drain(module))
    assert [row.remaining_points for row in readings] == values[10:12]
    assert notices[0].previous.balance.remaining_points == values[5]


# Readers --------------------------------------------------------------------


def test_a_slow_reader_interrupts_only_its_own_module() -> None:
    wire, hub = Wire(), make_hub()
    slow, fast = XPModule(XP, queue_size=4), XPModule(XP)
    raw = RawModule(queue_size=4)
    for module in (slow, fast, raw):
        hub.attach(module)
    feed(hub, wire.flag(SYN), *(wire.send(xp(100 + step)) for step in range(10)))

    assert [row.net_xp for row in drain(fast)] == list(range(10))
    assert slow.status.state == raw.status.state == "interrupted"
    assert slow.reader.overflows == raw.reader.overflows == 1
    readings, notices = split(drain(slow))
    assert [row.net_xp for row in readings] == [0, 1, 2, 3]
    assert [item.cause for item in notices] == ["reader_overflow"]
    assert len(drain(raw)) == 5

    feed(hub, wire.send(xp(200)), wire.send(xp(201)))
    resumed, baseline, gained = drain(slow)
    assert isinstance(resumed, ModuleResumed) and not resumed.connection_changed
    assert (baseline.net_xp, gained.net_xp) == (0, 1)
    resumed, *messages = drain(raw)
    # Four were delivered, then six went missing; the count says how many.
    assert resumed.withheld == 6 and len(messages) == 2
    assert [row.net_xp for row in drain(fast)] == [100, 101]


@pytest.mark.parametrize("size", [1, 2, 3])
def test_the_smallest_queues_recover_once_they_are_read(size: int) -> None:
    wire, hub, module = Wire(), make_hub(), XPModule(XP, queue_size=size)
    hub.attach(module)
    for lap in range(3):
        feed(hub, *(wire.send(xp(100 + 10 * lap + step)) for step in range(size + 2)))
        assert module.status.state == "interrupted"
        readings, notices = split(drain(module))
        assert [row.net_xp for row in readings] == list(range(size))
        assert len(notices) == (1 if lap == 0 else 2)


def test_a_module_that_fails_while_ending_stays_isolated() -> None:
    class BadEnd(Recorder):
        def ended(self, error: BaseException | None) -> None:
            raise LookupError("a bug at the end")

    wire, hub = Wire(), make_hub()
    bad, worse, good = BadEnd(), BadEnd(), Recorder()
    slot = hub.attach(bad)
    hub.attach(worse)
    hub.attach(good)
    hub.detach(slot)
    feed(hub, wire.send(raw_frame(1, 20)))
    hub.close(None)
    assert isinstance(bad.error, LookupError) and isinstance(worse.error, LookupError)
    assert good.frames == 1 and good.end == [None]


@once
def test_reader_waits_until_an_item_an_end_or_the_timeout() -> None:
    reader: ModuleReader[int] = ModuleReader(2)
    started = time.monotonic()
    assert reader.poll(0.05) is None and time.monotonic() - started >= 0.05
    threading.Timer(0.05, reader.put, (7,)).start()
    assert reader.poll() == 7
    threading.Timer(0.05, reader.close, (ValueError("ended"),)).start()
    with pytest.raises(ValueError, match="ended"):
        reader.poll()
    for timeout in (-1, True, float("nan")):
        with pytest.raises(ValueError):
            reader.poll(timeout)
    with pytest.raises(ValueError):
        ModuleReader(0)


# Both cores -----------------------------------------------------------------


def normalised(source: Any, records: list[Any]) -> list[tuple[Any, ...]]:
    names = {source.frame: "frame", source.flow_start: "start", source.gap: "gap",
             source.evicted: "evicted", source.flow_close: "close", source.rejected: "rejected"}
    rows: list[tuple[Any, ...]] = []
    for record in records:
        if type(record).__name__ == "End":
            continue
        name = names[type(record)]
        rows.append((name, getattr(record, "generation", None), getattr(record, "frames_seen", None),
                     getattr(record, "cause", None) if name == "close" else None,
                     getattr(record, "resume_sequence", None),
                     source.to_frame(record, GAME).message if name == "frame" else None))
    return rows


@pytest.mark.skipif(not core_available(), reason="compiled frame core is not built")
@pytest.mark.parametrize("live", [False, True])
def test_both_sources_give_the_same_records_totals_and_deadlines(live: bool, core: str) -> None:
    if core == "python":
        pytest.skip("one run compares both")
    rng = random.Random(99)
    deadlines = idles = 0
    for _ in range(60):
        idle = rng.choice((None, 3.0))
        sources: list[Any] = [kind((8884, 8885, 8889), live=live, idle_seconds=idle)
                              for kind in (PythonFrameSource, RustFrameSource)]
        wanted = None if rng.random() < 0.5 else {rng.randrange(0x10000) for _ in range(3)}
        for source in sources:
            source.set_wanted(wanted)

        def same(step: Callable[[Any], list[Any]]) -> list[tuple[Any, ...]]:
            first, second = (normalised(source, step(source)) for source in sources)
            assert first == second
            assert sources[0].progress() == sources[1].progress()
            due = sources[0].next_deadline()
            assert due == (pytest.approx(sources[1].next_deadline()) if due is not None else
                           sources[1].next_deadline())
            return first

        for at, data in random_capture(rng):
            same(lambda source: source.feed(1, at, data))
            due = sources[0].next_deadline()
            if live and due is not None and rng.random() < 0.3:
                deadlines += 1
                # Nothing happens before the deadline; at it, something does.
                assert same(lambda source: source.service(due - 1e-3)) == []
                rows = same(lambda source: source.service(due + 1e-3))
                idles += sum(row[3] == "idle" for row in rows)
                assert sources[0].next_deadline() is None or sources[0].next_deadline() > due
        same(lambda source: source.finish())
    if live:
        assert deadlines > 30 and idles > 5


# The live owner -------------------------------------------------------------


class HubCapture(FakeCapture):
    """Started empty; the test plays the capture thread."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.stats = CaptureStats(received=0, dropped=0, interface_dropped=0)

    def start(self) -> None:
        self.running = True


@pytest.fixture
def captures(monkeypatch: pytest.MonkeyPatch) -> list[HubCapture]:
    made: list[HubCapture] = []

    def factory(**options: Any) -> HubCapture:
        made.append(HubCapture(**options))
        return made[-1]

    monkeypatch.setattr(live_module, "LivePacketCapture", factory)
    # The counters are read every second; no test should wait that out.
    monkeypatch.setattr(_observation_session, "_STATS_SECONDS", 0.05)
    return made


def until(condition: Callable[[], Any], seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.005)


# A loss while traffic keeps flowing -------------------------------------------


def busy_stream(wire: Wire, spacing: float, seconds: float = 6.0) -> tuple[list[CapturedPacket], float]:
    """A connection that loses one segment and then never pauses.

    Returns the packets and the capture time of the first one after the hole.
    """
    # A minute ahead of the wall clock, so no idle timer can expire the gap.
    wire.wait(60.0)
    packets = [wire.flag(SYN), wire.send(xp(100)), wire.send(xp(110))]
    wire.lose()
    lost_at = wire.at + spacing
    for step in range(round(seconds / spacing)):
        wire.wait(spacing - 0.01)
        packets.append(wire.send(xp(200 + step)))
    return packets, lost_at


@pytest.mark.parametrize("spacing", [0.2, 0.04, 0.01])
def test_a_lost_packet_is_reported_while_traffic_keeps_flowing(spacing: float) -> None:
    # Nobody calls service_gaps: the wire is never quiet.
    hub = FrameHub((8884, 8885, 8889), live=True, isolate=True)
    raw, tracker = RawModule(queue_size=10_000), XPModule(XP, queue_size=10_000)
    hub.attach(raw)
    hub.attach(tracker)
    wire = Wire()
    packets, lost_at = busy_stream(wire, spacing)
    feed(hub, *packets)

    messages, (interrupted, resumed) = split(drain(raw))
    # Everything that was sent arrives, also what waited behind the hole.
    assert len(messages) == len(packets) - 1 and hub.tcp_gap_resets == 1
    assert interrupted.cause == "tcp_gap"
    assert lost_at + 1.5 <= interrupted.observed_at <= lost_at + 1.5 + spacing + 1e-6
    assert resumed.observed_at == interrupted.observed_at
    readings, notices = split(drain(tracker))
    assert [type(item) for item in notices] == [ModuleInterrupted, ModuleResumed]
    assert notices[0].previous.reading.net_xp == 10
    after = readings[2:]
    assert len(after) == len(packets) - 3 and after[0].net_xp == 0
    assert after[-1].net_xp == len(after) - 1
    assert tracker.status.state == "tracking"


def test_a_late_retransmission_in_a_backlog_fills_the_hole() -> None:
    hub = FrameHub((8884, 8885, 8889), live=True, isolate=True)
    tracker = XPModule(XP, queue_size=10_000)
    hub.attach(tracker)
    wire = Wire()
    packets = [wire.flag(SYN), wire.send(xp(100))]
    missing, position = xp(110), wire.positions[GAME]
    wire.lose(len(missing))
    for step in range(34):
        wire.wait(0.03)
        packets.append(wire.send(xp(200 + step)))
    # 1.4 s after the hole opened; the whole backlog is read in one go.
    wire.wait(0.02)
    packets.append(packet(GAME, wire.at, position, missing, flags=ACK))
    for step in range(60):
        wire.wait(0.03)
        packets.append(wire.send(xp(300 + step)))
    feed(hub, *packets)
    readings, notices = split(drain(tracker))
    assert not notices and hub.tcp_gap_resets == 0
    assert len(readings) == len(packets) - 1 and tracker.status.state == "tracking"


def test_the_shared_live_hub_reports_the_loss_without_a_quiet_moment(captures: list[HubCapture]) -> None:
    hub = CaptureHub(live_options=LiveCaptureOptions(packet_queue_size=10_000))
    raw, tracker = RawModule(queue_size=10_000), XPModule(XP, queue_size=10_000)
    hub.attach(raw)
    hub.attach(tracker)
    wire = Wire()
    packets, lost_at = busy_stream(wire, 0.04)
    with hub:
        for item in packets:
            captures[0].callback(item)
        until(lambda: hub.health.packets_processed == len(packets))
        assert tracker.status.state == "tracking"
        health = hub.health
    messages, (interrupted, _) = split(drain(raw))
    assert len(messages) == len(packets) - 1 and health.tcp_gap_resets == 1
    assert lost_at + 1.5 <= interrupted.observed_at <= lost_at + 1.55
    assert [type(item) for item in split(drain(tracker))[1]] == [ModuleInterrupted, ModuleResumed]


def test_a_standalone_raw_session_counts_the_gap_and_continues(captures: list[HubCapture]) -> None:
    from bdo_toolkit.raw import LiveRawSession

    wire = Wire()
    packets, _ = busy_stream(wire, 0.04)
    session = LiveRawSession()
    with session:
        for item in packets:
            captures[0].callback(item)
        until(lambda: session.health.packets_processed == len(packets))
        assert session.health.tcp_gap_resets == 1 and session.error is None
        assert sum(1 for _ in iter(lambda: session.poll(0), None)) == len(packets) - 1


def test_a_standalone_xp_session_fails_at_the_gap_instead_of_stalling(
        captures: list[HubCapture], tmp_path: Any) -> None:
    from bdo_toolkit import load_opcode_profile
    from bdo_toolkit.xp import LiveXPSession, XPTrackingError
    from test_xp import profile_file

    wire = Wire()
    packets, _ = busy_stream(wire, 0.04)
    session = LiveXPSession(profile=load_opcode_profile(profile_file(tmp_path)))
    with pytest.raises(XPTrackingError, match="TCP gap detected"):
        with session:
            for item in packets:
                captures[0].callback(item)
            until(lambda: session.error is not None)
            session.raise_if_failed()
    assert session.status.status == "invalid" and session.health.tcp_gap_resets == 1


def test_a_standalone_agris_session_fails_at_the_gap_instead_of_stalling(captures: list[HubCapture]) -> None:
    from bdo_toolkit.agris import AgrisDetectionError, LiveAgrisSession

    wire = Wire()
    packets, _ = busy_stream(wire, 0.04)
    session = LiveAgrisSession(expected_maximum_points=100_000)
    with pytest.raises(AgrisDetectionError, match="TCP gap"):
        with session:
            for item in packets:
                captures[0].callback(item)
            until(lambda: session.error is not None)
            session.raise_if_failed()
    assert session.health.tcp_gap_resets == 1


def test_three_modules_share_one_live_capture(captures: list[HubCapture], tmp_path: Any, core: str) -> None:
    saved = tmp_path / "shared.pcap"
    hub = CaptureHub(save_pcap=saved)
    raw, tracker, balance = RawModule(), XPModule(XP), AgrisModule(expected_maximum_points=100_000, layout=AGRIS)
    hub.attach(raw)
    hub.attach(tracker)
    wire = Wire()
    sent = [wire.flag(SYN), wire.send(xp(100)), wire.send(agris(99960)[0]), wire.send(xp(140))]
    with hub:
        for item in sent:
            captures[0].callback(item)
        until(lambda: hub.health.packets_processed == 4)
        hub.attach(balance)
        captures[0].callback(wire.send(agris(99920)[0]))
        assert balance.reader.poll(5).remaining_points == 99920  # type: ignore[union-attr]
        hub.detach(balance)
        captures[0].callback(wire.send(xp(150)))
        until(lambda: hub.health.packets_processed == 6)
        assert hub.running
    assert balance.reader.closed
    assert len(drain(raw)) == 5 and raw.reader.closed
    assert [row.net_xp for row in drain(tracker)] == [0, 40, 50]
    health = hub.health
    assert health.capture_is_clean and health.core == core and health.messages_observed == 5
    assert health.to_dict()["packets_rejected"] == 0
    with pytest.raises(RuntimeError, match="has stopped"):
        hub.attach(RawModule())
    from bdo_toolkit.raw import replay_raw
    with replay_raw(saved) as replay:
        assert len(list(replay)) == 5


def test_attach_and_detach_under_load(captures: list[HubCapture]) -> None:
    hub = CaptureHub(live_options=LiveCaptureOptions(packet_queue_size=100_000))
    steady = RawModule(queue_size=1_000_000)
    hub.attach(steady)
    wire, total = Wire(), 6000
    packets = [wire.flag(SYN), *(wire.send(raw_frame(step % 7, 20 + step % 50)) for step in range(total))]
    with hub:
        def play() -> None:
            for step, item in enumerate(packets):
                captures[0].callback(item)
                if step % 20 == 0:
                    time.sleep(0.0005)

        player = threading.Thread(target=play)
        player.start()
        guests = 0
        while player.is_alive():
            guest = RawModule(queue_size=1_000_000)
            hub.attach(guest)
            hub.detach(guest)
            rows = [item for item in drain(guest) if not isinstance(item, (ModuleInterrupted, ModuleResumed))]
            # A contiguous piece of the stream, whatever its length.
            assert all(after.index == before.index + 1 for before, after in pairwise(rows))
            guests += 1
        player.join()
    assert guests > 20
    assert [row.index for row in drain(steady)] == list(range(total))


def test_a_packet_queue_overflow_is_a_loss_and_not_the_end(
    captures: list[HubCapture], monkeypatch: pytest.MonkeyPatch,
) -> None:
    hub = CaptureHub(live_options=LiveCaptureOptions(packet_queue_size=2))
    module = XPModule(XP)
    hub.attach(module)
    wire, gate, entered = Wire(), threading.Event(), threading.Event()
    observe = module.on_frame

    def held(frame: BDOFrame) -> None:
        entered.set()
        assert gate.wait(5)
        observe(frame)

    monkeypatch.setattr(module, "on_frame", held)
    with hub:
        captures[0].callback(wire.send(xp(100)))
        assert entered.wait(5)
        for value in (110, 120, 130):  # Two fit; the third is refused.
            captures[0].callback(wire.send(xp(value)))
        gate.set()
        until(lambda: module.status.state == "interrupted")
        assert hub.health.packet_queue_overflows == 1 and not hub.health.capture_is_clean
        # No later packet is needed for the module to learn about it.
        wire.positions[GAME] -= len(xp(130))
        captures[0].callback(wire.send(xp(500)))
        until(lambda: module.status.state == "tracking")
    *before, interrupted, resumed, baseline = drain(module)
    assert [row.net_xp for row in before] == [0, 10, 20]
    assert interrupted.cause == "packet_loss" and baseline.net_xp == 0


def test_driver_drops_interrupt_once_per_report(captures: list[HubCapture]) -> None:
    hub, module, wire = CaptureHub(), XPModule(XP), Wire()
    hub.attach(module)
    with hub:
        captures[0].callback(wire.send(xp(100)))
        assert module.reader.poll(5) is not None
        captures[0].stats = CaptureStats(received=10, dropped=4, interface_dropped=0)
        interrupted = module.reader.poll(5)
        assert isinstance(interrupted, ModuleInterrupted) and "dropped 4 packets" in interrupted.reason
        captures[0].callback(wire.send(xp(130)))
        assert isinstance(module.reader.poll(5), ModuleResumed)
        assert module.reader.poll(5).net_xp == 0  # type: ignore[union-attr]
        assert hub.running and hub.health.pcap_dropped == 4
        assert module.reader.poll(0.3) is None  # The unchanged counter is no new loss.


def test_a_backend_failure_reaches_every_reader(captures: list[HubCapture]) -> None:
    hub, module = CaptureHub(), RawModule()
    hub.attach(module)
    hub.start()
    captures[0].running = False
    with pytest.raises(CaptureIntegrityError, match="stopped unexpectedly"):
        module.reader.poll()
    with pytest.raises(CaptureIntegrityError):
        hub.stop()
    assert hub.stopped


def test_a_module_may_detach_itself_from_inside_a_packet(captures: list[HubCapture]) -> None:
    hub = CaptureHub()

    class OneShot(Recorder):
        def on_frame(self, frame: BDOFrame) -> None:
            super().on_frame(frame)
            hub.detach(self)

    once, steady, wire = OneShot(), RawModule(), Wire()
    hub.attach(once)
    hub.attach(steady)
    with hub:
        for number in range(3):
            captures[0].callback(wire.send(raw_frame(number, 20)))
        until(lambda: hub.health.packets_processed == 3)
    assert once.frames == 1 and len(drain(steady)) == 3


def test_an_idle_worker_sleeps_until_something_is_due(
    captures: list[HubCapture], monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The real timer: the test counts how often an idle worker wakes.
    monkeypatch.setattr(_observation_session, "_STATS_SECONDS", 1.0)
    hub, module = CaptureHub(), RawModule()
    hub.attach(module)
    idles: list[float] = []
    original = hub._idle

    def counted(now: float) -> None:
        idles.append(now)
        original(now)

    monkeypatch.setattr(hub, "_idle", counted)
    wire = Wire()
    with hub:
        time.sleep(1.2)
        assert len(idles) <= 3  # The old worker looked twenty times a second.
        # A hole is given up when its time comes, without any further packet.
        wire.at = time.time()
        captures[0].callback(wire.flag(SYN))
        captures[0].callback(wire.send(raw_frame(1, 20)))
        wire.lose()
        captures[0].callback(wire.send(raw_frame(2, 20)))
        sent = time.monotonic()
        assert module.reader.poll(5).opcode == 1  # type: ignore[union-attr]
        interrupted = module.reader.poll(5)
        assert isinstance(interrupted, ModuleInterrupted) and interrupted.cause == "tcp_gap"
        assert 1.3 < time.monotonic() - sent < 2.5
        # Stopping does not wait for a timer either.
        started = time.monotonic()
        hub.stop()
        assert time.monotonic() - started < 0.5


# Captured bytes -------------------------------------------------------------


@once
def test_the_sniffer_hands_over_bytes_and_filters_on_the_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    from scapy.layers.l2 import Ether

    from bdo_toolkit import _capture_runtime as runtime

    given: dict[str, Any] = {}

    class Sniffer:
        exception = thread = None
        running = False

        def __init__(self, **options: Any) -> None:
            given.update(options)

        def start(self) -> None:
            self.running = True
            given["started_callback"]()

        def stop(self, join: bool = True) -> None:
            self.running = False

    monkeypatch.setattr(runtime, "_new_async_sniffer", lambda **options: Sniffer(**options))
    monkeypatch.setattr(runtime, "_is_windows", lambda: False)
    received: list[Any] = []
    capture = runtime.LivePacketCapture(
        capture_options=LiveCaptureOptions(interface="test", local_ip="192.0.2.2", use_bpf=False),
        on_packet=received.append, captured_bytes=True)
    capture.start()
    wanted = packet(GAME, 5.0, 1, b"abc")
    foreign = packet(FlowKey("192.0.2.1", 8889, "192.0.2.9", 40000), 5.0, 1, b"abc")
    client = packet(FlowKey("192.0.2.2", 40000, "192.0.2.2", 443), 5.0, 1, b"abc")
    for item in (wanted, foreign, client, CapturedPacket(1, 5.0, b"short")):
        socket = SimpleNamespace(recv_raw=lambda item=item: (Ether, item.data, item.timestamp))
        for found in given["session"].recv(socket):
            assert isinstance(found, CapturedPacket)
            if given["lfilter"](found):
                given["prn"](found)
    assert [(item.link_type, item.timestamp, item.data) for item in received] == [(1, 5.0, wanted.data)]
    empty = SimpleNamespace(recv_raw=lambda: (Ether, None, None))
    assert list(given["session"].recv(empty)) == []
    untimed = SimpleNamespace(recv_raw=lambda: (Ether, b"x", None))
    assert abs(next(iter(given["session"].recv(untimed))).timestamp - time.time()) < 5
    capture.stop()


@pytest.mark.parametrize("suffix", [".pcap", ".pcapng"])
@pytest.mark.parametrize("link_type", [1, 0, 101])
@once
def test_the_writer_keeps_bytes_times_and_link_type(tmp_path: Any, suffix: str, link_type: int) -> None:
    from scapy.utils import RawPcapNgReader, RawPcapReader

    from bdo_toolkit._captured_packets import open_captured_packet_writer

    path = tmp_path / f"saved{suffix}"
    writer = open_captured_packet_writer(path)
    packets = [CapturedPacket(link_type, at, bytes([n]) * (n + 1))
               for n, at in enumerate((1_765_000_000.123456, 1_765_000_000.9999996, 1_765_000_002.0))]
    for item in packets:
        writer.write(item)
    if suffix == ".pcap":  # Usable without a normal stop.
        with RawPcapReader(str(path)) as reader:
            assert len(list(reader)) == 3
    with pytest.raises(ValueError, match="link types"):
        writer.write(CapturedPacket(link_type + 7, 1.0, b"x"))
    writer.close()
    with RawPcapReader(str(path)) as reader:
        found = []
        for data, meta in reader:
            if isinstance(reader, RawPcapNgReader):
                found.append((meta.linktype, ((meta.tshigh << 32) + meta.tslow) / meta.tsresol, data))
            else:
                found.append((reader.linktype, meta.sec + meta.usec / 1e6, data))
    assert [(kind, data) for kind, _, data in found] == [(link_type, item.data) for item in packets]
    assert all(abs(at - item.timestamp) < 2e-6 for (_, at, _), item in zip(found, packets, strict=True))


@pytest.mark.parametrize("suffix", [".pcap", ".pcapng"])
def test_a_capture_without_packets_leaves_a_readable_file(tmp_path: Any, suffix: str) -> None:
    from bdo_toolkit._captured_packets import open_captured_packet_writer
    from bdo_toolkit.raw import replay_raw

    path = tmp_path / f"empty{suffix}"
    open_captured_packet_writer(path).close()
    with replay_raw(path) as replay:
        assert list(replay) == []
