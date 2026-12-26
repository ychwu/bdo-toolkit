"""One framed packet stream shared by several feature modules (private).

``FrameHub`` owns reassembly and framing on the process's core and hands each
whole frame to the modules that asked for its opcode. It has no thread and no
adapter: a replay drives it from a file, a live owner from its decode thread.

Two ways to run it:

- ``isolate=False``, one module, for a standalone session or replay. Whatever
  the module raises reaches the caller, so the session fails closed.
- ``isolate=True``, for a shared hub. A module that raises is marked failed
  and fed no more; the others continue. A packet the core refuses is counted
  and the lost bytes appear as an ordinary gap.

Nothing here is thread-safe except ``ModuleReader``. ``CaptureHub`` runs
attach and detach on the decode thread, between packets.
"""

from __future__ import annotations

import math
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from threading import Condition
from typing import Any, Literal

from ._frame_sources import FrameSource, open_frame_source
from ._protocol import BDOFrame, FlowKey

# The longest wait on the caller's own thread. Deliveries, errors and the end
# of the session wake it at once; only Ctrl+C may have to wait this long, on
# Windows with a Python whose lock waits a signal cannot interrupt.
CALLER_WAIT_SECONDS = 0.25

type Connection = tuple[FlowKey, int]
type ModuleState = Literal["waiting", "tracking", "interrupted", "failed"]
type BreakCause = Literal[
    "tcp_gap", "flow_evicted", "connection_closed", "packet_loss", "reader_overflow", "rejected",
    "profile_changed", "capture_restarted", "failed",
]


class HubModule:
    """What a feature implements to receive frames. Every method is optional.

    All calls come from the one thread that drives the hub, in stream order.
    A flow is identified by its addresses and ``generation``, which is unique
    per connection lifetime.
    """

    name = "module"
    # A module serves one attachment; set by the hub.
    used = False
    # True for a module whose ``opcodes()`` can grow to every message
    # because of a frame it received. A capture thread that runs ahead then
    # delivers every message after such a frame until the hub has seen that
    # the module did not ask, so "from the next packet on" stays exact.
    widens = False

    def opcodes(self) -> frozenset[int] | None:
        """The opcodes to receive; ``None`` for every frame.

        Asked again whenever the module calls ``FrameHub.refresh``.
        """
        return None

    def windows(self) -> Mapping[int, int]:
        """Opcode to count: after a frame with that opcode, the next
        ``count`` frames of its connection are also received. A window ends
        at lost bytes and with its connection. Read once, at attachment."""
        return {}

    def attached(self, hub: FrameHub, flows: Mapping[int, FlowKey]) -> None:
        """Attached; ``flows`` are the connections already open."""

    def on_flow_start(self, flow: FlowKey, generation: int) -> None: ...

    def on_frame(self, frame: BDOFrame) -> None: ...

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        """Bytes of this connection were lost; framing restarts after them."""

    def on_evicted(self, flow: FlowKey, generation: int) -> None:
        """The flow limit drops this connection; its close follows."""

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        """``cause`` is fin, rst, reopened, idle, evicted or finish (end of input)."""

    def on_loss(self, reason: str) -> None:
        """Packets were lost before framing; no connection can be named."""

    def on_restart(self, reason: str) -> None:
        """The capture was lost and is opened again; a close of every open
        connection follows, and nothing from before continues."""

    def on_tick(self, now: float) -> None:
        """After every packet, and on the owner's clock while idle."""

    def next_tick(self) -> float | None:
        """When the module needs a tick even if no packet arrives."""
        return None

    def refresh_status(self) -> None:
        """Publish status for other threads, after a packet that touched it."""

    def failed(self, error: Exception) -> None:
        """The hub stopped feeding this module because it raised ``error``.

        Must not raise itself.
        """

    def ended(self, error: BaseException | None) -> None:
        """Detached, or the capture is over; ``error`` is what ended it."""


class ModuleSlot:
    """One attached module."""

    def __init__(self, module: HubModule, isolate: bool) -> None:
        self.module = module
        self.opcodes = module.opcodes()
        self.windows = {opcode: count for opcode, count in module.windows().items() if count > 0}
        # Messages left in this module's window, by connection, and the
        # dispatch that last gave it a trigger there.
        self.left: dict[int, int] = {}
        self.trigger_call: dict[int, int] = {}
        self.error: Exception | None = None
        self.attached = True
        self._isolate = isolate

    def call(self, action: Callable[..., None], *args: Any) -> bool:
        """Run one module call; False when it just failed."""
        if not self._isolate:
            action(*args)
            return True
        try:
            action(*args)
        except Exception as exc:
            self.error = exc
            self.module.failed(exc)
            return False
        return True


class FrameHub:
    """Frames one capture and dispatches it; see the module docstring."""

    def __init__(self, ports: Iterable[int], *, live: bool = False, isolate: bool = False,
                 idle_seconds: float | None = None) -> None:
        self._idle_seconds = idle_seconds
        # Connections numbered so far, over every source this hub has had.
        self._generations = 0
        self._source: FrameSource = open_frame_source(ports, live=live, idle_seconds=idle_seconds)
        self.core = self._source.core
        self.server_ports = self._source.server_ports
        # Frames found, wanted or not, up to the record being dispatched.
        self.messages = 0
        self.tcp_gap_resets = 0
        self.evictions = 0
        self.rejected = 0
        # The latest packet time, or the owner's clock when that is later.
        self.clock = 0.0
        # When the record being dispatched was seen: its packet's capture
        # time, or the owner's clock for a timer that ran without a packet.
        self.observed_at = 0.0
        # Where the stream resumes after the gap being reported.
        self.gap_resume = 0
        self._live = self.live = live
        # A capture thread of the compiled core feeds the source directly;
        # set by the owner of that capture.
        self.captured = False
        # Called after everything one captured packet released was dispatched.
        self.after_packet: Callable[[], None] | None = None
        # The core a compiled capture feeds and whether it widens delivery;
        # the last packet dispatched while it did, until the core is told.
        self._widening: tuple[Any, bool] = (None, False)
        self._narrow: int | None = None
        # The count and clock of what the last take from a compiled capture
        # returned. The capture goes on framing after a take, so the core's
        # own progress may be ahead of everything dispatched so far.
        self._taken: tuple[int, float | None] | None = None
        # While a batch of a widened core is dispatched: the opcodes that
        # were wanted before its packet, or ``None`` for no limit.
        self._owed: frozenset[int] | None = None
        # Whether the owner ticks the modules after every packet; a compiled
        # capture then ticks them wherever those packets moved the clock.
        self.packet_ticks = True
        self._isolate = isolate
        self._flows: dict[int, FlowKey] = {}
        self._slots: tuple[ModuleSlot, ...] = ()
        self._by_opcode: dict[int, tuple[ModuleSlot, ...]] = {}
        self._everything: tuple[ModuleSlot, ...] = ()
        self._windowed: tuple[ModuleSlot, ...] = ()
        # Of the frame being dispatched: does it repeat bytes its connection
        # already passed, and the latest time of any frame of that
        # connection, received by a module or not.
        self.frame_behind = False
        self.flow_latest = 0.0
        # One per call of the source that can frame: a packet, a service,
        # the finish.
        self._call = 0
        # What the modules were last ticked with, on a compiled capture.
        self._ticked: tuple[int, float] = (0, 0.0)
        self._source.set_wanted(())

    # Membership -----------------------------------------------------------

    def attach(self, module: HubModule) -> ModuleSlot:
        """Start feeding ``module`` from the next packet on."""
        if module.used:
            raise ValueError(f"the {module.name} module was attached before; create a new one")
        slot = ModuleSlot(module, self._isolate)
        module.used = True
        self._slots += (slot,)
        self._rebuild()
        self._run(slot, module.attached, self, dict(self._flows))
        self._run(slot, module.refresh_status)
        return slot

    def detach(self, slot: ModuleSlot) -> None:
        """Stop feeding a module. Harmless when it already stopped."""
        slot.attached = False
        if slot in self._slots:
            self._slots = tuple(other for other in self._slots if other is not slot)
            self._rebuild()
            if slot.error is None:
                slot.call(slot.module.ended, None)

    def refresh(self, module: HubModule) -> None:
        """``module`` wants other opcodes from the next packet on."""
        for slot in self._slots:
            if slot.module is module:
                opcodes = module.opcodes()
                if opcodes != slot.opcodes:
                    slot.opcodes = opcodes
                    self._rebuild()

    def remove(self, module: HubModule) -> None:
        """Detach by module; harmless when it is not attached."""
        for slot in self._slots:
            if slot.module is module:
                self.detach(slot)

    def restart(self, reason: str) -> None:
        """The capture underneath was lost and is being opened again.

        Every module is told once, every open connection is closed towards
        the modules (cause ``restart``), and reassembly starts from nothing.
        Connection generations and the frame count go on from where they
        were, so nothing after the restart can be taken for something before.
        """
        self._notify("on_restart", reason)
        for generation, flow in list(self._flows.items()):
            self._notify("on_flow_close", flow, generation, "restart")
        self._flows.clear()
        for slot in self._slots:
            slot.left.clear()
            slot.trigger_call.clear()
        self._source = open_frame_source(self.server_ports, live=self._live, idle_seconds=self._idle_seconds,
                                         generations=self._generations, frames=self.messages)
        # The new core counts its packets from nothing.
        self._narrow = None
        self._taken = None
        self._rebuild()
        for slot in self._slots:
            self._run(slot, slot.module.refresh_status)

    def close(self, error: BaseException | None) -> None:
        """The capture is over; tell every module still attached."""
        slots, self._slots = self._slots, ()
        # The modules first: a core that has failed raises on every call,
        # and each reader must still be closed.
        for slot in slots:
            slot.attached = False
            slot.call(slot.module.ended, error)
        try:
            self._rebuild()
        except Exception:
            if error is None:
                raise

    def _rebuild(self) -> None:
        everything = tuple(slot for slot in self._slots if slot.opcodes is None)
        wanted: set[int] = set()
        for slot in self._slots:
            wanted.update(slot.opcodes or ())
        self._by_opcode = {
            opcode: tuple(slot for slot in self._slots if slot.opcodes is None or opcode in slot.opcodes)
            for opcode in wanted
        }
        self._everything = everything
        self._windowed = tuple(slot for slot in self._slots if slot.windows)
        # Framing never depends on these; they only save copies. The source
        # delivers the widest window any module asked for, and each module
        # is given its own.
        self._source.set_wanted(None if everything else wanted)
        self._sync_widening()
        widest: dict[int, int] = {}
        for slot in self._windowed:
            for opcode, count in slot.windows.items():
                widest[opcode] = max(count, widest.get(opcode, 0))
        self._source.set_windows(tuple(widest.items()))

    def _run(self, slot: ModuleSlot, action: Callable[..., None], *args: Any) -> None:
        if slot.attached and not slot.call(action, *args):
            self.detach(slot)

    # A capture thread of the compiled core -----------------------------------

    @property
    def capture_core(self) -> Any:
        """What a compiled capture feeds: the frame core of the source in
        use, or ``None`` on the Python core. A new one after ``restart``."""
        return getattr(self._source, "capture_core", None)

    def _sync_widening(self) -> None:
        core = self.capture_core
        if not self.captured or core is None:
            return
        widening = any(slot.module.widens for slot in self._slots)
        if (core, widening) != self._widening:
            core.set_widening(widening)
            self._widening = (core, widening)

    def take(self, timeout: float, guard: Any = None) -> bool:
        """Wait up to ``timeout`` seconds for what a compiled capture framed
        and dispatch it. True when the time passed and the wire was quiet.
        ``guard`` is a lock to hold while dispatching, not while waiting."""
        core = self.capture_core
        self._sync_widening()
        if self._narrow is not None:
            # Everything up to that packet is dispatched and ticked. Unless
            # a widening module wants every message now, the core may go
            # back to what is wanted; a later packet that widened keeps it.
            if not any(slot.module.widens and slot.opcodes is None for slot in self._slots):
                core.narrow(self._narrow)
            self._narrow = None
        batches, quiet, self._taken = core.take(timeout)
        if batches:
            if guard is None:
                self._dispatch_batches(batches)
            else:
                with guard:
                    self._dispatch_batches(batches)
        return bool(quiet)

    def caught_up(self) -> None:
        """After ``take``, when packets were captured since the last call:
        the count and clock every packet used to bring. The caller ticks.

        They are those of the packets that take covered, never of what the
        capture has framed since: a module must not be given a time ahead
        of the frames it has seen."""
        self._advance_to_taken()
        self._ticked = (self.messages, self.clock)

    @property
    def take_moved(self) -> bool:
        """Whether the last take covered packets whose count or clock the
        modules were not ticked with yet."""
        if self._taken is None:
            return False
        messages, latest = self._taken
        return messages > self._ticked[0] or (latest is not None and latest > self._ticked[1])

    def _advance_to_taken(self) -> None:
        if self._taken is not None:
            messages, latest = self._taken
            self.messages = max(self.messages, messages)
            if latest is not None and latest > self.clock:
                self.clock = latest

    def _dispatch_batches(self, batches: list[Any]) -> None:
        """Each batch is one call the capture thread made on the core: a
        packet, or the service that packet's own time made due."""
        after, first = self.after_packet, True
        widening = self._widening[1]
        if widening and batches:
            self._narrow = batches[-1][6]
        for timestamp, service, clock, frames, records, rejected, _ in batches:
            if after is not None and not service and not first:
                after()
            first = False
            if not service and clock is not None and (
                    frames > self._ticked[0] or clock > self._ticked[1]):
                # Packets since the last batch moved the count or the clock.
                # The modules get the tick those packets would have brought,
                # before anything of this one.
                self.messages = max(self.messages, frames)
                self.clock = max(self.clock, clock)
                self._ticked = (self.messages, self.clock)
                if self.packet_ticks:
                    self.tick()
            if timestamp > self.observed_at:
                self.observed_at = timestamp
            if widening:
                # A widened core delivers more than was wanted when it
                # framed this packet. What the modules wanted before the
                # packet decides, as it does when a packet is fed.
                self._owed = None if self._everything else frozenset(self._by_opcode)
            try:
                if rejected is None:
                    self._dispatch(records)
                else:
                    self._dispatch(records, rejected[0], rejected[1])
            finally:
                self._owed = None
        if after is not None and batches:
            after()

    def hold_capture(self) -> None:
        """Keep a compiled capture off the core and dispatch what it framed:
        whatever is set until ``release_capture`` applies from exactly the
        next packet on."""
        if self.captured:
            self.capture_core.hold()
            self.take(0.0)

    def release_capture(self) -> None:
        if self.captured:
            self.capture_core.release()

    def wake(self) -> None:
        """Make a waiting ``take`` return; from any thread."""
        if self.captured:
            self.capture_core.wake()

    # Input ----------------------------------------------------------------

    def feed(self, link_type: int, timestamp: float, data: bytes) -> None:
        """One captured packet."""
        source = self._source
        if timestamp > self.observed_at:
            self.observed_at = timestamp
        records = source.feed(link_type, timestamp, data)
        if records:
            self._dispatch(records, link_type, data)
        if self._live:
            # A live gap otherwise expires only when the owner finds the wire
            # quiet, which never happens under steady traffic. Packets arrive
            # in capture order, so this packet's own capture time proves the
            # deadline passed on the wire; a backlog read late proves nothing
            # more than that.
            due = source.next_deadline()
            if due is not None and due <= timestamp:
                self._dispatch(source.service(timestamp))
        self._advance()

    def service_gaps(self, now: float) -> int:
        """Expire gaps on the owner's clock; live owners only."""
        before = self.tcp_gap_resets
        core = self.capture_core if self.captured else None
        if core is not None:
            # What the capture framed comes first, with its own times.
            self.take(0.0)
        self.clock = max(self.clock, now)
        self.observed_at = max(self.observed_at, now)
        if core is not None:
            batches, self._taken = core.service_batches(now)
            self._dispatch_batches(batches)
            self._advance_to_taken()
        else:
            self._dispatch(self._source.service(now))
            self._advance()
        return self.tcp_gap_resets - before

    def tick(self, now: float | None = None) -> None:
        """Give every module the time; then let them publish their status."""
        if now is not None:
            self.clock = max(self.clock, now)
        for slot in self._slots:
            self._run(slot, slot.module.on_tick, self.clock)
            self._run(slot, slot.module.refresh_status)

    def lost_packets(self, reason: str) -> None:
        """Packets were lost before they could be fed."""
        self._notify("on_loss", reason)
        for slot in self._slots:
            self._run(slot, slot.module.refresh_status)

    def finish(self) -> None:
        """End of input: drain every connection."""
        if self.captured:
            self._dispatch_batches(self.capture_core.finish_batches())
        else:
            self._dispatch(self._source.finish())
        self._advance()
        self.tick()

    def next_deadline(self) -> float | None:
        """When ``service_gaps`` and ``tick`` are next needed without traffic."""
        due = [self._source.next_deadline()]
        for slot in self._slots:
            self._run(slot, lambda module: due.append(module.next_tick()), slot.module)
        return min((moment for moment in due if moment is not None), default=None)

    def _advance(self) -> None:
        self.messages, latest = self._source.progress()
        if latest is not None and latest > self.clock:
            self.clock = latest

    def _dispatch(self, records: list[Any], link_type: int = 1, data: bytes = b"") -> None:
        source, flows = self._source, self._flows
        self._call += 1
        frame_type = source.frame
        owed = self._owed
        for record in records:
            kind = type(record)
            if kind is frame_type:
                self.messages = record.frames_seen
                targets = self._by_opcode.get(record.opcode, self._everything)
                if owed is not None and record.opcode not in owed:
                    targets = ()
                if self._windowed:
                    targets = self._with_windows(record, targets)
                if targets:
                    self.frame_behind, self.flow_latest = record.behind, record.flow_latest
                    frame = source.to_frame(record, flows[record.generation])
                    for slot in targets:
                        self._run(slot, slot.module.on_frame, frame)
            elif kind is source.flow_start:
                flow = FlowKey(record.source_ip, record.source_port,
                               record.destination_ip, record.destination_port)
                flows[record.generation] = flow
                if record.generation > self._generations:
                    self._generations = record.generation
                self._notify("on_flow_start", flow, record.generation)
            elif kind is source.gap:
                self.messages = record.frames_seen
                self.tcp_gap_resets += 1
                self.gap_resume = record.resume_sequence
                for slot in self._windowed:
                    slot.left.pop(record.generation, None)
                self._notify("on_gap", flows[record.generation], record.generation)
            elif kind is source.evicted:
                self.messages = record.frames_seen
                self.evictions += 1
                self._notify("on_evicted", flows[record.generation], record.generation)
            elif kind is source.flow_close:
                self.messages = record.frames_seen
                flow = flows.pop(record.generation)
                for slot in self._windowed:
                    slot.left.pop(record.generation, None)
                    slot.trigger_call.pop(record.generation, None)
                self._notify("on_flow_close", flow, record.generation, record.cause)
            elif kind is source.rejected:
                if not self._isolate:
                    raise source.rejection(record, link_type, data)
                self.rejected += 1

    def _with_windows(self, record: Any, targets: tuple[ModuleSlot, ...]) -> tuple[ModuleSlot, ...]:
        """Count each module's own window; add the modules this frame is in.

        The source counts the same way for the widest window, so every
        frame inside a module's window reaches here whatever else is
        attached, and a module's frames do not depend on its neighbours.
        Besides the count, whatever the same call frames after a trigger is
        inside: the module cannot ask for more until the call returns.
        """
        generation, opcode = record.generation, record.opcode
        call = self._call
        inside: list[ModuleSlot] = []
        for slot in self._windowed:
            left = slot.left.get(generation, 0)
            if (left or slot.trigger_call.get(generation) == call) and slot not in targets:
                inside.append(slot)
            if left and not record.behind:
                left -= 1
            after = slot.windows.get(opcode, 0)
            if after:
                slot.trigger_call[generation] = call
                if after > left:
                    left = after
            if left:
                slot.left[generation] = left
            else:
                slot.left.pop(generation, None)
        if not inside:
            return targets
        return tuple(slot for slot in self._slots if slot in targets or slot in inside)

    def _notify(self, method: str, *args: Any) -> None:
        for slot in self._slots:
            self._run(slot, getattr(slot.module, method), *args)


# Modules on a shared hub ----------------------------------------------------


@dataclass(frozen=True)
class ModuleInterrupted:
    """The module's data has a break; nothing is carried across it.

    ``previous`` is the module's own last status before the break, so the
    interrupted stretch stays readable as a result of its own.
    """

    module: str
    cause: BreakCause
    reason: str
    observed_at: float
    previous: Any = None


@dataclass(frozen=True)
class ModuleResumed:
    """The module found a reliable starting point again; its data follows.

    ``connection_changed`` means the game connection is not the one from
    before the break, so the character may differ too. ``withheld`` counts
    the messages dropped while the reader was behind (Raw only).
    """

    module: str
    cause: BreakCause
    observed_at: float
    connection_changed: bool = False
    withheld: int = 0


@dataclass(frozen=True)
class ModuleStatus:
    """Whether a module's data can be trusted now and, if not, why."""

    state: ModuleState
    reason: str | None = None
    # The feature's own current status, and its last one before the latest break.
    detail: Any = None
    previous: Any = None


class ModuleReader[R]:
    """A module's own bounded queue to its one consumer, on any thread.

    A full queue does not stop the capture: ``put`` refuses, the module
    reports an interruption, and the queue takes readings again once the
    consumer has worked off half of it. Break notices are always accepted and
    do not count against the bound; without readings there are at most two.
    """

    def __init__(self, limit: int, announce: Callable[[], None] | None = None) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("queue_size must be a positive integer")
        self._limit = limit
        # Called once for every item taken in, after it is queued: an owner
        # that reads several readers in arrival order keeps that order here.
        self._announce = announce
        self._items: deque[R | ModuleInterrupted | ModuleResumed] = deque()
        self._readings = 0  # How many of the items are readings.
        self._changed = Condition()
        self._full = self._closed = False
        self._error: BaseException | None = None
        self.overflows = 0

    def put(self, item: R) -> bool:
        with self._changed:
            if self._readings >= self._limit:
                self._full = True
                self.overflows += 1
                return False
            self._readings += 1
            self._items.append(item)
            self._changed.notify()
        if self._announce is not None:
            self._announce()
        return True

    def notice(self, item: ModuleInterrupted | ModuleResumed) -> None:
        with self._changed:
            self._items.append(item)
            self._changed.notify()
        if self._announce is not None:
            self._announce()

    def ready(self) -> bool:
        """False while the consumer still has to catch up after a refusal."""
        if self._full and self._readings <= self._limit // 2:
            self._full = False
        return not self._full

    def close(self, error: BaseException | None = None) -> None:
        """No more items. ``error`` is raised after the queued ones."""
        with self._changed:
            if not self._closed:
                self._closed, self._error = True, error
            self._changed.notify_all()
        if self._announce is not None:
            self._announce()

    @property
    def closed(self) -> bool:
        """Closed and read to the end."""
        with self._changed:
            return self._closed and not self._items

    def poll(self, timeout: float | None = None) -> R | ModuleInterrupted | ModuleResumed | None:
        """The next item; ``None`` after ``timeout`` or at the end."""
        if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                                    or not math.isfinite(timeout) or timeout < 0):
            raise ValueError("timeout must be finite and nonnegative")
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._changed:
            while not self._items:
                if self._closed:
                    if self._error is not None:
                        raise self._error
                    return None
                remaining = CALLER_WAIT_SECONDS if deadline is None else deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._changed.wait(min(remaining, CALLER_WAIT_SECONDS))
            item = self._items.popleft()
            if not isinstance(item, (ModuleInterrupted, ModuleResumed)):
                self._readings -= 1
            return item


class SharedModule[R](HubModule):
    """A module that recovers by itself; the base of the three features.

    Subclasses decode frames, call ``publish`` for each reading and
    ``interrupt`` at each break. ``restart`` must drop everything learned
    before the break.
    """

    # Whether ``ModuleResumed.withheld`` is filled in.
    counts_withheld = False

    def __init__(self, name: str, queue_size: int) -> None:
        self.name = name
        self.reader: ModuleReader[R] = ModuleReader(queue_size)
        self._hub: FrameHub | None = None
        self._state: ModuleState = "waiting"
        self._reason: str | None = None
        self._cause: BreakCause = "tcp_gap"
        self._previous: Any = None
        self._connection: Connection | None = None
        self._withheld = 0
        self._overflowed = False
        self._handed_over = False
        self._status = ModuleStatus("waiting")

    # For subclasses -------------------------------------------------------

    def detail(self) -> Any:
        """The feature's own current status."""
        return None

    def restart(self) -> None:
        """Forget everything from before a break."""

    @property
    def hub(self) -> FrameHub:
        assert self._hub is not None
        return self._hub

    def publish(self, reading: R, connection: Connection | None = None) -> None:
        """Deliver one reading; the first one after a break resumes."""
        if self._overflowed:
            return
        if self._state == "interrupted":
            self.reader.notice(ModuleResumed(
                self.name, self._cause, self.hub.observed_at,
                connection_changed=connection != self._connection, withheld=self._withheld))
            self._withheld = 0
        self._state, self._reason = "tracking", None
        self._connection = connection
        if not self.reader.put(reading):
            # Handled by settle(), once the decoder is out of this frame.
            self._overflowed = True

    def settle(self) -> None:
        """After feeding the decoder: turn a full queue into an interruption."""
        if self._overflowed:
            self._overflowed = False
            self._withheld = int(self.counts_withheld)
            self.interrupt("reader_overflow", "the reader fell behind its queue; readings were dropped")

    def interrupt(self, cause: BreakCause, reason: str, previous: Any = None) -> None:
        """Report a break once, and start over.

        ``previous`` replaces the current detail when the decoder has
        already withdrawn it.
        """
        if self._state != "interrupted":
            self._state, self._reason, self._cause = "interrupted", reason, cause
            self._previous = self.detail() if previous is None else previous
            self.reader.notice(ModuleInterrupted(self.name, cause, reason, self.hub.observed_at, self._previous))
        self.restart()

    def on_restart(self, reason: str) -> None:
        self.break_now("capture_restarted", reason)

    def break_now(self, cause: BreakCause, reason: str) -> None:
        """A break decided by the owner, not seen in the stream."""
        self.interrupt(cause, reason)

    @property
    def broken(self) -> tuple[BreakCause, str, Any, Connection | None]:
        """The break the module is in: cause, reason, the last status, and
        the connection its readings came from."""
        return self._cause, self._reason or "", self._previous, self._connection

    # For the hub and its owner --------------------------------------------

    def attached(self, hub: FrameHub, flows: Mapping[int, FlowKey]) -> None:
        self._hub = hub
        self.restart()

    def refresh_status(self) -> None:
        if self._state != "failed":
            self._status = ModuleStatus(self._state, self._reason, self.detail(), self._previous)

    def failed(self, error: Exception) -> None:
        self._state, self._reason = "failed", f"{type(error).__name__}: {error}"
        self._status = ModuleStatus(self._state, self._reason, None, self._previous)
        self.reader.close(error)

    def ended(self, error: BaseException | None) -> None:
        if not self._handed_over:
            self.reader.close(error)

    def hand_over(self) -> None:
        """Another module takes this one's reader: detaching will not end it."""
        self._handed_over = True

    def adopt(self, reader: ModuleReader[R], cause: BreakCause, reason: str, previous: Any,
              connection: Connection | None, observed_at: float) -> None:
        """Before attachment: continue ``reader`` from inside a reported break.

        The first reading sends ``ModuleResumed`` for ``cause``.
        """
        self.reader = reader
        self._state, self._reason, self._cause, self._previous = "interrupted", reason, cause, previous
        self._connection = connection
        self._status = ModuleStatus("interrupted", reason, None, previous)

    @property
    def status(self) -> ModuleStatus:
        """The latest published status; safe from any thread."""
        return self._status
