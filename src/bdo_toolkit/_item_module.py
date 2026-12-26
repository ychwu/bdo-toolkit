"""The item decoder on a shared hub: it reports breaks and recovers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ._hub import BreakCause, Connection, FrameHub, ModuleReader, SharedModule
from ._protocol import BDOFrame, FlowKey
from .capture import _EventCollector
from .diagnostics import DecoderDiagnostic, DecoderHealth
from .events import BDOEvent
from .filters import EventFilter
from .origin_learning import CompanionObservation
from .profiles import OpcodeProfile

DEFAULT_ITEM_QUEUE_SIZE = 4096
# How often a live hub lets held storage events time out without traffic.
_STALE_CHECK_SECONDS = 0.5


@dataclass(frozen=True)
class ItemModuleDetail:
    """The item module's own status.

    Receipts and deposits are events of their own and stay valid across a
    break. State built by adding them up is not: ``state_reliable`` is false
    from a break until the next character load, and ``unreliable_since`` is
    when that break was seen.
    """

    events: int
    state_reliable: bool
    unreliable_since: Optional[float]
    decoder_health: DecoderHealth


class SharedItemModule(SharedModule[BDOEvent]):
    """Item events on a shared hub.

    A break on a connection that has delivered item events, or a loss that
    names no connection, is reported once; what that connection had pending
    is released as it stands and its state is dropped. The next event
    resumes.
    """

    # Origin asks for every message while it holds an operation open.
    widens = True

    def __init__(
        self,
        opcode_profile: str | Path | OpcodeProfile,
        *,
        event_filter: Optional[EventFilter] = None,
        origin_observer: Optional[Callable[[CompanionObservation], object]] = None,
        on_diagnostic: Optional[Callable[[DecoderDiagnostic], object]] = None,
        queue_size: int = DEFAULT_ITEM_QUEUE_SIZE,
    ) -> None:
        super().__init__("items", queue_size)
        self._collector = _EventCollector(
            server_ports=(),
            event_filter=event_filter,
            on_event=self._event,
            opcode_profile=opcode_profile,
            origin_observer=origin_observer,
            on_diagnostic=on_diagnostic,
            _attach=False,
        )
        self._inner = self._collector.module
        self._owned: set[Connection] = set()
        # Evicted connections still being drained.
        self._leaving: set[int] = set()
        self._events = 0
        self._unreliable_since: Optional[float] = None
        self._muted = False
        self._live = False

    def opcodes(self) -> frozenset[int] | None:
        return self._collector.opcodes_now()

    def windows(self) -> Mapping[int, int]:
        return self._collector.windows

    def attached(self, hub: FrameHub, flows: object) -> None:
        self._collector._bind(hub, self)
        self._live = hub.live
        super().attached(hub, {})

    def adopt(self, reader: ModuleReader[BDOEvent], cause: BreakCause, reason: str, previous: object,
              connection: Connection | None, observed_at: float) -> None:
        super().adopt(reader, cause, reason, previous, connection, observed_at)
        # State added up before the break is not this module's to vouch for.
        self._unreliable_since = observed_at

    def detail(self) -> ItemModuleDetail:
        return ItemModuleDetail(
            events=self._events,
            state_reliable=self._unreliable_since is None,
            unreliable_since=self._unreliable_since,
            decoder_health=self._collector.decoder_health,
        )

    # Events out -----------------------------------------------------------

    def _event(self, event: BDOEvent) -> None:
        if self._muted:
            return
        flow = event.flow
        connection = (
            FlowKey(flow.source_ip, flow.source_port, flow.destination_ip, flow.destination_port),
            event._flow_generation,
        )
        self._owned.add(connection)
        self._events += 1
        if event.event_type == "inventory_snapshot":
            # A character load states the inventory anew.
            self._unreliable_since = None
        self.publish(event, connection)

    def _break(self, cause: BreakCause, reason: str) -> None:
        before = self.detail()
        if self._unreliable_since is None:
            self._unreliable_since = self.hub.observed_at
        self.interrupt(cause, reason, before)

    def _settle(self) -> None:
        if self._overflowed:
            # Nothing decoded while the reader catches up can be delivered,
            # so nothing held from before may be released after it either.
            self._muted = True
            try:
                self._collector.finalize()
            finally:
                self._muted = False
            self._owned.clear()
            if self._unreliable_since is None:
                self._unreliable_since = self.hub.observed_at
        self.settle()

    # Frames and connection events in --------------------------------------

    def on_frame(self, frame: BDOFrame) -> None:
        if frame.context.flow_generation in self._leaving or not self.reader.ready():
            return
        self._inner.on_frame(frame)

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        self._inner.on_gap(flow, generation)
        self._collector._close_flow(flow)
        self._settle()
        if (flow, generation) in self._owned:
            self._break("tcp_gap", "bytes of an item connection were lost")

    def on_evicted(self, flow: FlowKey, generation: int) -> None:
        self._inner.on_evicted(flow, generation)
        self._leaving.add(generation)
        self._settle()
        if (flow, generation) in self._owned:
            self._break("flow_evicted", "the flow limit dropped an item connection")

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        self._leaving.discard(generation)
        self._inner.on_flow_close(flow, generation, cause)
        self._settle()
        owned = (flow, generation) in self._owned
        self._owned.discard((flow, generation))
        if owned and cause != "finish":
            self._break("connection_closed", f"an item connection ended ({cause})")

    def on_loss(self, reason: str) -> None:
        # Whatever is held belongs to before the loss.
        self._collector.finalize()
        self._settle()
        if self._owned:
            self._owned.clear()
            self._break("packet_loss", reason)

    def break_now(self, cause: BreakCause, reason: str) -> None:
        # Whatever is held belongs to before the break.
        self._collector.finalize()
        self._settle()
        self._owned.clear()
        self._break(cause, reason)

    def on_tick(self, now: float) -> None:
        self._inner.on_tick(now)
        if self._live:
            self._collector.flush_stale(now)
        self._settle()

    def next_tick(self) -> float | None:
        if self._live and self._collector.holds_events():
            return self.hub.clock + _STALE_CHECK_SECONDS
        return None
