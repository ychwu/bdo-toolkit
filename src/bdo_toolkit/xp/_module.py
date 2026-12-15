"""XP on the packet hub: the strict standalone module and the recovering one."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import NoReturn

from .._hub import SharedModule
from .._protocol import BDOFrame, FlowKey
from .._tracked_capture import StandaloneModule
from ..profiles import XPProfileLayout
from ._tracker import XPTracker
from .models import XPReading, XPStatus, XPTrackingError

DEFAULT_XP_QUEUE_SIZE = 1024


class XPStandaloneModule(StandaloneModule[XPStatus]):
    """One session's XP. Any loss ends its authority, on whatever connection."""

    def __init__(self, layout: XPProfileLayout, on_reading: Callable[[XPReading], None]) -> None:
        self.tracker = XPTracker(layout, on_reading)
        self.observe = self.tracker.observe

    def opcodes(self) -> frozenset[int]:
        return frozenset({self.tracker.layout.opcode})

    def on_frame(self, frame: BDOFrame) -> None:
        self.observe(frame)

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        self.tracker.invalidate("TCP gap detected; XP total is incomplete")

    def on_evicted(self, flow: FlowKey, generation: int) -> None:
        self.tracker.invalidate("Capture flow limit reached; XP total is incomplete")

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        if cause != "finish":  # End of capture is no logout.
            self.tracker.close_flow(flow)

    def snapshot(self) -> XPStatus:
        return self.tracker.snapshot()

    def withdrawn(self, status: XPStatus, reason: str) -> XPStatus:
        return replace(status, status="invalid", reading=None, pending_review=None, reason=reason)

    def invalidate(self, reason: str) -> NoReturn:
        self.tracker.invalidate(reason)


class XPModule(SharedModule[XPReading]):
    """XP on a shared hub.

    A break ends the current segment: its last status stays readable as the
    interruption's ``previous``, and the next valid reading is a new baseline
    with net zero. Once readings come from one connection, only a break of
    that connection, or a loss that names none, interrupts.
    """

    def __init__(self, layout: XPProfileLayout, *, queue_size: int = DEFAULT_XP_QUEUE_SIZE) -> None:
        super().__init__("xp", queue_size)
        self._layout = layout
        # Evicted connections still being drained; they give no new baseline.
        self._leaving: set[int] = set()
        self.restart()

    def opcodes(self) -> frozenset[int]:
        return frozenset({self._layout.opcode})

    def restart(self) -> None:
        self._tracker = XPTracker(self._layout, self._reading)

    def _reading(self, reading: XPReading) -> None:
        self.publish(reading, self._tracker.connection)

    def detail(self) -> XPStatus:
        return self._tracker.snapshot()

    def on_frame(self, frame: BDOFrame) -> None:
        if frame.context.flow_generation in self._leaving or not self.reader.ready():
            return
        before = self._tracker.snapshot()
        try:
            self._tracker.observe(frame)
        except XPTrackingError as exc:
            self.interrupt("connection_closed", str(exc), before)
            return
        self.settle()

    def _owns(self, flow: FlowKey, generation: int) -> bool:
        return self._tracker.connection == (flow, generation)

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        if self._owns(flow, generation):
            self.interrupt("tcp_gap", "bytes of the XP connection were lost")

    def on_evicted(self, flow: FlowKey, generation: int) -> None:
        self._leaving.add(generation)
        if self._owns(flow, generation):
            self.interrupt("flow_evicted", "the flow limit dropped the XP connection")

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        self._leaving.discard(generation)
        if cause != "finish" and self._owns(flow, generation):
            self.interrupt("connection_closed", f"the XP connection ended ({cause})")

    def on_loss(self, reason: str) -> None:
        if self._tracker.connection is not None:
            self.interrupt("packet_loss", reason)
