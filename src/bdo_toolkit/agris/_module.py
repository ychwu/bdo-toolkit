"""Agris on the packet hub: the strict standalone module and the recovering one."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import NoReturn

from .._hub import FrameHub, SharedModule
from .._protocol import BDOFrame, FlowKey
from .._tracked_capture import StandaloneModule
from ..profiles import AgrisProfileLayout
from ._discovery import AgrisTracker
from .models import AgrisBalance, AgrisDetectionError, AgrisDiscoveryOptions, AgrisStatus

DEFAULT_AGRIS_QUEUE_SIZE = 1024


def _wanted(layout: AgrisProfileLayout | None) -> frozenset[int] | None:
    """One opcode with a profile; discovery has to see every frame."""
    return None if layout is None else frozenset({layout.opcode})


class AgrisStandaloneModule(StandaloneModule[AgrisStatus]):
    """One session's Agris balance. Any loss ends discovery or decoding."""

    def __init__(self, *, expected_maximum_points: int, options: AgrisDiscoveryOptions | None,
                 on_balance: Callable[[AgrisBalance], None], layout: AgrisProfileLayout | None) -> None:
        self._layout = layout
        self._hub: FrameHub | None = None
        self.tracker = AgrisTracker(expected_maximum_points=expected_maximum_points, options=options,
                                    on_balance=on_balance, profile_layout=layout)
        self.observe = self.tracker.observe

    def opcodes(self) -> frozenset[int] | None:
        return _wanted(self._layout)

    def attached(self, hub: FrameHub, flows: Mapping[int, FlowKey]) -> None:
        self._hub = hub

    def _count(self, current: int = 0) -> None:
        # With a profile the other frames never arrive, but status reports them.
        assert self._hub is not None
        self.tracker.observed_frames = self._hub.messages - current

    def on_frame(self, frame: BDOFrame) -> None:
        self._count(current=1)
        self.observe(frame)

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        self._count()
        self.tracker.gap_reset(flow, generation, 0)

    def on_evicted(self, flow: FlowKey, generation: int) -> None:
        self._count()
        self.tracker.invalidate("Agris flow-state limit reached; discovery is incomplete")

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        # EOF is not a network disconnect; keep the final observation.
        if cause != "finish":
            self._count()
            self.tracker.close_flow(flow)

    def on_tick(self, now: float) -> None:
        self._count()
        self.tracker.refresh(now)

    def next_tick(self) -> float | None:
        return self.tracker.settles_at

    def snapshot(self) -> AgrisStatus:
        return self.tracker.snapshot()

    def withdrawn(self, status: AgrisStatus, reason: str) -> AgrisStatus:
        return replace(status, status="invalid", balance=None, reason=reason)

    def invalidate(self, reason: str) -> NoReturn:
        self.tracker.invalidate(reason)


class AgrisModule(SharedModule[AgrisBalance]):
    """Agris on a shared hub.

    With a profile the next valid frame after a break is the new starting
    point, and only a break of the balance's own connection, or a loss that
    names none, interrupts. In discovery the evidence spans connections, so
    any loss starts learning again from nothing.
    """

    def __init__(self, *, expected_maximum_points: int, options: AgrisDiscoveryOptions | None = None,
                 layout: AgrisProfileLayout | None = None,
                 queue_size: int = DEFAULT_AGRIS_QUEUE_SIZE) -> None:
        super().__init__("agris", queue_size)
        self._maximum, self._options, self._layout = expected_maximum_points, options, layout
        self._base = 0
        self._leaving: set[int] = set()
        self.restart()

    def opcodes(self) -> frozenset[int] | None:
        return _wanted(self._layout)

    def restart(self) -> None:
        self._tracker = AgrisTracker(expected_maximum_points=self._maximum, options=self._options,
                                     on_balance=self._balance, profile_layout=self._layout)
        self._base = self._hub.messages if self._hub is not None else 0

    def _balance(self, balance: AgrisBalance) -> None:
        self.publish(balance, self._tracker.connection)

    def detail(self) -> AgrisStatus:
        return self._tracker.snapshot()

    def _decode(self, action: Callable[[], object], *, current: int = 0) -> None:
        tracker = self._tracker
        before = tracker.snapshot()
        tracker.observed_frames = self.hub.messages - self._base - current
        try:
            action()
        except AgrisDetectionError as exc:
            self.interrupt("rejected", str(exc), replace(before, balance=before.balance and tracker.latest_balance))
            return
        self.settle()

    def on_frame(self, frame: BDOFrame) -> None:
        if frame.context.flow_generation in self._leaving or not self.reader.ready():
            return
        self._decode(lambda: self._tracker.observe(frame), current=1)

    def on_tick(self, now: float) -> None:
        self._decode(lambda: self._tracker.refresh(now))

    def next_tick(self) -> float | None:
        return self._tracker.settles_at

    def _affected(self, flow: FlowKey, generation: int) -> bool:
        if self._layout is None:
            return self._tracker.learning
        return self._tracker.connection == (flow, generation)

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        if self._affected(flow, generation):
            self.interrupt("tcp_gap", "bytes of a connection Agris depends on were lost")

    def on_evicted(self, flow: FlowKey, generation: int) -> None:
        self._leaving.add(generation)
        if self._affected(flow, generation):
            self.interrupt("flow_evicted", "the flow limit dropped a connection Agris depends on")

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        self._leaving.discard(generation)
        if cause == "finish":
            return
        if self._tracker.connection == (flow, generation):
            self.interrupt("connection_closed", f"the Agris connection ended ({cause})")
        else:
            # Discovery forgets what it learned from that connection only.
            self._decode(lambda: self._tracker.close_flow(flow))

    def on_loss(self, reason: str) -> None:
        if self._layout is None and self._tracker.learning or self._tracker.connection is not None:
            self.interrupt("packet_loss", reason)
