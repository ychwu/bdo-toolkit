"""One numeric decoder/accounting owner for live capture and replay."""
import math
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import replace
from statistics import median_low
from typing import NoReturn

from .._capture_backend import validate_server_ports
from .._framing import FrameCollectorScanner
from .._profile_runtime import validate_runtime_profile
from .._protocol import BDOFrame, FlowKey
from .._reassembly import FlowManager
from ..events import Flow
from ..profiles import OpcodeProfile, ProfileError, XPProfileLayout
from .models import XPReading, XPStatus, XPTrackingError


def profile_layout(profile: OpcodeProfile) -> XPProfileLayout:
    if not isinstance(profile, OpcodeProfile):
        raise TypeError("profile must be a loaded OpcodeProfile")
    validate_runtime_profile(profile)
    if profile.xp is None:
        raise ProfileError("Profile has no XP layout; fetch a current calibrated profile")
    return profile.xp


class XPTracker:
    def __init__(self, layout: XPProfileLayout, on_reading: Callable[[XPReading], None]):
        self.layout = layout
        self._publish = on_reading
        self.reading: XPReading | None = None
        self._bound: tuple[FlowKey, int] | None = None
        self.reason: str | None = None
        self._anchor: XPReading | None = None
        self._established = False
        self._pending: XPReading | None = None
        self._review: XPReading | None = None
        self._cold_alternative: XPReading | None = None
        self._gains: deque[int] = deque(maxlen=8)
        self._intervals: deque[float] = deque(maxlen=8)

    def snapshot(self) -> XPStatus:
        return XPStatus("invalid" if self.reason else "tracking" if self.reading else "waiting",
                        self.reading, self.reason, self._review)

    def invalidate(self, reason: str) -> NoReturn:
        self.reason = self.reason or reason
        self.reading = None
        self._review = None
        raise XPTrackingError(self.reason)

    def observe(self, frame: BDOFrame) -> None:
        if self.reason:
            raise XPTrackingError(self.reason)
        layout = self.layout
        if frame.opcode != layout.opcode:
            return
        if (len(frame.message) != layout.message_length or frame.length != layout.message_length
                or frame.flag != layout.flag):
            return
        level = frame.message[layout.level_offset]
        current = int.from_bytes(frame.message[layout.current_offset:layout.current_offset + 8], "little")
        required = int.from_bytes(frame.message[layout.required_offset:layout.required_offset + 8], "little")
        if not 1 <= level <= 75 or required == 0 or current >= required or not math.isfinite(frame.context.timestamp):
            return
        connection = (frame.context.flow, frame.context.flow_generation)
        if self._bound is not None and self._bound != connection:
            if connection[0] != self._bound[0]:
                return  # An unrelated open connection cannot replace the owned stream.
            self.invalidate("XP connection/epoch changed; restart after reconnect or character switch")
        self._bound = connection
        flow = frame.context.flow
        row = XPReading(level, current, required, None, 0, frame.context.timestamp,
                        Flow(flow.source_ip, flow.source_port, flow.destination_ip, flow.destination_port),
                        frame.context.flow_generation)
        self._observe_balance(row)

    def _display(self, row: XPReading) -> None:
        self.reading = row
        self._publish(row)

    def _commit(self, row: XPReading, old: XPReading, delta: int) -> None:
        if row.level == old.level and delta > 0:
            self._gains.append(delta)
            interval = row.observed_at - old.observed_at
            if interval > 0:
                self._intervals.append(interval)
        self._anchor = replace(row, delta_xp=delta, net_xp=old.net_xp + delta)
        self._established = True
        self._pending = self._review = self._cold_alternative = None
        self._display(self._anchor)

    def _plausible(self, gain: int, old: XPReading, now: float) -> bool:
        if not self._gains:
            return gain * 100 <= 2 * old.required_xp
        batches = 1.0
        if self._intervals:
            batches = min(4.0, max(1.0, (now - old.observed_at) / median_low(self._intervals)))
        return gain <= 2 * median_low(self._gains) * batches

    def _observe_balance(self, row: XPReading) -> None:
        old = self._anchor
        if old is None:
            self._anchor = row
            self._display(replace(row, provisional=True))
            return

        if row.level == old.level and row.required_xp == old.required_xp:
            delta = row.current_xp - old.current_xp
            if delta:
                self._commit(row, old, delta)
            elif (self.reading is not None and self.reading.level == old.level
                  and self.reading.required_xp == old.required_xp and self.reading.current_xp == old.current_xp):
                self.reading = replace(self.reading, observed_at=row.observed_at)
            return

        if row.level == old.level + 1:
            self._observe_rollover(row, old)
            return

        if not self._established:
            # The very first packet may have belonged to a teammate. Allow a
            # different starting level to establish its own observed baseline.
            alternative = self._cold_alternative
            if alternative and (alternative.level, alternative.required_xp) == (row.level, row.required_xp):
                if row.current_xp != alternative.current_xp:
                    self._commit(row, alternative, row.current_xp - alternative.current_xp)
                return
            self._cold_alternative = row
            self._display(replace(row, provisional=True))
        elif row.level > old.level + 1:
            # Intermediate requirements and ownership are unknown.
            self._review = replace(row, net_xp=old.net_xp, provisional=True)

    def _observe_rollover(self, row: XPReading, old: XPReading) -> None:
        pending = self._pending
        gain = old.required_xp - old.current_xp + row.current_xp
        if pending is not None and row.required_xp == pending.required_xp:
            if row.current_xp != pending.current_xp:
                if not self._established and not self._plausible(
                        old.required_xp - old.current_xp + pending.current_xp, old, pending.observed_at):
                    # A cold, implausible crossing has no reliable earlier baseline.
                    self._commit(row, replace(pending, net_xp=0), row.current_xp - pending.current_xp)
                else:
                    self._commit(row, old, gain)
            return
        preview = replace(row, net_xp=old.net_xp + gain, provisional=True)
        self._pending = preview
        if self._plausible(gain, old, row.observed_at):
            self._review = None
            self._display(preview)
        else:
            self._review = preview
            if self.reading is pending and pending is not None:
                self._display(replace(old, provisional=not self._established, delta_xp=None))

    def close_flow(self, flow: FlowKey) -> None:
        if self._bound is not None and self._bound[0] == flow:
            self.invalidate("XP connection closed; restart after reconnect or character switch")


class XPFlowManager(FlowManager):
    def __init__(self, tracker: XPTracker, ports: Iterable[int], *, live: bool = False):
        self.tracker = tracker
        self.finishing = False
        self.evictions = 0
        super().__init__(server_ports=validate_server_ports(ports),
                         scanner_factory=lambda: FrameCollectorScanner(tracker.observe),
                         track_flow_generations=True, max_flows=64, max_pending_segments=2048,
                         max_pending_bytes=8 * 1024 * 1024, defer_gap_timeouts=live,
                         on_flow_reset=lambda *args: tracker.invalidate("TCP gap detected; XP total is incomplete"),
                         on_flow_close=self._closed, on_flow_eviction=self._evicted)

    def _closed(self, flow: FlowKey) -> None:
        if not self.finishing:
            self.tracker.close_flow(flow)

    def _evicted(self) -> None:
        self.evictions += 1
        self.tracker.invalidate("Capture flow limit reached; XP total is incomplete")

    def finish(self) -> None:
        self.finishing = True
        try:
            super().finish()
        finally:
            self.finishing = False
