"""Immutable XP observations; numeric readings do not establish identity."""
from dataclasses import asdict, dataclass
from typing import Literal

from .._core import CaptureName, CoreName
from ..events import Flow


SOLO_WARNING = ("Experimental XP tracking infers ownership from balances. "
                "A provisional level-up can be corrected by a later update.")


class XPTrackingError(RuntimeError):
    """XP authority was lost; stop using current readings and session totals."""


@dataclass(frozen=True)
class XPReading:
    """Observed state and net change since the first packet, not session launch.

    First delta is None: the gain that produced the baseline is unknowable.
    Provisional readings display estimated net XP and carry no bookable delta.
    The resolving delta includes changes since the last confirmed balance.
    Required XP is the whole-level threshold.
    """

    level: int
    current_xp: int
    required_xp: int
    delta_xp: int | None
    net_xp: int
    observed_at: float
    flow: Flow
    connection_epoch: int
    provisional: bool = False

    @property
    def percentage(self) -> float:
        return 100 * self.current_xp / self.required_xp

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "schema_version": 2, "event_type": "xp_reading",
                "scope": "numeric-inferred", "percentage": self.percentage}


@dataclass(frozen=True)
class XPStatus:
    """Latest authority; invalid readings and totals are unavailable."""

    status: Literal["waiting", "tracking", "invalid"]
    reading: XPReading | None
    reason: str | None = None
    pending_review: XPReading | None = None

    def to_dict(self) -> dict[str, object]:
        return {"status": self.status, "reading": self.reading.to_dict() if self.reading else None,
                "pending_review": self.pending_review.to_dict() if self.pending_review else None,
                "reason": self.reason, "scope": "numeric-inferred"}


@dataclass(frozen=True)
class XPCaptureHealth:
    packets_processed: int = 0
    packets_accepted: int = 0
    packet_queue_overflows: int = 0
    event_queue_overflows: int = 0
    tcp_gap_resets: int = 0
    flow_state_evictions: int = 0
    pcap_received: int | None = None
    pcap_dropped: int | None = None
    pcap_interface_dropped: int | None = None
    capture_buffer_bytes: int | None = None
    cleanup_incomplete: bool = False
    # Which packet-to-frame core produced these counts: "rust" or "python".
    core: CoreName = "python"
    # Which live capture read the packets: "rust" or "python" (scapy).
    capture: CaptureName = "python"

    @property
    def capture_is_clean(self) -> bool:
        """No known loss/cleanup failure; None native counters remain unknown."""
        return not (self.packet_queue_overflows or self.event_queue_overflows or self.tcp_gap_resets
                    or self.flow_state_evictions or self.pcap_dropped or self.pcap_interface_dropped
                    or self.cleanup_incomplete)

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "capture_is_clean": self.capture_is_clean}
