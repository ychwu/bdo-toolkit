"""Immutable Agris capture diagnostics."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .._core import CaptureName, CoreName


@dataclass(frozen=True)
class AgrisCaptureHealth:
    """Loss indicators; unavailable native counters remain None, not zero."""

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
        """No known loss; unknown kernel counters are not proof of completeness."""
        return not (self.packet_queue_overflows or self.event_queue_overflows
                    or self.tcp_gap_resets or self.flow_state_evictions
                    or self.pcap_dropped or self.pcap_interface_dropped)

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "capture_is_clean": self.capture_is_clean}
