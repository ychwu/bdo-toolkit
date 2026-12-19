"""Profile-based grind observations on one passive capture pipeline."""
from pathlib import Path

from .._capture_options import LiveCaptureOptions
from .._capture_runtime import LivePacketCapture
from .._captured_packets import CapturedPacket, open_captured_packet_writer
from .._observation_session import ObservationSession
from ..profiles import OpcodeProfile
from ._pipeline import GrindPipeline
from .models import GrindCaptureHealth, GrindEvent, GrindStatus


class GrindSession(ObservationSession[GrindEvent, GrindStatus]):
    """Mob receipts plus optional gathering receipts, profile-based Agris and XP.

    One capture, TCP reassembly owner and bounded event stream. Disabled readers
    are not constructed. No discovery, implicit fetch, writes, kill attribution,
    or automatic character switching. Existing standalone sessions are separate;
    do not start them alongside this session for the same features.
    """

    def __init__(self, *, profile: OpcodeProfile, track_xp: bool = False,
                 track_agris: bool = False, track_gathering: bool = False,
                 expected_maximum_points: int | None = None,
                 live_options: LiveCaptureOptions | None = None,
                 capture_seconds: float | None = None, save_pcap: str | Path | None = None) -> None:
        if live_options is not None and not isinstance(live_options, LiveCaptureOptions):
            raise TypeError("live_options must be LiveCaptureOptions or None")
        options = live_options or LiveCaptureOptions()
        pipeline = GrindPipeline(profile=profile, track_xp=track_xp, track_agris=track_agris,
            track_gathering=track_gathering, expected_maximum_points=expected_maximum_points,
            ports=options.ports, publish=self._publish)
        self._pipeline = pipeline
        super().__init__(label="Grind", snapshot=pipeline.snapshot, manager=pipeline,
            refresh=lambda now: None, live_options=options, capture_seconds=capture_seconds,
            save_pcap=save_pcap,
            capture_factory=lambda **kw: LivePacketCapture(captured_bytes=True, **kw),
            handler_factory=lambda manager: self._feed,
            writer_factory=lambda path: open_captured_packet_writer(path))

    def _feed(self, packet: object) -> None:
        assert isinstance(packet, CapturedPacket)
        self._pipeline.feed(packet.link_type, packet.timestamp, packet.data)

    @property
    def status(self) -> GrindStatus:
        with self._state_lock:
            status, error = self._status, self._error
        return status.invalidated(str(error)) if error is not None else status

    @property
    def health(self) -> GrindCaptureHealth:
        with self._state_lock:
            return GrindCaptureHealth(
                packets_processed=self._processed, packets_accepted=self._accepted,
                packet_queue_overflows=self._packet_overflows, event_queue_overflows=self._event_overflows,
                tcp_gap_resets=self._pipeline.tcp_gap_resets, flow_state_evictions=self._pipeline.evictions,
                pcap_received=self._stats.received, pcap_dropped=self._stats.dropped,
                pcap_interface_dropped=self._stats.interface_dropped,
                capture_buffer_bytes=self._stats.capture_buffer_bytes,
                cleanup_incomplete=self._cleanup_incomplete, core=self._pipeline.core)
