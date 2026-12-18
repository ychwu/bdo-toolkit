"""Public single-use Agris capture: cold discovery or strict profile decoding."""
from __future__ import annotations

from pathlib import Path

from .._capture_options import LiveCaptureOptions
from .._tracked_capture import TrackedLiveSession, checked_live_options
from ..profiles import OpcodeProfile
from ._calibration_models import AgrisCalibrationResult, final_calibration_result
from ._capture import AgrisCaptureHealth
from ._module import AgrisStandaloneModule
from ._profile import profile_layout
from .models import AgrisBalance, AgrisDiscoveryOptions, AgrisStatus


class LiveAgrisSession(TrackedLiveSession[AgrisBalance, AgrisStatus]):
    """Single-use, single-consumer Agris balance session; never writes profiles.

    Omit profile for cold discovery or supply one for strict decoding.
    """

    def __init__(self, *, expected_maximum_points: int,
                 live_options: LiveCaptureOptions | None = None,
                 discovery_options: AgrisDiscoveryOptions | None = None,
                 capture_seconds: float | None = None,
                 save_pcap: str | Path | None = None,
                 profile: OpcodeProfile | None = None) -> None:
        options = checked_live_options(live_options)
        layout = profile_layout(profile)
        self._detection_mode = "profile" if layout is not None else "discovery"
        self._calibration_result: AgrisCalibrationResult | None = None
        super().__init__(label="Agris", make_module=lambda publish: AgrisStandaloneModule(
                             expected_maximum_points=expected_maximum_points, options=discovery_options,
                             on_balance=publish, layout=layout),
                         live_options=options, capture_seconds=capture_seconds, save_pcap=save_pcap)

    @property
    def detection_mode(self) -> str:
        return self._detection_mode

    @property
    def calibration_result(self) -> AgrisCalibrationResult | None:
        return self._calibration_result if self.stopped and self.error is None else None

    @property
    def health(self) -> AgrisCaptureHealth:
        return AgrisCaptureHealth(**self._health_counts())

    def _on_clean_stop(self) -> None:
        if self._detection_mode == "discovery":
            self._calibration_result = final_calibration_result(self.status, self.health)
