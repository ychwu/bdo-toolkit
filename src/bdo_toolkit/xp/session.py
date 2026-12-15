"""Public single-use XP capture with explicit profile authority."""
from pathlib import Path

from .._capture_options import LiveCaptureOptions
from .._tracked_capture import TrackedLiveSession
from ..profiles import OpcodeProfile
from ._module import XPStandaloneModule
from ._tracker import profile_layout
from .models import XPCaptureHealth, XPReading, XPStatus


class LiveXPSession(TrackedLiveSession[XPReading, XPStatus]):
    """Numeric XP readings from a maintainer-calibrated profile.

    No calibration, implicit fetching, profile writes or player identification.
    Stop before switching characters. First reading is the
    baseline (delta None/net zero); no earlier XP gain is inferred. One worker
    owns deadlines even when the app pauses polling. Queue loss fails closed.
    """

    def __init__(self, *, profile: OpcodeProfile,
                 live_options: LiveCaptureOptions | None = None,
                 capture_seconds: float | None = None,
                 save_pcap: str | Path | None = None) -> None:
        layout = profile_layout(profile)
        super().__init__(label="XP", make_module=lambda publish: XPStandaloneModule(layout, publish),
                         live_options=live_options, capture_seconds=capture_seconds, save_pcap=save_pcap)

    @property
    def health(self) -> XPCaptureHealth:
        return XPCaptureHealth(**self._health_counts())
