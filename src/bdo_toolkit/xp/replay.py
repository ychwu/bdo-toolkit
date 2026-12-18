"""Streaming offline XP replay; no implicit profile selection."""
from collections.abc import Iterable
from pathlib import Path

from .._protocol import DEFAULT_SERVER_PORTS
from .._tracked_capture import TrackedReplay
from ..profiles import OpcodeProfile
from ._module import XPStandaloneModule
from ._tracker import profile_layout
from .models import XPCaptureHealth, XPReading, XPStatus


class XPReplay(TrackedReplay[XPReading, XPStatus]):
    """Bounded single-consumer replay. Close early exits, preferably with 'with'.

    EOF retains last-observed state, not proof of a live connection. On failure
    discard earlier session totals: status becomes invalid and iteration raises.
    Closing early does not flush or certify an incomplete packet tail.
    """

    def __init__(self, path: str | Path, *, profile: OpcodeProfile,
                 ports: Iterable[int] = DEFAULT_SERVER_PORTS) -> None:
        layout = profile_layout(profile)
        super().__init__(path, ports=ports, label="XP",
                         make_module=lambda publish: XPStandaloneModule(layout, publish))

    @property
    def health(self) -> XPCaptureHealth:
        return XPCaptureHealth(**self._health_counts())


def replay_xp(path: str | Path, *, profile: OpcodeProfile,
              ports: Iterable[int] = DEFAULT_SERVER_PORTS) -> XPReplay:
    """Replay only with the recording's explicit matching XP profile."""
    return XPReplay(path, profile=profile, ports=ports)
