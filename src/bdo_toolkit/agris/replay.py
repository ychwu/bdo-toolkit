"""Bounded, streaming offline Agris replay with observable discovery status."""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from .._protocol import DEFAULT_SERVER_PORTS
from .._tracked_capture import TrackedReplay
from ..profiles import OpcodeProfile
from ._capture import AgrisCaptureHealth
from ._module import AgrisStandaloneModule
from ._profile import profile_layout
from .models import AgrisBalance, AgrisDiscoveryOptions, AgrisStatus


class AgrisReplay(TrackedReplay[AgrisBalance, AgrisStatus]):
    """Single-consumer iterator. Close early-stopped replays or use a with block.

    An explicit profile bypasses discovery. Otherwise discovery is local to this
    object. Initial learning observations are not replayed as historical events:
    the first event is the newest balance at selection time. No entire-file list
    of balances or packets is retained.
    """

    def __init__(self, path: str | Path, *, expected_maximum_points: int,
                 ports: Iterable[int] = DEFAULT_SERVER_PORTS,
                 discovery_options: AgrisDiscoveryOptions | None = None,
                 profile: OpcodeProfile | None = None) -> None:
        super().__init__(path, ports=ports, label="Agris", make_module=lambda publish: AgrisStandaloneModule(
            expected_maximum_points=expected_maximum_points, options=discovery_options,
            on_balance=publish, layout=profile_layout(profile)))

    @property
    def health(self) -> AgrisCaptureHealth:
        return AgrisCaptureHealth(**self._health_counts())

    def _close_failed(self, error: BaseException) -> None:
        pass  # The caller gets the error; the decoded status stays as it was.


def replay_agris(path: str | Path, *, expected_maximum_points: int,
                 ports: Iterable[int] = DEFAULT_SERVER_PORTS,
                 discovery_options: AgrisDiscoveryOptions | None = None,
                 profile: OpcodeProfile | None = None) -> AgrisReplay:
    """Discover and stream balance observations; the caller must supply the cap."""
    return AgrisReplay(path, expected_maximum_points=expected_maximum_points,
                       ports=ports, discovery_options=discovery_options, profile=profile)
