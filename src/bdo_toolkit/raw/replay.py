"""Streaming offline raw-message replay; no opcode profile is involved."""
from collections.abc import Iterable
from pathlib import Path

from .._protocol import DEFAULT_SERVER_PORTS
from .._tracked_capture import TrackedReplay
from ._module import RawStandaloneModule
from .models import RawCaptureHealth, RawMessage

# Messages one packet may release at once, e.g. when a held-back gap fills;
# raw traffic is far denser than decoded readings.
MAX_PENDING_MESSAGES = 65536


class RawReplay(TrackedReplay[RawMessage, None]):
    """Bounded single-consumer replay. Close early exits, preferably with 'with'.

    On failure iteration raises and ``error`` keeps the reason. Closing early
    does not flush an incomplete packet tail.
    """

    def __init__(self, path: str | Path, *, ports: Iterable[int] = DEFAULT_SERVER_PORTS) -> None:
        super().__init__(path, ports=ports, label="Raw", make_module=RawStandaloneModule,
                         max_pending=MAX_PENDING_MESSAGES)

    @property
    def error(self) -> BaseException | None:
        return self._error

    @property
    def health(self) -> RawCaptureHealth:
        return RawCaptureHealth(messages_observed=self._hub.messages, **self._health_counts())


def replay_raw(path: str | Path, *, ports: Iterable[int] = DEFAULT_SERVER_PORTS) -> RawReplay:
    """Every server-to-client message in a saved .pcap/.pcapng, in stream order.

    Bounded single-consumer replay; close early exits, preferably with 'with'.
    Closing early does not flush or certify an incomplete packet tail.
    """
    return RawReplay(path, ports=ports)
