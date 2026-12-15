"""Standalone replays and live sessions: one feature module on a hub of its own.

Raw, XP and Agris share this plumbing. Nothing is isolated here: whatever the
module raises ends the replay or session, and every loss fails closed.
"""
from collections import deque
from collections.abc import Callable, Generator, Iterable, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, NoReturn, Self, cast

from ._capture_options import LiveCaptureOptions
from ._capture_runtime import LivePacketCapture
from ._captured_packets import CapturedPacket, open_captured_packet_writer
from ._core import CoreName
from ._frame_sources import iter_capture_file
from ._hub import FrameHub, HubModule
from ._observation_session import ObservationSession

# Readings one packet may release at once, e.g. when a held-back gap fills.
MAX_PENDING_READINGS = 4096


class StandaloneModule[S](HubModule):
    """A module that owns its whole session and raises at the first loss."""

    def snapshot(self) -> S:
        raise NotImplementedError

    def withdrawn(self, status: S, reason: str) -> S:
        """``status`` after the session failed: no reading keeps authority."""
        raise NotImplementedError

    def invalidate(self, reason: str) -> NoReturn:
        raise NotImplementedError


@dataclass(frozen=True)
class CaptureHealth:
    packets_processed: int = 0
    packets_accepted: int = 0
    messages_observed: int = 0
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

    @property
    def capture_is_clean(self) -> bool:
        """No known loss/cleanup failure; None native counters remain unknown."""
        return not (self.packet_queue_overflows or self.event_queue_overflows or self.tcp_gap_resets
                    or self.flow_state_evictions or self.pcap_dropped or self.pcap_interface_dropped
                    or self.cleanup_incomplete)

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "capture_is_clean": self.capture_is_clean}


class TrackedReplay[R, S](Iterator[R]):
    """Bounded single-consumer replay; the base of the three public ones."""

    def __init__(self, path: str | Path, *, ports: Iterable[int], label: str,
                 make_module: Callable[[Callable[[R], None]], StandaloneModule[S]],
                 max_pending: int = MAX_PENDING_READINGS) -> None:
        self._label = label
        self._max_pending = max_pending
        self._pending: deque[R] = deque()
        self._module = make_module(self._enqueue)
        self._hub = FrameHub(ports)
        self._hub.attach(self._module)
        self._packets = cast(Generator[None, None, None], iter_capture_file(Path(path), self._hub))
        self._processed = 0
        self._closed = self._finished = False
        self._error: BaseException | None = None

    def _enqueue(self, reading: R) -> None:
        if len(self._pending) >= self._max_pending:
            self._module.invalidate(f"{self._label} replay event bound exceeded")
        self._pending.append(reading)

    @property
    def status(self) -> S:
        status = self._module.snapshot()
        return self._module.withdrawn(status, str(self._error)) if self._error else status

    def _health_counts(self) -> dict[str, Any]:
        """What every feature's health reports about a replay."""
        return {"packets_processed": self._processed, "packets_accepted": self._processed,
                "tcp_gap_resets": self._hub.tcp_gap_resets, "flow_state_evictions": self._hub.evictions,
                "core": self._hub.core}

    def __iter__(self) -> Self:
        return self

    def __next__(self) -> R:
        if self._closed:
            raise StopIteration
        try:
            while not self._pending:
                if self._finished:
                    self.close()
                    raise StopIteration
                try:
                    next(self._packets)
                except StopIteration:
                    self._finished = True
                else:
                    self._processed += 1
                    self._hub.tick()
            return self._pending.popleft()
        except StopIteration:
            raise
        except BaseException as exc:
            self._error = exc
            try:
                self.close()
            except BaseException as cleanup:
                exc.add_note(f"{self._label} replay cleanup also failed: {cleanup!r}")
            raise

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._pending.clear()
            try:
                # Closing a partial iterator must not flush its incomplete tail.
                self._packets.close()
            except BaseException as exc:
                self._close_failed(exc)
                raise

    def _close_failed(self, error: BaseException) -> None:
        self._error = self._error or error

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_value: BaseException | None,
                 traceback: TracebackType | None) -> None:
        try:
            self.close()
        except BaseException as exc:
            if exc_value is None:
                raise
            exc_value.add_note(f"{self._label} replay cleanup also failed: {exc!r}")


def checked_live_options(live_options: LiveCaptureOptions | None) -> LiveCaptureOptions:
    if live_options is not None and not isinstance(live_options, LiveCaptureOptions):
        raise TypeError("live_options must be LiveCaptureOptions or None")
    return live_options or LiveCaptureOptions()


class HubSession[R, S](ObservationSession[R, S]):
    """A live capture of undissected packets feeding a ``FrameHub``."""

    def __init__(self, *, label: str, hub: FrameHub, snapshot: Callable[[], S],
                 live_options: LiveCaptureOptions, capture_seconds: float | None,
                 save_pcap: str | Path | None) -> None:
        self._hub = hub
        super().__init__(label=label, snapshot=snapshot, manager=hub, refresh=hub.tick,
                         live_options=live_options, capture_seconds=capture_seconds, save_pcap=save_pcap,
                         capture_factory=lambda **kw: LivePacketCapture(captured_bytes=True, **kw),
                         handler_factory=lambda manager: self._feed,
                         writer_factory=lambda path: open_captured_packet_writer(path),
                         next_due=hub.next_deadline)

    def _feed(self, packet: object) -> None:
        assert isinstance(packet, CapturedPacket)
        self._hub.feed(packet.link_type, packet.timestamp, packet.data)

    def _health_counts(self) -> dict[str, Any]:
        """What every health type reports about a live capture."""
        with self._state_lock:
            return {"packets_processed": self._processed, "packets_accepted": self._accepted,
                    "packet_queue_overflows": self._packet_overflows,
                    "tcp_gap_resets": self._hub.tcp_gap_resets, "flow_state_evictions": self._hub.evictions,
                    "pcap_received": self._stats.received, "pcap_dropped": self._stats.dropped,
                    "pcap_interface_dropped": self._stats.interface_dropped,
                    "capture_buffer_bytes": self._stats.capture_buffer_bytes,
                    "cleanup_incomplete": self._cleanup_incomplete, "core": self._hub.core}


class TrackedLiveSession[R, S](HubSession[R, S]):
    """Single-use live capture feeding one module; loss fails closed."""

    def __init__(self, *, label: str, make_module: Callable[[Callable[[R], None]], StandaloneModule[S]],
                 live_options: LiveCaptureOptions | None, capture_seconds: float | None,
                 save_pcap: str | Path | None) -> None:
        options = checked_live_options(live_options)
        self._module = make_module(self._publish)
        hub = FrameHub(options.ports, live=True)
        hub.attach(self._module)
        super().__init__(label=label, hub=hub, snapshot=self._module.snapshot, live_options=options,
                         capture_seconds=capture_seconds, save_pcap=save_pcap)

    @property
    def status(self) -> S:
        with self._state_lock:
            status, error = self._status, self._error
        return self._module.withdrawn(status, str(error)) if error else status

    def _health_counts(self) -> dict[str, Any]:
        return {**super()._health_counts(), "event_queue_overflows": self._event_overflows}
