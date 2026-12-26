"""Standalone replays and live sessions: one feature module on a hub of its own.

Raw, XP, Agris and Grind share this plumbing. Nothing is isolated here: whatever the
module raises ends the replay or session, and every loss fails closed.
"""
import time
from collections import deque
from collections.abc import Callable, Generator, Iterable, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, NoReturn, Self, cast

from ._capture_options import LiveCaptureOptions
from ._capture_runtime import LivePacketCapture
from ._captured_packets import CapturedPacket, open_captured_packet_writer
from ._core import CaptureName, CoreName
from ._frame_sources import iter_capture_file
from ._hub import FrameHub, HubModule
from ._observation_session import ObservationSession
from ._rust_capture import RustCaptureFile, RustPacketCapture, rust_capture_selected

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
                 save_pcap: str | Path | None, manager: Any = None,
                 after_packet: Callable[[], None] | None = None) -> None:
        """``manager`` stands between the session and the hub when the hub
        has an owner of its own; that owner ticks nothing per packet and
        has ``after_packet`` done after each one instead."""
        self._hub = hub
        # The compiled capture feeds the frame core from its own thread;
        # chosen once, when the session is built.
        self._captured = hub.captured = rust_capture_selected() and hub.capture_core is not None
        # The capture thread saves what it reads; the file is one for the
        # whole session, across reopened captures.
        self._capture_file: RustCaptureFile | None = None
        # Packets of earlier captures of this session, and of the one open now.
        self._captured_before = self._captured_seen = 0
        if manager is not None:
            hub.packet_ticks = False
            hub.after_packet = after_packet
        super().__init__(label=label, snapshot=snapshot, manager=manager or hub,
                         refresh=hub.tick if manager is None else lambda now: None,
                         live_options=live_options, capture_seconds=capture_seconds, save_pcap=save_pcap,
                         capture_factory=self._open_capture,
                         handler_factory=lambda manager: self._feed,
                         writer_factory=self._open_writer,
                         # An owner of its own keeps its short idle wait on
                         # the Python capture, as before.
                         next_due=hub.next_deadline if manager is None or self._captured else None)

    def _open_capture(self, *, capture_options: LiveCaptureOptions, on_packet: Any) -> Any:
        if not self._captured:
            return self._python_capture(capture_options=capture_options, on_packet=on_packet)
        self._captured_before += self._captured_seen
        self._captured_seen = 0
        # The frame core in use now: a reopened capture feeds the new one.
        return RustPacketCapture(capture_options=capture_options, core=self._hub.capture_core,
                                 save=self._capture_file)

    def _open_writer(self, path: Path) -> Any:
        if not self._captured:
            return open_captured_packet_writer(path)
        self._capture_file = RustCaptureFile(path)
        return self._capture_file

    def _python_capture(self, **options: Any) -> Any:
        return LivePacketCapture(captured_bytes=True, **options)

    def _feed(self, packet: object) -> None:
        assert isinstance(packet, CapturedPacket)
        self._hub.feed(packet.link_type, packet.timestamp, packet.data)

    def _wake(self) -> None:
        super()._wake()
        if self._captured:
            self._hub.wake()

    def _captured_packets(self) -> int:
        capture = self._capture
        if isinstance(capture, RustPacketCapture):
            self._captured_seen = capture.packets
        return self._captured_before + self._captured_seen

    def _step(self, wait: float) -> None:
        if not self._captured:
            super()._step(wait)
            return
        before = self._captured_seen
        quiet = self._hub.take(wait)
        saved = self._capture_file
        if saved is not None and saved.stopped_because is not None:
            self._saving_stopped(saved.stopped_because)
        packets = self._captured_packets()
        if self._captured_seen != before or self._hub.take_moved:
            # What every packet used to bring: the count, the clock, a tick.
            # The capture's own count runs ahead of what a take returned, so
            # a take can bring packets that were counted before it.
            self._hub.caught_up()
            self._refresh(None)
            self._update_status()
            with self._state_lock:
                self._accepted = self._processed = packets
        if quiet:
            self._idle(time.time())

    def _saving_stopped(self, reason: str) -> None:
        """The capture thread could not go on writing the capture file. A
        session that was asked to save ends with the reason."""
        raise OSError(reason)

    def _take_rest(self) -> None:
        """After the capture stopped: dispatch what it framed before that."""
        if self._captured:
            self._hub.take(0.0)
            self._hub.caught_up()
            packets = self._captured_packets()
            with self._state_lock:
                self._accepted = self._processed = packets

    def _shutdown(self) -> None:
        try:
            super()._shutdown()
        finally:
            if self._captured:
                packets = self._captured_packets()
                with self._state_lock:
                    self._accepted = self._processed = packets

    def _health_counts(self) -> dict[str, Any]:
        """What every health type reports about a live capture."""
        with self._state_lock:
            return {"packets_processed": self._processed, "packets_accepted": self._accepted,
                    "packet_queue_overflows": self._packet_overflows,
                    "tcp_gap_resets": self._hub.tcp_gap_resets, "flow_state_evictions": self._hub.evictions,
                    "pcap_received": self._stats.received, "pcap_dropped": self._stats.dropped,
                    "pcap_interface_dropped": self._stats.interface_dropped,
                    "capture_buffer_bytes": self._stats.capture_buffer_bytes,
                    "cleanup_incomplete": self._cleanup_incomplete, "core": self._hub.core,
                    "capture": "rust" if self._captured else "python"}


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
