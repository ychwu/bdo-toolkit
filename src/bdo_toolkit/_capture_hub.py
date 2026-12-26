"""One live capture shared by several feature modules (private).

``CaptureHub`` owns the capture and the decode thread of a ``FrameHub`` in
its isolating mode. On the compiled capture the adapter is read by a thread
of the core and the decode thread waits for what it framed; on the Python
capture a packet queue stands between the two. A loss does not end it: the modules are
told and recover by themselves, each read through its own ``ModuleReader``.
"""
from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from queue import Empty
from threading import Event, RLock, current_thread
from typing import Any, Literal

from ._capture_options import LiveCaptureOptions
from ._captured_packets import CapturedPacket, LinkTypeChanged
from ._core import CaptureName, CoreName
from ._hub import FrameHub, HubModule
from ._observation_session import CALLER_WAIT_SECONDS
from ._tracked_capture import HubSession, checked_live_options

# A connection this long without a segment is closed, so that one whose end
# was never captured does not keep its place, or its modules waiting, forever.
IDLE_FLOW_SECONDS = 300.0
# Seconds before each attempt to open a lost capture again; the last one
# repeats for as long as the hub runs.
REOPEN_WAIT_SECONDS = (1.0, 2.0, 5.0, 10.0, 30.0)
# Counter reads in a row that must fail, after one that worked, before a
# capture that still claims to run is taken for lost.
_UNREADABLE_COUNTER_READS = 2

type CaptureState = Literal["capturing", "reopening", "stopped"]


class _SavedCapture:
    """The capture file of a hub: a new link type ends saving, not the hub."""

    def __init__(self, writer: Any) -> None:
        self._writer = writer
        self._stopped_because: str | None = None

    @property
    def stopped_because(self) -> str | None:
        # A compiled capture writes the file itself and keeps the reason.
        return self._stopped_because or getattr(self._writer, "stopped_because", None)

    def write(self, packet: CapturedPacket) -> None:
        if self._stopped_because is None:
            try:
                self._writer.write(packet)
            except LinkTypeChanged as exc:
                self._stopped_because = f"saving stopped: {exc}"
            except OSError as exc:
                # A full disk ends saving, not the hub.
                self._stopped_because = f"saving stopped: could not write the capture file: {exc}"

    def close(self) -> None:
        self._writer.close()


@dataclass(frozen=True)
class HubHealth:
    """Counters of the capture itself; each module reports its own state."""

    packets_processed: int = 0
    packets_accepted: int = 0
    packets_rejected: int = 0
    messages_observed: int = 0
    packet_queue_overflows: int = 0
    tcp_gap_resets: int = 0
    flow_state_evictions: int = 0
    pcap_received: int | None = None
    pcap_dropped: int | None = None
    pcap_interface_dropped: int | None = None
    capture_buffer_bytes: int | None = None
    cleanup_incomplete: bool = False
    core: CoreName = "python"
    # Which live capture reads the packets: "rust" or "python" (scapy).
    capture: CaptureName = "python"
    # How often a lost capture was opened again. The driver's counters
    # (pcap_*) are those of the capture open now.
    capture_restarts: int = 0
    # Why the capture file stopped receiving packets, if it did.
    saving_stopped: str | None = None

    @property
    def capture_is_clean(self) -> bool:
        """No known loss; None native counters remain unknown."""
        return not (self.packets_rejected or self.packet_queue_overflows or self.tcp_gap_resets
                    or self.flow_state_evictions or self.pcap_dropped or self.pcap_interface_dropped
                    or self.capture_restarts)

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "capture_is_clean": self.capture_is_clean}


class _Command:
    """One attach or detach on its way to the decode thread."""

    def __init__(self, action: Callable[[], None]) -> None:
        self._action = action
        self._done = Event()
        self._error: BaseException | None = None

    def run(self) -> None:
        try:
            self._action()
        except BaseException as exc:
            self._error = exc
        self._done.set()

    def result(self) -> None:
        while not self._done.wait(CALLER_WAIT_SECONDS):
            pass
        if self._error is not None:
            raise self._error


class CaptureHub(HubSession[None, None]):
    """Attach modules before or while it runs, from any thread.

    Readings come from each module's ``reader``; the hub itself delivers
    nothing. A module attached while running is told which connections are
    already open and receives frames from the next packet on.
    """

    def __init__(self, *, live_options: LiveCaptureOptions | None = None,
                 capture_seconds: float | None = None, save_pcap: str | Path | None = None,
                 idle_seconds: float | None = IDLE_FLOW_SECONDS, reopen: bool = False) -> None:
        if not isinstance(reopen, bool):
            raise TypeError("reopen must be a boolean")
        options = checked_live_options(live_options)
        # Reopening: a capture that fails after it had started is opened
        # again instead of ending the hub. Everything here uses only what a
        # capture object offers: start, stop, running, its error, its
        # counters, and the optional prepare_reopen.
        self._reopen = reopen
        self._reopening = False
        self._capture_error: BaseException | None = None
        self._attempts = 0
        self._retry_at = 0.0
        self._restarts = 0
        self._retired: list[Any] = []
        self._counters_read = False
        self._counters_unreadable = 0
        self._saved: _SavedCapture | None = None
        # Losses seen by the capture thread, and those the modules know about.
        self._losses = self._losses_told = 0
        self._driver_drops = 0
        self._commands: deque[_Command] = deque()
        # Guards who may touch the hub: the caller while nothing decodes,
        # otherwise only the decode thread.
        self._commands_lock = RLock()
        self._decoding = self._ended = False
        # Called on the decode thread once the modules have been told the end.
        self.on_end: list[Callable[[BaseException | None], None]] = []
        super().__init__(label="Hub", snapshot=lambda: None,
                         hub=FrameHub(options.ports, live=True, isolate=True, idle_seconds=idle_seconds),
                         live_options=options, capture_seconds=capture_seconds, save_pcap=save_pcap)
        open_writer = self._writer_factory

        def saved(path: Path) -> _SavedCapture:
            self._saved = _SavedCapture(open_writer(path))
            return self._saved

        self._writer_factory = saved

    # Reopening ------------------------------------------------------------

    @property
    def capture_state(self) -> CaptureState:
        if not self.running:
            return "stopped"
        return "reopening" if self._reopening else "capturing"

    @property
    def capture_error(self) -> BaseException | None:
        """Why the capture is not open, while it is being opened again."""
        return self._capture_error if self._reopening else None

    def _check_capture(self) -> None:
        if self._reopening:
            if time.monotonic() >= self._retry_at:
                self._open_again()
            return
        try:
            super()._check_capture()
            if self._counters_unreadable >= _UNREADABLE_COUNTER_READS:
                raise RuntimeError("the capture driver no longer reports its counters")
        except Exception as exc:
            if not self._reopen:
                raise
            self._capture_lost(exc)

    def _read_stats(self, *, final: bool = False) -> None:
        super()._read_stats(final=final)
        if final or self._capture is None:
            return
        if self._stats.received is not None:
            self._counters_read, self._counters_unreadable = True, 0
        elif self._counters_read:
            self._counters_unreadable += 1

    def _retire(self, capture: Any) -> None:
        try:
            if not capture.stopped:
                capture.stop()
        except BaseException:
            pass
        if capture.cleanup_incomplete or not capture.stopped:
            # Still holds its adapter; stop() is tried again at the end.
            self._keep_retired(capture)

    def _keep_retired(self, capture: Any) -> None:
        self._retired.append(capture)
        with self._state_lock:
            self._cleanup_incomplete = True

    def _capture_lost(self, error: BaseException) -> None:
        capture = self._capture
        self._retire(capture)
        # Its thread has ended, so this is everything it framed.
        self._take_rest()
        self._capture = None
        self._capture_started = False
        # What it had captured is still read, then nothing from before the
        # break continues.
        while True:
            try:
                packet = self._packets.get_nowait()
            except Empty:
                break
            self._process(packet)
        self._tell_losses(self._losses)
        self._hub.restart(f"the capture stopped ({type(error).__name__}: {error}) and is being opened again")
        self._counters_read, self._counters_unreadable = False, 0
        self._capture_error, self._attempts = error, 0
        self._retry_at = time.monotonic() + REOPEN_WAIT_SECONDS[0]
        self._reopening = True

    def _open_again(self) -> None:
        capture: Any = None
        try:
            capture = self._capture_factory(capture_options=self._options, on_packet=self._accept)
            prepare = getattr(capture, "prepare_reopen", None)
            if prepare is not None:
                prepare()
            capture.start()
            capture.raise_if_failed()
        except Exception as exc:
            if capture is not None and getattr(capture, "cleanup_incomplete", False):
                self._keep_retired(capture)
            self._capture_error = exc
            self._attempts += 1
            wait = REOPEN_WAIT_SECONDS[min(self._attempts, len(REOPEN_WAIT_SECONDS) - 1)]
            self._retry_at = time.monotonic() + wait
            return
        self._capture, self._capture_started = capture, True
        # The new capture counts its drops from zero.
        self._driver_drops = 0
        self._restarts += 1
        self._reopening = False

    def _wait_seconds(self, *moments: float | None) -> float:
        return super()._wait_seconds(*moments, self._retry_at if self._reopening else None)

    def _shutdown(self) -> None:
        retired, self._retired = self._retired, []
        for capture in retired:
            try:
                if not capture.stopped or capture.cleanup_incomplete:
                    capture.stop()
            except BaseException as exc:
                self._record_error(exc)
            if capture.cleanup_incomplete or not capture.stopped:
                self._retired.append(capture)
        super()._shutdown()
        if self._retired:
            # An earlier capture of this hub still holds its adapter.
            with self._state_lock:
                self._cleanup_incomplete = True
            self._record_error(RuntimeError(
                f"{self._label} native cleanup of an earlier capture is incomplete; retry stop()"))

    # Membership -----------------------------------------------------------

    def attach(self, module: HubModule) -> None:
        """Feed ``module`` from the next packet on; returns once it is attached.

        Called by a module from inside a packet, it takes effect after that
        packet, without waiting.
        """
        self._between(lambda: self._attach(module))

    def detach(self, module: HubModule) -> None:
        """Stop feeding ``module`` and end its reader after what it holds."""
        self._between(lambda: self._hub.remove(module))

    def between_packets(self, action: Callable[[], None]) -> None:
        """Run ``action`` on the decode thread between two packets (or here,
        while nothing decodes); returns when it has run and raises what it raised."""
        self._between(action)

    @property
    def ended(self) -> bool:
        """The decode thread has finished; nothing can be attached any more."""
        return self._ended

    @property
    def frames(self) -> FrameHub:
        """The frame hub; only for use inside ``between_packets``."""
        return self._hub

    def _attach(self, module: HubModule) -> None:
        if self._ended:
            raise RuntimeError("the capture hub has stopped")
        self._hub.attach(module)

    def _between(self, action: Callable[[], None]) -> None:
        command = _Command(action)
        with self._commands_lock:
            if self._decoding:
                self._commands.append(command)
            else:
                command.run()
        if current_thread() is self._worker:
            return
        self._wake()
        command.result()

    def _between_packets(self) -> None:
        if not self._commands:
            return
        # A compiled capture is held off the core meanwhile, so that what a
        # command changes applies from exactly the next packet on.
        failure: BaseException | None = None
        try:
            self._hub.hold_capture()
        except BaseException as exc:
            # The core has failed. Every waiting caller still gets its
            # answer; the failure ends the hub.
            failure = exc
        try:
            while self._commands:
                self._commands.popleft().run()
        finally:
            if failure is None:
                self._hub.release_capture()
        if failure is not None:
            raise failure

    # Decode thread --------------------------------------------------------

    def _run(self) -> None:
        with self._commands_lock:
            self._decoding = True
        try:
            super()._run()
        finally:
            with self._commands_lock:
                try:
                    self._between_packets()
                except BaseException as exc:
                    self._record_error(exc)
                try:
                    self._hub.close(self.error)
                except BaseException as exc:
                    self._record_error(exc)
                self._decoding, self._ended = False, True
                for told in self.on_end:
                    told(self.error)

    def _saving_stopped(self, reason: str) -> None:
        # The hub goes on; ``saving_stopped`` in its health has the reason.
        return None

    @property
    def on_decode_thread(self) -> bool:
        """Whether the caller is the decode thread, inside a packet."""
        return current_thread() is self._worker

    def _tell_losses(self, losses: int) -> None:
        if losses > self._losses_told:
            self._losses_told = losses
            self._hub.lost_packets("the packet queue overflowed; packets were lost")

    def _feed(self, packet: object) -> None:
        assert isinstance(packet, CapturedPacket)
        self._tell_losses(packet.loss_mark)
        super()._feed(packet)

    def _idle(self, now: float) -> None:
        self._tell_losses(self._losses)
        super()._idle(now)

    def _driver_dropped(self, total: int) -> None:
        if total > self._driver_drops:
            lost, self._driver_drops = total - self._driver_drops, total
            self._hub.lost_packets(f"the capture driver dropped {lost} packets")

    # Capture thread -------------------------------------------------------

    def _accept(self, packet: object) -> None:
        assert isinstance(packet, CapturedPacket)
        packet.loss_mark = self._losses
        super()._accept(packet)

    def _packets_overflowed(self) -> None:
        self._losses += 1

    @property
    def health(self) -> HubHealth:
        saved = self._saved
        return HubHealth(messages_observed=self._hub.messages, packets_rejected=self._hub.rejected,
                         capture_restarts=self._restarts,
                         saving_stopped=saved.stopped_because if saved is not None else None,
                         **self._health_counts())
