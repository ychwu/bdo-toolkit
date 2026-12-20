"""One live capture shared by several feature modules (private).

``CaptureHub`` owns the adapter, the packet queue and the decode thread of a
``FrameHub`` in its isolating mode. A loss does not end it: the modules are
told and recover by themselves, each read through its own ``ModuleReader``.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from threading import Event, RLock, current_thread

from ._capture_options import LiveCaptureOptions
from ._captured_packets import CapturedPacket
from ._core import CoreName
from ._hub import FrameHub, HubModule
from ._observation_session import CALLER_WAIT_SECONDS
from ._tracked_capture import HubSession, checked_live_options

# A connection this long without a segment is closed, so that one whose end
# was never captured does not keep its place, or its modules waiting, forever.
IDLE_FLOW_SECONDS = 300.0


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

    @property
    def capture_is_clean(self) -> bool:
        """No known loss; None native counters remain unknown."""
        return not (self.packets_rejected or self.packet_queue_overflows or self.tcp_gap_resets
                    or self.flow_state_evictions or self.pcap_dropped or self.pcap_interface_dropped)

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
                 idle_seconds: float | None = IDLE_FLOW_SECONDS) -> None:
        options = checked_live_options(live_options)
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
        self._packets.wake()
        command.result()

    def _between_packets(self) -> None:
        while self._commands:
            self._commands.popleft().run()

    # Decode thread --------------------------------------------------------

    def _run(self) -> None:
        with self._commands_lock:
            self._decoding = True
        try:
            super()._run()
        finally:
            with self._commands_lock:
                self._between_packets()
                self._hub.close(self.error)
                self._decoding, self._ended = False, True
                for told in self.on_end:
                    told(self.error)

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
        return HubHealth(messages_observed=self._hub.messages, packets_rejected=self._hub.rejected,
                         **self._health_counts())
