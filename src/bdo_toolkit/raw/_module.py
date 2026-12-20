"""Raw messages on the packet hub, opcode-free."""
from __future__ import annotations

from collections.abc import Callable
from typing import NoReturn

from .._hub import SharedModule
from .._protocol import BDOFrame, FlowKey
from .._tracked_capture import StandaloneModule
from ..capture import CaptureIntegrityError
from ..events import Flow
from .models import RawMessage

# Raw traffic is far denser than item or XP events: logins and zone loads
# arrive as thousands of messages per second.
DEFAULT_RAW_EVENT_QUEUE_SIZE = 16384


def raw_message(frame: BDOFrame) -> RawMessage:
    flow = frame.context.flow
    return RawMessage(frame.message, frame.context.timestamp,
                      Flow(flow.source_ip, flow.source_port, flow.destination_ip, flow.destination_port),
                      frame.context.flow_generation, frame.index, frame.stream_sequence)


class RawStandaloneModule(StandaloneModule[None]):
    """Publishes every framed message; raw keeps no status.

    TCP gaps and flow evictions are counted by the hub, not raised: framing
    resumes after a gap and per-message sequence numbers show where bytes
    are missing. Only an exceeded delivery bound fails.
    """

    def __init__(self, on_message: Callable[[RawMessage], None]) -> None:
        self._publish = on_message

    def on_frame(self, frame: BDOFrame) -> None:
        self._publish(raw_message(frame))

    def snapshot(self) -> None:
        return None

    def withdrawn(self, status: None, reason: str) -> None:
        return None

    def invalidate(self, reason: str) -> NoReturn:
        raise CaptureIntegrityError(reason)


class RawModule(SharedModule[RawMessage]):
    """Raw on a shared hub: every break is reported, then the stream goes on.

    Raw belongs to no single connection, so the next message of any
    connection resumes it.
    """

    counts_withheld = True

    def __init__(self, *, queue_size: int = DEFAULT_RAW_EVENT_QUEUE_SIZE,
                 opcodes: frozenset[int] | None = None) -> None:
        super().__init__("raw", queue_size)
        self._opcodes = opcodes

    def opcodes(self) -> frozenset[int] | None:
        return self._opcodes

    def on_frame(self, frame: BDOFrame) -> None:
        if not self.reader.ready():
            self._withheld += 1
            return
        self.publish(raw_message(frame))
        self.settle()

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        self.interrupt("tcp_gap", "bytes of a connection were lost")

    def on_evicted(self, flow: FlowKey, generation: int) -> None:
        self.interrupt("flow_evicted", "the flow limit dropped a connection")

    def on_loss(self, reason: str) -> None:
        self.interrupt("packet_loss", reason)
