"""Turn message fixtures into the captured packets a live session receives."""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from bdo_toolkit._captured_packets import CapturedPacket
from bdo_toolkit._protocol import BDOFrame, FlowKey

from _support.frame_core import ipv4_tcp_packet


def captured_frames(frames: Iterable[BDOFrame], *, sequence: int = 1000) -> Iterator[CapturedPacket]:
    """One packet per frame, with a continuous byte stream per connection.

    The fixture's own sequence numbers are ignored. A new generation on the
    same addresses starts with a SYN, as a reconnect does.
    """
    streams: dict[FlowKey, tuple[int, int]] = {}
    for frame in frames:
        context = frame.context
        flow, generation = context.flow, context.flow_generation
        epoch, position = streams.get(flow, (generation, sequence))
        if epoch != generation:
            position = sequence
            yield packet(flow, context.timestamp, position - 1, flags=0x02)
        yield packet(flow, context.timestamp, position, frame.message)
        streams[flow] = generation, position + len(frame.message)


def packet(flow: FlowKey, at: float, sequence: int, payload: bytes = b"", *, flags: int = 0x18) -> CapturedPacket:
    return CapturedPacket(1, at, ipv4_tcp_packet(
        sequence=sequence, payload=payload, flags=flags,
        source=flow.source_ip, source_port=flow.source_port,
        destination=flow.destination_ip, destination_port=flow.destination_port))
