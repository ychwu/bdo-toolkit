"""Captured packets as bytes: reading them from the socket and saving them.

The live capture normally dissects every packet with scapy before anyone
looks at it. Sessions that run on the packet hub opt out: scapy still opens
the adapter and runs the sniff loop, but hands over the captured bytes.
"""

from __future__ import annotations

import socket
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from ._capture_backend import import_scapy

# pcap link type of Ethernet; scapy's writers assume it for unknown layers.
_ETHERNET = 1
# pcap link type of a packet that starts at its IP header.
RAW_IP_LINK_TYPE = 101


class CapturedPacket:
    """One packet exactly as the capture socket returned it."""

    __slots__ = ("link_type", "timestamp", "data", "loss_mark", "sniffed_on")

    def __init__(self, link_type: int, timestamp: float, data: bytes) -> None:
        self.link_type = link_type
        self.timestamp = timestamp
        self.data = data
        # How many capture-wide losses were known when this packet was queued.
        self.loss_mark = 0
        # Scapy's sniff loop sets this on everything it delivers.
        self.sniffed_on: object = None


def segment_packet(*, source_ip: str, source_port: int, destination_ip: str,
                   destination_port: int, sequence: int, payload: bytes,
                   syn: bool = False, rst: bool = False, fin: bool = False) -> bytes:
    """One TCP segment as the raw IPv4 packet a capture would hold.

    For callers that have a segment and no captured packet; the hub is fed
    captured bytes only. Checksums stay zero: nothing here verifies them.
    """
    total = 40 + len(payload)
    if total > 0xFFFF:
        raise ValueError("a TCP segment must fit one IPv4 packet")
    flags = (0x02 if syn else 0) | (0x04 if rst else 0) | (0x01 if fin else 0) | 0x10
    return b"".join((
        b"\x45\x00", total.to_bytes(2, "big"), b"\x00\x00\x40\x00\x40\x06\x00\x00",
        socket.inet_aton(source_ip), socket.inet_aton(destination_ip),
        source_port.to_bytes(2, "big"), destination_port.to_bytes(2, "big"),
        (sequence & 0xFFFFFFFF).to_bytes(4, "big"), b"\x00\x00\x00\x00",
        b"\x50", flags.to_bytes(1, "big"), b"\xff\xff\x00\x00\x00\x00", payload,
    ))


def dissect(link_type: int, data: bytes) -> Any:
    """Dissect one captured packet the way scapy's own readers do."""
    from scapy.config import conf  # type: ignore

    import_scapy()
    try:
        return conf.l2types.num2layer[link_type](data)
    except KeyboardInterrupt:
        raise
    except Exception:
        return conf.raw_layer(data)


def captured_bytes_session() -> Any:
    """A scapy sniff session that yields ``CapturedPacket`` undissected."""
    from scapy.config import conf  # type: ignore
    from scapy.sessions import DefaultSession  # type: ignore

    class CapturedBytesSession(DefaultSession):  # type: ignore[misc]
        def recv(self, sock: Any) -> Iterator[Any]:
            layer, data, timestamp = sock.recv_raw()
            if not data or not layer:
                return
            yield CapturedPacket(
                int(conf.l2types.layer2num.get(layer, _ETHERNET)),
                # A backend without packet times gets the arrival time, as
                # scapy gives a packet it builds itself.
                float(timestamp) if timestamp else time.time(),
                bytes(data),
            )

    return CapturedBytesSession()


def filter_on_dissection(accepts: Callable[[object], bool]) -> Callable[[object], bool]:
    """Apply a filter written for dissected packets to a ``CapturedPacket``."""

    def accepts_captured(packet: object) -> bool:
        assert isinstance(packet, CapturedPacket)
        return accepts(dissect(packet.link_type, packet.data))

    return accepts_captured


class LinkTypeChanged(ValueError):
    """A packet's link type is not the one the capture file was started with."""


class CapturedPacketWriter:
    """Save captured bytes, timestamps and the link type; nothing is rebuilt."""

    def __init__(self, path: Path) -> None:
        self._next_generation = path.suffix.casefold() == ".pcapng"
        self._writer: Any
        if self._next_generation:
            from scapy.utils import RawPcapNgWriter  # type: ignore

            self._writer = RawPcapNgWriter(str(path))
        else:
            from scapy.utils import RawPcapWriter

            # sync=True keeps a .pcap usable even if the process dies before
            # a normal stop. The pcapng writer has no such option.
            self._writer = RawPcapWriter(str(path), sync=True)
        self._link_type: int | None = None

    def _start(self, link_type: int) -> None:
        # Assigned rather than passed: the constructor ignores link type 0.
        self._link_type = self._writer.linktype = link_type
        self._writer.write_header(None)

    def write(self, packet: CapturedPacket) -> None:
        if self._link_type is None:
            self._start(packet.link_type)
        elif packet.link_type != self._link_type:
            raise LinkTypeChanged(
                f"one capture file cannot hold link types {self._link_type} and {packet.link_type}"
            )
        if self._next_generation:
            self._writer.write_packet(packet.data, sec=packet.timestamp)
            return
        seconds = int(packet.timestamp)
        micros = int(round((packet.timestamp - seconds) * 1_000_000))
        if micros >= 1_000_000:
            seconds, micros = seconds + 1, 0
        self._writer.write_packet(packet.data, sec=seconds, usec=micros)

    def close(self) -> None:
        if self._link_type is None:
            # Nothing was captured: still leave a readable, empty file.
            self._start(_ETHERNET)
        self._writer.close()


def open_captured_packet_writer(path: Path) -> CapturedPacketWriter:
    """Construct a writer after the caller validated its destination."""
    return CapturedPacketWriter(path)
