"""Tracked capture on the compiled frame core; Raw is the only user so far.

The counterpart of ``TrackedFlowManager`` and ``iter_pcap_file`` for a
process that selected the compiled core (see ``_core``). The core is fed the
captured bytes exactly as the file or the capture socket delivered them;
nothing is serialised again from a dissected packet. Trackers receive the
same ``BDOFrame`` objects and the same ``close_flow`` calls as on the Python
path, and a packet the Python handler would refuse raises the same error.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Iterator
from decimal import Decimal
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

from ._capture_backend import (
    _extract_ipv4_tcp_payload,
    _validate_unfragmented_ipv4_tcp,
    import_scapy,
    validate_server_ports,
)
from ._core import load_frame_core
from ._protocol import BDOFrame, FlowKey, PacketContext

if TYPE_CHECKING:
    from ._tracked_capture import FrameTracker

# pcap link types the core parses itself: BSD loopback, Ethernet, raw IP.
_LOOPBACK, _ETHERNET, _RAW_IP = 0, 1, 101
_CORE_LINK_TYPES = frozenset({_LOOPBACK, _ETHERNET, _RAW_IP})


def _dissect(link_type: int, data: bytes) -> Any:
    """Dissect one captured packet the way scapy's file readers do."""
    from scapy.config import conf  # type: ignore

    import_scapy()
    try:
        return conf.l2types.num2layer[link_type](data)
    except KeyboardInterrupt:
        raise
    except Exception:
        return conf.raw_layer(data)


def _captured_ip_bytes(packet: Any) -> bytes | None:
    """The captured bytes from the IPv4 header on, when scapy found one."""
    IP, _, _, _, _ = import_scapy()
    if IP not in packet:
        return None
    original = packet[IP].original
    if not isinstance(original, bytes) or not original:
        raise TypeError("packet carries no captured IPv4 bytes for the compiled core")
    return original


def _raise_as_python_handler(reason: str, link_type: int, data: bytes, packet: Any) -> NoReturn:
    """Raise what ``make_packet_handler`` raises for a packet the core rejected."""
    IP, TCP, _, _, _ = import_scapy()
    if packet is None:
        packet = _dissect(link_type, data)
    if IP in packet and TCP in packet:
        ip = packet[IP]
        _validate_unfragmented_ipv4_tcp(ip)
        _extract_ipv4_tcp_payload(ip, packet[TCP])
    raise ValueError(f"malformed IPv4/TCP packet ({reason.replace('_', ' ')})")


class CoreFlowManager[S]:
    """Frames every server message into one tracker through the compiled core.

    Same bounds as ``TrackedFlowManager`` (64 flows, 2,048 segments and 8 MiB
    out of order per flow) plus the core's own 64 MiB total. ``live`` selects
    the service clock: only ``service_gaps`` expires a gap.
    """

    def __init__(self, tracker: FrameTracker[S], ports: Iterable[int], *, live: bool = False) -> None:
        self.tracker = tracker
        self.server_ports = validate_server_ports(ports)
        self.messages = 0
        self.evictions = 0
        self.tcp_gap_resets = 0
        module = load_frame_core()
        self._frame, self._flow_start, self._gap = module.Frame, module.FlowStart, module.Gap
        self._flow_close, self._evicted, self._rejected = module.FlowClose, module.Evicted, module.Rejected
        self._flows: dict[int, FlowKey] = {}
        self._core = module.FrameCore(server_ports=self.server_ports,
                                      clock="service" if live else "packet")
        self._core.set_wanted(None)

    def feed(self, link_type: int, timestamp: float, data: bytes, packet: Any = None) -> None:
        """One captured packet; ``packet`` is its dissection when one exists."""
        records = self._core.feed(link_type, timestamp, data)
        if records:
            self._absorb(records, link_type, data, packet)

    def feed_captured(self, link_type: int, timestamp: float, data: bytes) -> None:
        """One packet from a file, whatever its link type."""
        if link_type in _CORE_LINK_TYPES:
            self.feed(link_type, timestamp, data)
            return
        # A link layer the core does not parse: scapy finds the IPv4 header
        # and the core takes the captured bytes from there.
        packet = _dissect(link_type, data)
        ip_bytes = _captured_ip_bytes(packet)
        if ip_bytes is not None:
            self.feed(_RAW_IP, timestamp, ip_bytes, packet)

    def _absorb(self, records: list[Any], link_type: int = _ETHERNET, data: bytes = b"",
                packet: Any = None) -> int:
        gaps = 0
        flows = self._flows
        frame_type = self._frame
        for record in records:
            kind = type(record)
            if kind is frame_type:
                self.messages += 1
                self.tracker.observe(BDOFrame(
                    record.index, record.message,
                    PacketContext(record.timestamp, flows[record.generation],
                                  flow_generation=record.generation),
                    record.stream_sequence))
            elif kind is self._flow_start:
                flows[record.generation] = FlowKey(record.source_ip, record.source_port,
                                                   record.destination_ip, record.destination_port)
            elif kind is self._gap:
                gaps += 1
                self.tcp_gap_resets += 1
            elif kind is self._evicted:
                self.evictions += 1
            elif kind is self._flow_close:
                flow = flows.pop(record.generation)
                # End of replay or capture is no logout.
                if record.cause != "finish":
                    self.tracker.close_flow(flow)
            elif kind is self._rejected:
                _raise_as_python_handler(record.reason, link_type, data, packet)
        return gaps

    def service_gaps(self, now: float) -> int:
        """Advance gap timers on the owner's clock; live sessions only."""
        return self._absorb(self._core.service(now))

    def finish(self) -> None:
        self._absorb(self._core.finish())


def make_core_packet_handler[S](manager: CoreFlowManager[S]) -> Callable[[Any], None]:
    """Hand each sniffed packet's captured bytes to the core.

    ``packet.original`` is the buffer the capture socket returned, before
    scapy dissected it; the packet is never built again from its fields.
    """
    from scapy.layers.l2 import Ether, Loopback  # type: ignore

    link_types = {Ether: _ETHERNET, Loopback: _LOOPBACK}

    def handle(packet: Any) -> None:
        link_type = link_types.get(type(packet))
        if link_type is None:
            # Another link layer: the bytes from the IPv4 header scapy found.
            data = _captured_ip_bytes(packet)
            if data is None:
                return
            link_type = _RAW_IP
        else:
            data = packet.original
            if not isinstance(data, bytes) or not data:
                raise TypeError("packet carries no captured bytes for the compiled core")
        manager.feed(link_type, float(packet.time), data, packet)

    return handle


def iter_capture_file[S](path: Path, manager: CoreFlowManager[S]) -> Iterator[None]:
    """Feed one capture packet at a time to the core, yielding after each.

    The counterpart of ``iter_pcap_file``: same errors for a missing or
    unreadable file, same timestamps, but the packets are read undissected.
    """
    import_scapy()
    from scapy.error import Scapy_Exception  # type: ignore
    from scapy.utils import RawPcapNgReader, RawPcapReader  # type: ignore

    if not path.is_file():
        raise FileNotFoundError(f"Capture file does not exist: {path}")

    source = None
    packets: Any = None
    try:
        source = path.open("rb")
        packets = RawPcapReader(source)  # type: ignore[arg-type]
    except (OSError, ValueError, Scapy_Exception) as exc:
        if source is not None:
            try:
                source.close()
            except BaseException:
                pass
        raise ValueError(f"Could not read capture {path}: {exc}") from exc

    next_generation = isinstance(packets, RawPcapNgReader)
    if not next_generation:
        scale = Decimal(10) ** Decimal(-9 if packets.nano else -6)
        file_link_type = int(packets.linktype)
    active_error = False
    close_error: BaseException | None = None
    try:
        while True:
            try:
                data, meta = next(packets)
            except StopIteration:
                break
            except (OSError, ValueError, Scapy_Exception) as exc:
                raise ValueError(f"Could not read capture {path}: {exc}") from exc
            # The same arithmetic as scapy's dissecting readers, so that the
            # timestamp is the float the Python path sees.
            if next_generation:
                link_type = int(meta.linktype)
                if meta.tshigh is None:
                    timestamp = time.time()
                else:
                    timestamp = float(Decimal((meta.tshigh << 32) + meta.tslow) / Decimal(meta.tsresol))
            else:
                link_type = file_link_type
                timestamp = float(meta.sec + scale * meta.usec)
            # Tracker failures are deliberately outside the reader error
            # wrapper so callers receive the original exception object.
            manager.feed_captured(link_type, timestamp, data)
            yield None
    except BaseException:
        active_error = True
        raise
    finally:
        if packets is not None:
            try:
                packets.close()
            except BaseException as exc:
                close_error = exc
        if source is not None:
            try:
                source.close()
            except BaseException as exc:
                if close_error is None:
                    close_error = exc
        if close_error is not None and not active_error:
            raise ValueError(f"Could not close capture {path}: {close_error}") from close_error

    manager.finish()
