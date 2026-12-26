"""Compare the compiled frame core with the Python reassembler and framer.

The Python side is the reference: ``make_packet_handler`` into a
``FlowManager`` built the way ``TrackedFlowManager`` builds it, with a
``FrameCollectorScanner`` per flow. This module only records what that path
does; it changes nothing in it.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from bdo_toolkit._capture_backend import make_packet_handler, validate_server_ports
from bdo_toolkit._framing import FrameCollectorScanner
from bdo_toolkit._protocol import DEFAULT_SERVER_PORTS, BDOFrame, FlowKey
from bdo_toolkit._reassembly import FlowManager

DEFAULT_PENDING_SEGMENTS = 2048
DEFAULT_PENDING_BYTES = 8 * 1024 * 1024

Normalised = tuple[Any, ...]


def iter_raw_packets(path: Path) -> Iterator[tuple[int, float, bytes]]:
    """Yield ``(link_type, timestamp, captured bytes)`` without dissection.

    The bytes are exactly what the file holds. Timestamps are computed the
    way scapy's dissecting readers compute ``packet.time``, so that
    ``float(packet.time)`` and this value are the same float.
    """

    from scapy.utils import RawPcapNgReader, RawPcapReader  # type: ignore

    power = {False: Decimal(10) ** Decimal(-6), True: Decimal(10) ** Decimal(-9)}
    with path.open("rb") as source:
        reader = RawPcapReader(source)
        if isinstance(reader, RawPcapNgReader):
            for data, meta in reader:
                if meta.tshigh is None:
                    timestamp = float("nan")
                else:
                    timestamp = float(
                        Decimal((meta.tshigh << 32) + meta.tslow) / Decimal(meta.tsresol)
                    )
                yield meta.linktype, timestamp, data
        else:
            scale = power[bool(reader.nano)]
            link_type = reader.linktype
            for data, meta in reader:
                yield link_type, float(meta.sec + scale * meta.usec), data


def _flow_tuple(flow: FlowKey) -> tuple[str, int, str, int]:
    return (flow.source_ip, flow.source_port, flow.destination_ip, flow.destination_port)


def reject_category(message: str) -> str:
    """Map the reference handler's ValueError text to the core's reason."""

    if "fragment" in message:
        return "fragmented"
    if "truncated" in message:
        return "truncated"
    return "bad_header"


class ReferenceCore:
    """The Python reference, recording every callback in order."""

    def __init__(
        self,
        *,
        ports: Iterable[int] = DEFAULT_SERVER_PORTS,
        hints: Iterable[int] = (),
        max_flows: int = 64,
        max_pending_segments: int = DEFAULT_PENDING_SEGMENTS,
        max_pending_bytes: int | None = DEFAULT_PENDING_BYTES,
        clock: str = "packet",
        idle_seconds: float | None = None,
    ) -> None:
        self.records: list[Normalised] = []
        self.frames = 0
        self.evictions = 0
        self._hints = frozenset(hints)
        self.manager = FlowManager(
            server_ports=validate_server_ports(ports),
            scanner_factory=self._scanner,
            track_flow_generations=True,
            max_flows=max_flows,
            max_pending_segments=max_pending_segments,
            max_pending_bytes=max_pending_bytes,
            defer_gap_timeouts=clock == "service",
            idle_timeout=idle_seconds,
            on_flow_close=self._close,
            on_flow_eviction=self._evicted,
            on_flow_reset=self._gap,
        )
        self.server_ports = self.manager.server_ports

    def _scanner(self) -> FrameCollectorScanner:
        # The factory runs exactly once per new connection state.
        self.records.append(("start",))
        return FrameCollectorScanner(self._frame, known_opcodes=self._hints)

    def _frame(self, frame: BDOFrame) -> None:
        self.frames += 1
        self.records.append(
            (
                "frame",
                frame.context.flow_generation,
                frame.index,
                frame.stream_sequence,
                frame.context.timestamp.hex(),
                frame.message,
            )
        )

    def _gap(self, flow: FlowKey, generation: int, resume_sequence: int) -> None:
        self.records.append(("gap", generation, resume_sequence))

    def _evicted(self) -> None:
        self.evictions += 1
        self.records.append(("evicted",))

    def _close(self, flow: FlowKey) -> None:
        self.records.append(("close", _flow_tuple(flow)))

    def process_tcp_segment(self, **segment: Any) -> None:
        self.manager.process_tcp_segment(**segment)

    def finish(self) -> None:
        self.manager.finish()

    def service(self, now: float) -> None:
        self.manager.service_gaps(now)

    def take(self) -> list[Normalised]:
        records, self.records = self.records, []
        return records


class CoreRecorder:
    """The compiled core, with its records reduced to the reference's fields."""

    def __init__(
        self,
        *,
        ports: Iterable[int] = DEFAULT_SERVER_PORTS,
        hints: Iterable[int] = (),
        max_flows: int = 64,
        max_pending_segments: int = DEFAULT_PENDING_SEGMENTS,
        max_pending_bytes: int | None = DEFAULT_PENDING_BYTES,
        clock: str = "packet",
        idle_seconds: float | None = None,
    ) -> None:
        from bdo_toolkit import _framecore

        self._module = _framecore
        self.core = _framecore.FrameCore(
            server_ports=tuple(ports),
            clock=clock,
            idle_seconds=idle_seconds,
            sync_hints=tuple(hints),
            max_flows=max_flows,
            max_pending_segments=max_pending_segments,
            max_pending_bytes=max_pending_bytes,
        )
        self.core.set_wanted(None)
        self._flows: dict[int, tuple[str, int, str, int]] = {}
        self.lost_bytes = 0
        self.standalone_frames = 0
        self.gap_causes: dict[str, int] = {}
        self.close_causes: dict[str, int] = {}

    def normalise(self, records: Iterable[Any]) -> list[Normalised]:
        module = self._module
        result: list[Normalised] = []
        for record in records:
            if isinstance(record, module.Frame):
                self.standalone_frames += record.standalone
                assert record.length == len(record.message)
                assert record.flag == record.message[2]
                assert record.opcode == int.from_bytes(record.message[3:5], "little")
                result.append(
                    (
                        "frame",
                        record.generation,
                        record.index,
                        record.stream_sequence,
                        record.timestamp.hex(),
                        record.message,
                    )
                )
            elif isinstance(record, module.FlowStart):
                self._flows[record.generation] = (
                    record.source_ip,
                    record.source_port,
                    record.destination_ip,
                    record.destination_port,
                )
                result.append(("start",))
            elif isinstance(record, module.Gap):
                self.lost_bytes += max(record.lost_bytes, 0)
                self.gap_causes[record.cause] = self.gap_causes.get(record.cause, 0) + 1
                result.append(("gap", record.generation, record.resume_sequence))
            elif isinstance(record, module.Evicted):
                result.append(("evicted",))
            elif isinstance(record, module.FlowClose):
                self.close_causes[record.cause] = self.close_causes.get(record.cause, 0) + 1
                result.append(("close", self._flows.pop(record.generation)))
            elif isinstance(record, module.Rejected):
                result.append(("rejected", record.reason))
            elif isinstance(record, module.End):
                result.append(("end",))
            else:  # pragma: no cover - a new record type must be handled here
                raise AssertionError(f"unknown record {record!r}")
        return result

    def feed(self, link_type: int, timestamp: float, data: bytes) -> list[Normalised]:
        return self.normalise(self.core.feed(link_type, timestamp, data))

    def service(self, now: float) -> list[Normalised]:
        return self.normalise(self.core.service(now))

    def finish(self) -> list[Normalised]:
        records = self.normalise(self.core.finish())
        assert records and records[-1] == ("end",)
        return records[:-1]


class _SegmentRecorder:
    """Captures what the reference handler passes on for one packet."""

    def __init__(self, ports: Iterable[int]) -> None:
        self.server_ports = frozenset(ports)
        self.segments: list[dict[str, Any]] = []

    def process_tcp_segment(self, **segment: Any) -> None:
        self.segments.append(segment)

    def finish(self) -> None:
        pass


def reference_header_outcome(handler: Any, recorder: _SegmentRecorder, packet: Any) -> Normalised:
    """What the reference handler does with one dissected packet."""

    recorder.segments.clear()
    try:
        handler(packet)
    except ValueError as exc:
        return ("reject", reject_category(str(exc)))
    if not recorder.segments:
        return ("skip",)
    (segment,) = recorder.segments
    return (
        "segment",
        segment["source_ip"],
        segment["source_port"],
        segment["destination_ip"],
        segment["destination_port"],
        segment["sequence"],
        segment["payload"],
        segment["syn"],
        segment["rst"],
        segment["fin"],
    )


def core_header_outcome(core: Any, link_type: int, data: bytes) -> Normalised:
    outcome = tuple(core.parse(link_type, data))
    return ("skip",) if outcome[0] == "skip" else outcome


@dataclass(frozen=True)
class Variant:
    """One reference/core pairing run over a capture."""

    name: str
    hints: tuple[int, ...] = ()
    max_flows: int = 64
    max_pending_segments: int = DEFAULT_PENDING_SEGMENTS
    max_pending_bytes: int | None = DEFAULT_PENDING_BYTES
    clock: str = "packet"
    idle_seconds: float | None = None


@dataclass
class VariantResult:
    name: str
    packets_compared: int = 0
    frames: int = 0
    gaps: int = 0
    evictions: int = 0
    rejected_at: int | None = None
    differences: list[str] = field(default_factory=list)
    counters: dict[str, int] = field(default_factory=dict)
    gap_causes: dict[str, int] = field(default_factory=dict)
    close_causes: dict[str, int] = field(default_factory=dict)
    standalone_frames: int = 0


@dataclass
class CaptureResult:
    path: str
    packets: int = 0
    link_types: dict[int, int] = field(default_factory=dict)
    header_outcomes: dict[str, int] = field(default_factory=dict)
    header_differences: list[str] = field(default_factory=list)
    timestamp_differences: int = 0
    variants: list[VariantResult] = field(default_factory=list)
    error: str | None = None

    @property
    def identical(self) -> bool:
        return (
            self.error is None
            and not self.header_differences
            and not self.timestamp_differences
            and all(not variant.differences for variant in self.variants)
        )


def _describe(record: Normalised | None) -> str:
    if record is None:
        return "nothing"
    if record[0] == "frame":
        _, generation, index, sequence, timestamp, message = record
        return (
            f"frame(gen={generation}, index={index}, seq={sequence}, "
            f"ts={float.fromhex(timestamp)!r}, len={len(message)}, "
            f"opcode=0x{int.from_bytes(message[3:5], 'little'):04X})"
        )
    return repr(record)


def _first_difference(expected: list[Normalised], actual: list[Normalised]) -> str:
    for position, (left, right) in enumerate(zip(expected, actual)):
        if left != right:
            return f"record {position}: reference {_describe(left)}, core {_describe(right)}"
    longer, side = (expected, "reference") if len(expected) > len(actual) else (actual, "core")
    extra = longer[min(len(expected), len(actual))]
    return (
        f"reference released {len(expected)} records, core {len(actual)}; "
        f"first extra on the {side} side: {_describe(extra)}"
    )


class ComparedPair:
    def __init__(self, variant: Variant, ports: tuple[int, ...]) -> None:
        self.result = VariantResult(variant.name)
        options: dict[str, Any] = dict(
            ports=ports,
            hints=variant.hints,
            max_flows=variant.max_flows,
            max_pending_segments=variant.max_pending_segments,
            max_pending_bytes=variant.max_pending_bytes,
            clock=variant.clock,
            idle_seconds=variant.idle_seconds,
        )
        self.reference = ReferenceCore(**options)
        self.handler = make_packet_handler(self.reference)
        self.core = CoreRecorder(**options)
        self.active = True

    def _compare(self, where: str, expected: list[Normalised], actual: list[Normalised]) -> None:
        self.result.frames += sum(1 for record in expected if record[0] == "frame")
        self.result.gaps += sum(1 for record in expected if record[0] == "gap")
        if expected != actual:
            self.result.differences.append(f"{where}: {_first_difference(expected, actual)}")
            # After the first divergence the two sides hold different state.
            self.active = False

    def packet(self, number: int, packet: Any, link_type: int, timestamp: float, data: bytes) -> None:
        if not self.active:
            return
        self.result.packets_compared += 1
        try:
            self.handler(packet)
            expected = self.reference.take()
        except ValueError as exc:
            expected = self.reference.take() + [("rejected", reject_category(str(exc)))]
            self.result.rejected_at = number
            self.active = False
            actual = self.core.feed(link_type, timestamp, data)
            self._compare(f"packet {number} (reference raised)", expected, actual)
            self.active = False
            return
        actual = self.core.feed(link_type, timestamp, data)
        self._compare(f"packet {number}", expected, actual)

    def service(self, now: float) -> None:
        """Advance both sides' timers on the owner's clock."""

        if self.active:
            self.reference.service(now)
            self._compare(f"service({now!r})", self.reference.take(), self.core.service(now))

    def finish(self) -> None:
        if self.active:
            self.reference.finish()
            self._compare("finish", self.reference.take(), self.core.finish())
        result = self.result
        result.counters = dict(self.core.core.counters())
        result.evictions = self.reference.evictions
        result.gap_causes = dict(self.core.gap_causes)
        result.close_causes = dict(self.core.close_causes)
        result.standalone_frames = self.core.standalone_frames
        if self.result.differences or self.result.rejected_at is not None:
            return
        counters = result.counters
        checks = (
            ("tcp_gap_resets", self.reference.manager.tcp_gap_resets),
            ("flow_state_evictions", self.reference.evictions),
            ("frames", self.reference.frames),
        )
        for name, expected in checks:
            if counters[name] != expected:
                result.differences.append(
                    f"counter {name}: reference {expected}, core {counters[name]}"
                )
        # Fields the reference does not have are checked against each other.
        consistency = (
            ("bytes_lost", self.core.lost_bytes),
            ("frames_delivered", counters["frames"]),
            ("frames_unwanted", 0),
            ("frames_standalone", self.core.standalone_frames),
            ("flows_closed", counters["flows_started"]),
            ("active_flows", 0),
            ("pending_segments", 0),
            ("pending_bytes", 0),
            (
                "tcp_gap_resets",
                counters["gap_timeout"] + counters["gap_capacity"]
                + counters["gap_fin"] + counters["gap_drain"],
            ),
            (
                "bytes_in_order",
                counters["bytes_framed"] + counters["bytes_unframed"],
            ),
        )
        for name, expected in consistency:
            if counters[name] != expected:
                result.differences.append(
                    f"consistency {name}: expected {expected}, core {counters[name]}"
                )


def compare_capture(
    path: Path,
    *,
    ports: Iterable[int] = DEFAULT_SERVER_PORTS,
    variants: Iterable[Variant] = (Variant("raw"),),
    max_listed: int = 5,
) -> CaptureResult:
    """Run one capture through the reference and the core, packet by packet.

    The reference reads the file with scapy's dissecting reader, exactly as
    ``iter_pcap_file`` does. The core gets the captured bytes from the raw
    reader. Each packet is dissected once and handed to every variant.
    """

    from scapy.error import Scapy_Exception  # type: ignore
    from scapy.utils import PcapReader  # type: ignore

    port_tuple = tuple(validate_server_ports(ports))
    result = CaptureResult(str(path))
    pairs = [ComparedPair(variant, port_tuple) for variant in variants]
    recorder = _SegmentRecorder(port_tuple)
    header_handler = make_packet_handler(recorder)
    header_core = pairs[0].core.core if pairs else CoreRecorder(ports=port_tuple).core
    raw_packets = iter_raw_packets(path)
    try:
        with path.open("rb") as source:
            reader = PcapReader(source)
            number = 0
            while True:
                try:
                    packet = next(reader)
                except StopIteration:
                    break
                raw = next(raw_packets, None)
                if raw is None:
                    result.error = f"raw reader ended before packet {number}"
                    break
                link_type, timestamp, data = raw
                result.link_types[link_type] = result.link_types.get(link_type, 0) + 1
                if float(packet.time).hex() != timestamp.hex():
                    result.timestamp_differences += 1
                    if result.timestamp_differences <= max_listed:
                        result.header_differences.append(
                            f"packet {number}: timestamp reference "
                            f"{float(packet.time)!r}, raw reader {timestamp!r}"
                        )

                expected = reference_header_outcome(header_handler, recorder, packet)
                actual = core_header_outcome(header_core, link_type, data)
                key = expected[0] if expected == actual else f"{expected[0]}!={actual[0]}"
                result.header_outcomes[key] = result.header_outcomes.get(key, 0) + 1
                if expected != actual and len(result.header_differences) < max_listed:
                    result.header_differences.append(
                        f"packet {number}: header reference {expected[:6]}, core {actual[:6]}"
                    )

                for pair in pairs:
                    pair.packet(number, packet, link_type, timestamp, data)
                number += 1
            else:  # pragma: no cover
                pass
            if result.error is None and next(raw_packets, None) is not None:
                result.error = f"raw reader has packets after packet {number}"
            result.packets = number
    except (OSError, ValueError, EOFError, Scapy_Exception) as exc:
        result.error = f"could not read capture: {exc!r}"
    finally:
        raw_packets.close()
    for pair in pairs:
        pair.finish()
        result.variants.append(pair.result)
    return result


def ipv4_tcp_packet(
    *,
    sequence: int,
    payload: bytes = b"",
    flags: int = 0x10,
    source: str = "203.0.113.10",
    source_port: int = 8889,
    destination: str = "198.51.100.20",
    destination_port: int = 51000,
    ip_options: bytes = b"",
    tcp_options: bytes = b"",
    padding: bytes = b"",
    vlan_tags: int = 0,
    more_fragments: bool = False,
    fragment_offset: int = 0,
    protocol: int = 6,
) -> bytes:
    """Build one Ethernet/IPv4/TCP packet by hand, without scapy."""

    assert len(ip_options) % 4 == 0 and len(tcp_options) % 4 == 0
    tcp_header = (
        source_port.to_bytes(2, "big")
        + destination_port.to_bytes(2, "big")
        + (sequence & 0xFFFFFFFF).to_bytes(4, "big")
        + bytes(4)
        + bytes([((20 + len(tcp_options)) // 4) << 4, flags])
        + (0xFFFF).to_bytes(2, "big")
        + bytes(4)
        + tcp_options
    )
    total = 20 + len(ip_options) + len(tcp_header) + len(payload)
    ip_header = (
        bytes([0x40 | ((20 + len(ip_options)) // 4), 0])
        + total.to_bytes(2, "big")
        + bytes(2)
        + ((0x2000 if more_fragments else 0) | fragment_offset).to_bytes(2, "big")
        + bytes([64, protocol, 0, 0])
        + bytes(int(part) for part in source.split("."))
        + bytes(int(part) for part in destination.split("."))
        + ip_options
    )
    ethernet = bytes(12) + b"".join(b"\x81\x00\x00\x01" for _ in range(vlan_tags)) + b"\x08\x00"
    return ethernet + ip_header + tcp_header + payload + padding


def dissect(data: bytes, timestamp: float = 0.0, link_type: int = 1) -> Any:
    """Dissect captured bytes the way scapy's file reader does."""

    from scapy.config import conf  # type: ignore
    import scapy.layers.inet  # type: ignore  # noqa: F401
    import scapy.layers.l2  # type: ignore  # noqa: F401

    try:
        packet = conf.l2types.num2layer[link_type](data)
    except Exception:
        packet = conf.raw_layer(data)
    packet.time = timestamp
    return packet


def core_available() -> bool:
    """Is the compiled extension built? Independent of which core is selected."""

    try:
        import bdo_toolkit._framecore  # noqa: F401
    except ModuleNotFoundError:
        return False
    return True
