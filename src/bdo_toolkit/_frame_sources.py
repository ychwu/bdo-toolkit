"""Captured bytes in, ordered frame records out, on either core.

Two sources with one shape: ``RustFrameSource`` runs the compiled core and
``PythonFrameSource`` the Python reassembler and framer behind the same
records. ``open_frame_source`` picks the one this process selected (see
``_core``). Both are fed the captured bytes exactly as the file or the
capture socket delivered them; only the Python source dissects them.

Records are told apart by type. Each carries ``frames_seen``: how many frames
the source had found by then, wanted or not.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Protocol

from ._captured_packets import dissect
from ._capture_backend import (
    _extract_ipv4_tcp_payload,
    _validate_unfragmented_ipv4_tcp,
    import_scapy,
    make_packet_handler,
    validate_server_ports,
)
from ._core import CoreName, core_info, load_frame_core
from ._framing import FrameCollectorScanner
from ._protocol import GAP_RESET_SECONDS, BDOFrame, FlowKey, PacketContext
from ._reassembly import _INITIAL_REORDER_GRACE_SECONDS, FlowManager, TCPFlowState, _unwrap_tcp_sequence

# The shared bounds of every hub user.
MAX_FLOWS = 64
MAX_PENDING_SEGMENTS = 2048
MAX_PENDING_BYTES = 8 * 1024 * 1024

# pcap link types the core parses itself: BSD loopback, Ethernet, raw IP.
_LOOPBACK, _ETHERNET, _RAW_IP = 0, 1, 101
_CORE_LINK_TYPES = frozenset({_LOOPBACK, _ETHERNET, _RAW_IP})


class FrameSource(Protocol):
    """What the hub needs from a core."""

    core: CoreName
    server_ports: tuple[int, ...]
    # Record types, for a fast dispatch on ``type(record)``.
    frame: type
    flow_start: type
    gap: type
    evicted: type
    flow_close: type
    rejected: type

    def set_wanted(self, opcodes: Iterable[int] | None) -> None: ...

    def set_windows(self, windows: Iterable[tuple[int, int]] | None) -> None:
        """``(opcode, count)``: after a frame with that opcode, the next
        ``count`` frames of its connection are delivered, wanted or not."""

    def feed(self, link_type: int, timestamp: float, data: bytes) -> list[Any]: ...

    def service(self, now: float) -> list[Any]: ...

    def finish(self) -> list[Any]: ...

    def progress(self) -> tuple[int, float | None]: ...

    def next_deadline(self) -> float | None: ...

    def to_frame(self, record: Any, flow: FlowKey) -> BDOFrame: ...

    def rejection(self, record: Any, link_type: int, data: bytes) -> Exception: ...


def open_frame_source(ports: Iterable[int], *, live: bool = False,
                      idle_seconds: float | None = None,
                      generations: int = 0, frames: int = 0) -> FrameSource:
    """The source of the core this process selected.

    ``generations`` and ``frames`` are what an earlier source of the same
    owner counted; this one numbers its connections and frames after them.
    """
    kind = RustFrameSource if core_info().name == "rust" else PythonFrameSource
    return kind(ports, live=live, idle_seconds=idle_seconds, generations=generations, frames=frames)


def _captured_ip_bytes(link_type: int, data: bytes) -> bytes | None:
    """The captured bytes from the IPv4 header on, when scapy finds one."""
    IP, _, _, _, _ = import_scapy()
    packet = dissect(link_type, data)
    if IP not in packet:
        return None
    original = packet[IP].original
    if not isinstance(original, bytes) or not original:
        raise TypeError("packet carries no captured IPv4 bytes for the compiled core")
    return original


class RustFrameSource:
    """The compiled core. ``live`` selects its service clock."""

    core: CoreName = "rust"

    def __init__(self, ports: Iterable[int], *, live: bool = False,
                 idle_seconds: float | None = None, generations: int = 0, frames: int = 0) -> None:
        self.server_ports = validate_server_ports(ports)
        module = load_frame_core()
        self.frame, self.flow_start, self.gap = module.Frame, module.FlowStart, module.Gap
        self.evicted, self.flow_close, self.rejected = module.Evicted, module.FlowClose, module.Rejected
        self._core = module.FrameCore(server_ports=self.server_ports,
                                      clock="service" if live else "packet",
                                      max_flows=MAX_FLOWS, max_pending_segments=MAX_PENDING_SEGMENTS,
                                      max_pending_bytes=MAX_PENDING_BYTES, idle_seconds=idle_seconds,
                                      first_generation=generations, frames_seen=frames)
        # A live capture of the compiled core feeds this object itself.
        self.capture_core = self._core
        self.set_wanted = self._core.set_wanted
        self.set_windows = self._core.set_windows
        self.service = self._core.service
        self.finish = self._core.finish
        self.progress = self._core.progress
        self.next_deadline = self._core.next_deadline

    def feed(self, link_type: int, timestamp: float, data: bytes) -> list[Any]:
        if link_type not in _CORE_LINK_TYPES:
            # A link layer the core does not parse: scapy finds the IPv4
            # header and the core takes the captured bytes from there.
            ip_bytes = _captured_ip_bytes(link_type, data)
            if ip_bytes is None:
                return []
            link_type, data = _RAW_IP, ip_bytes
        records: list[Any] = self._core.feed(link_type, timestamp, data)
        return records

    def to_frame(self, record: Any, flow: FlowKey) -> BDOFrame:
        return BDOFrame(record.index, record.message,
                        PacketContext(record.timestamp, flow, flow_generation=record.generation),
                        record.stream_sequence)

    def rejection(self, record: Any, link_type: int, data: bytes) -> Exception:
        """What ``make_packet_handler`` raises for a packet the core rejected."""
        IP, TCP, _, _, _ = import_scapy()
        packet = dissect(link_type, data)
        if IP in packet and TCP in packet:
            ip = packet[IP]
            try:
                _validate_unfragmented_ipv4_tcp(ip)
                _extract_ipv4_tcp_payload(ip, packet[TCP])
            except ValueError as exc:
                return exc
        return ValueError(f"malformed IPv4/TCP packet ({record.reason.replace('_', ' ')})")


@dataclass(frozen=True, slots=True)
class PythonFrame:
    frame: BDOFrame
    opcode: int
    generation: int
    frames_seen: int
    # It starts before the end of a frame found earlier.
    behind: bool
    # The latest timestamp of any frame of its connection so far.
    flow_latest: float


@dataclass(frozen=True, slots=True)
class PythonFlowStart:
    generation: int
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int


@dataclass(frozen=True, slots=True)
class PythonGap:
    generation: int
    resume_sequence: int
    frames_seen: int


@dataclass(frozen=True, slots=True)
class PythonEvicted:
    generation: int
    frames_seen: int


@dataclass(frozen=True, slots=True)
class PythonFlowClose:
    generation: int
    cause: str
    frames_seen: int


@dataclass(frozen=True, slots=True)
class PythonRejected:
    error: ValueError


class _RecordingFlowManager(FlowManager):
    """The Python reassembler with its callbacks written down in order."""

    def __init__(self, ports: tuple[int, ...], *, live: bool, idle_seconds: float | None) -> None:
        self.records: list[Any] = []
        self.wanted: frozenset[int] | None = frozenset()
        self.windows: dict[int, int] = {}
        # Per connection: messages left in its window, the end of its
        # furthest frame, its latest frame time, and the call (one packet,
        # one service, the finish) that last framed a trigger.
        self._delivery: dict[int, list[Any]] = {}
        self.call = 0
        self.frames = 0
        self.latest_segment: float | None = None
        # True once the packet handler accepted a packet's headers.
        self.entered = False
        self._generations: dict[FlowKey, int] = {}
        self._evicting: int | None = None
        # Connections a SYN replaces, and flows the idle limit removes.
        self._reopening: int | None = None
        self._idling: frozenset[FlowKey] = frozenset()
        self._close_cause = "fin"
        super().__init__(server_ports=ports, scanner_factory=lambda: FrameCollectorScanner(self._framed),
                         track_flow_generations=True, max_flows=MAX_FLOWS,
                         max_pending_segments=MAX_PENDING_SEGMENTS, max_pending_bytes=MAX_PENDING_BYTES,
                         defer_gap_timeouts=live, idle_timeout=idle_seconds,
                         on_flow_reset=self._reset, on_flow_close=self._closed,
                         on_flow_eviction=self._evicted)

    def _new_flow_state(self, flow: FlowKey) -> TCPFlowState:
        state = super()._new_flow_state(flow)
        self._generations[flow] = state.generation
        self.records.append(PythonFlowStart(state.generation, flow.source_ip, flow.source_port,
                                            flow.destination_ip, flow.destination_port))
        return state

    def _framed(self, frame: BDOFrame) -> None:
        self.frames += 1
        # The window is delivery only: it never changes where a frame
        # begins, and it is counted on every frame, wanted or not.
        generation, opcode = frame.context.flow_generation, frame.opcode
        timestamp = frame.context.timestamp
        state = self._delivery.get(generation)
        if state is None:
            state = self._delivery[generation] = [0, None, 0.0, 0]
        start = frame.stream_sequence
        behind = state[1] is not None and start is not None and start < state[1]
        if not behind and start is not None:
            state[1] = start + len(frame.message)
        if timestamp > state[2]:
            state[2] = timestamp
        # Whatever else this call frames after a trigger is delivered too:
        # the module cannot ask for more until the call returns.
        inside = state[0] > 0 or state[3] == self.call
        if state[0] > 0 and not behind:
            # A repeated frame is delivered with the window but is not one
            # of the messages that follow the trigger.
            state[0] -= 1
        after = self.windows.get(opcode, 0)
        if after:
            state[3] = self.call
            if after > state[0]:
                state[0] = after
        if inside or self.wanted is None or opcode in self.wanted:
            self.records.append(PythonFrame(frame, opcode, generation, self.frames, behind, state[2]))

    def _reset(self, flow: FlowKey, generation: int, resume_sequence: int) -> None:
        # Bytes were lost: no window reaches across them.
        state = self._delivery.get(generation)
        if state is None:
            state = self._delivery[generation] = [0, None, 0.0, 0]
        state[0] = 0
        if state[1] is None or state[1] < resume_sequence:
            state[1] = resume_sequence
        self.records.append(PythonGap(generation, resume_sequence, self.frames))

    def _evicted(self) -> None:
        # The evicted flow has left the table but is not closed yet.
        generation = next(number for flow, number in self._generations.items() if flow not in self._flows)
        self._evicting = generation
        self.records.append(PythonEvicted(generation, self.frames))

    def _closed(self, flow: FlowKey) -> None:
        generation = self._generations.pop(flow)
        self._delivery.pop(generation, None)
        cause = self._close_cause
        if generation == self._evicting:
            cause, self._evicting = "evicted", None
        elif generation == self._reopening:
            cause = "reopened"
        elif flow in self._idling:
            cause = "idle"
        self.records.append(PythonFlowClose(generation, cause, self.frames))

    def process_tcp_segment(self, *, source_ip: str, source_port: int, destination_ip: str,
                            destination_port: int, sequence: int, payload: bytes, timestamp: float,
                            syn: bool = False, rst: bool = False, fin: bool = False) -> None:
        self.entered = True
        self.call += 1
        self._close_cause = "rst" if rst else "fin"
        self._reopening = self._generations.get(
            FlowKey(source_ip, source_port, destination_ip, destination_port)) if syn else None
        super().process_tcp_segment(source_ip=source_ip, source_port=source_port,
                                    destination_ip=destination_ip, destination_port=destination_port,
                                    sequence=sequence, payload=payload, timestamp=timestamp,
                                    syn=syn, rst=rst, fin=fin)
        if source_port in self.server_ports:
            self.latest_segment = (timestamp if self.latest_segment is None
                                   else max(self.latest_segment, timestamp))

    def service_gaps(self, now: float) -> int:
        self.call += 1
        self._close_cause, self._reopening = "fin", None
        idle = self._idle_timeout
        if idle is not None:
            self._idling = frozenset(
                flow for flow, state in self._flows.items()
                if state.fin_sequence is None and state.last_activity_at is not None
                and now - state.last_activity_at >= idle)
        try:
            return super().service_gaps(now)
        finally:
            self._idling = frozenset()

    def finish(self) -> None:
        self.call += 1
        self._close_cause, self._reopening = "finish", None
        super().finish()

    def take(self) -> list[Any]:
        records, self.records = self.records, []
        return records

    def next_deadline(self) -> float | None:
        """When ``service_gaps`` next has something to do."""
        due: list[float] = []
        for state in self._flows.values():
            if self._idle_timeout is not None and state.last_activity_at is not None:
                due.append(state.last_activity_at + self._idle_timeout)
            if state.unanchored:
                if state.unanchored_started_at is not None:
                    due.append(state.unanchored_started_at + _INITIAL_REORDER_GRACE_SECONDS)
            elif state.pending:
                if state.gap_started_at is not None:
                    due.append(state.gap_started_at + GAP_RESET_SECONDS)
            elif (state.fin_sequence is not None and state.next_sequence is not None
                  and state.next_sequence < _unwrap_tcp_sequence(state.fin_sequence, state.next_sequence)):
                # A FIN ahead of the received bytes: its timer starts there.
                started = state.gap_started_at if state.gap_started_at is not None else state.fin_observed_at
                if started is not None:
                    due.append(started + GAP_RESET_SECONDS)
        return min(due, default=None)


class PythonFrameSource:
    """The Python handler, reassembler and framer behind the same records."""

    core: CoreName = "python"
    frame: type = PythonFrame
    flow_start: type = PythonFlowStart
    gap: type = PythonGap
    evicted: type = PythonEvicted
    flow_close: type = PythonFlowClose
    rejected: type = PythonRejected

    def __init__(self, ports: Iterable[int], *, live: bool = False,
                 idle_seconds: float | None = None, generations: int = 0, frames: int = 0) -> None:
        self.server_ports = validate_server_ports(ports)
        self._live = live
        self._manager = _RecordingFlowManager(self.server_ports, live=live, idle_seconds=idle_seconds)
        self._manager._next_flow_generation = generations
        self._manager.frames = frames
        self._handler = make_packet_handler(self._manager)
        self.next_deadline = self._manager.next_deadline

    def set_wanted(self, opcodes: Iterable[int] | None) -> None:
        self._manager.wanted = None if opcodes is None else frozenset(opcodes)

    def set_windows(self, windows: Iterable[tuple[int, int]] | None) -> None:
        self._manager.windows = {opcode: count for opcode, count in windows or () if count > 0}

    def feed(self, link_type: int, timestamp: float, data: bytes) -> list[Any]:
        manager = self._manager
        packet = dissect(link_type, data)
        packet.time = timestamp
        manager.entered = False
        try:
            self._handler(packet)
        except ValueError as exc:
            if manager.entered:
                raise
            # The handler refused the packet's headers.
            return [PythonRejected(exc)]
        return manager.take()

    def service(self, now: float) -> list[Any]:
        self._manager.service_gaps(now)
        return self._manager.take()

    def finish(self) -> list[Any]:
        self._manager.finish()
        return self._manager.take()

    def progress(self) -> tuple[int, float | None]:
        return self._manager.frames, self._manager.latest_segment

    def to_frame(self, record: PythonFrame, flow: FlowKey) -> BDOFrame:
        return record.frame

    def rejection(self, record: PythonRejected, link_type: int, data: bytes) -> Exception:
        return record.error


class CaptureConsumer(Protocol):
    """Anything fed captured bytes packet by packet; the hub is the one user."""

    def feed(self, link_type: int, timestamp: float, data: bytes) -> None: ...

    def finish(self) -> None: ...


def iter_capture_file(path: Path, consumer: CaptureConsumer) -> Iterator[None]:
    """Feed one capture packet at a time, yielding after each.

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
            # timestamp is the float a dissected packet would carry.
            if next_generation:
                link_type = int(meta.linktype)
                if meta.tshigh is None:
                    timestamp = time.time()
                else:
                    timestamp = float(Decimal((meta.tshigh << 32) + meta.tslow) / Decimal(meta.tsresol))
            else:
                link_type = file_link_type
                timestamp = float(meta.sec + scale * meta.usec)
            # Consumer failures are deliberately outside the reader error
            # wrapper so callers receive the original exception object.
            consumer.feed(link_type, timestamp, data)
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

    consumer.finish()
