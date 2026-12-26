"""Scan a reassembled application byte stream for target BDO messages."""

from __future__ import annotations

from collections import deque
from typing import Callable, Iterable, Optional

from ._record_geometry import fields_fit_record, infer_repeat_stride, uniform_stride
from ._protocol import (
    CHARACTER_LOAD_CONTEXT,
    MAX_PLAUSIBLE_ITEM_ID,
    MAX_TARGET_MESSAGE_LENGTH,
    BDOFrame,
    EventCallback,
    EventSpec,
    LootEvent,
    PacketContext,
)

_TRANSFER_RECORD_MARKER = b"\x00" * 4 + b"\xff" * 8
_TRANSFER_RECORD_MARKER_DELTA = 8
_TRANSFER_QUANTITY_BYTES = 4
_INVENTORY_SNAPSHOT_QUANTITY_BYTES = 8

type MessageObserver = Callable[
    [int, int, str, PacketContext, Optional[int]],
    object,
]


def _structural_instance_offset(spec: EventSpec) -> Optional[int]:
    if spec.label == "INVENTORY_TRANSFER":
        return spec.item_instance_offset
    if spec.label == "INVENTORY_TO_STORAGE":
        return spec.storage_instance_offset
    return None


def _supports_structural_record_scan(spec: EventSpec) -> bool:
    instance_offset = _structural_instance_offset(spec)
    return (
        instance_offset is not None
        and spec.quantity_offset - spec.item_offset == 4
        and instance_offset - spec.item_offset >= 20
    )


def _looks_like_transfer_record(
    message: bytes,
    item_offset: int,
    instance_delta: int,
) -> bool:
    required_end = item_offset + max(20, instance_delta + 8)
    if item_offset < 0 or required_end > len(message):
        return False
    item_id = int.from_bytes(message[item_offset : item_offset + 4], "little")
    quantity = int.from_bytes(message[item_offset + 4 : item_offset + 8], "little")
    instance = message[item_offset + instance_delta : item_offset + instance_delta + 8]
    return (
        0 < item_id <= MAX_PLAUSIBLE_ITEM_ID
        and quantity > 0
        and instance not in (b"\x00" * 8, b"\xff" * 8)
        and message[
            item_offset
            + _TRANSFER_RECORD_MARKER_DELTA : item_offset
            + _TRANSFER_RECORD_MARKER_DELTA
            + len(_TRANSFER_RECORD_MARKER)
        ]
        == _TRANSFER_RECORD_MARKER
    )


def _has_plausible_transfer_record_values(
    message: bytes,
    *,
    item_offset: int,
    quantity_offset: int,
    instance_offset: int,
    quantity_bytes: int,
) -> bool:
    """Validate the value-bearing fields that every transfer record needs."""
    required_end = max(
        item_offset + 4,
        quantity_offset + quantity_bytes,
        instance_offset + 8,
    )
    if min(item_offset, quantity_offset, instance_offset) < 0:
        return False
    if required_end > len(message):
        return False

    item_id = int.from_bytes(message[item_offset : item_offset + 4], "little")
    quantity = int.from_bytes(
        message[quantity_offset : quantity_offset + quantity_bytes],
        "little",
    )
    instance = message[instance_offset : instance_offset + 8]
    return (
        0 < item_id <= MAX_PLAUSIBLE_ITEM_ID
        and quantity > 0
        and instance not in (b"\x00" * 8, b"\xff" * 8)
    )


def _declared_inventory_snapshot_record_deltas(
    spec: EventSpec,
    message: bytes,
) -> Optional[list[int]]:
    """Prove a character-load inventory batch from its declared count.

    The wrapper's uint16 count has moved between patches, so search the framed
    header rather than pinning its offset.  Each viable declaration must imply
    the same ``length = base + (count - 1) * stride`` geometry, and every
    declared item/quantity/instance tuple must validate.  This makes a
    zero-context load atomic: a corrupt record invalidates the whole frame.

    Multiple copies of the same count are harmless.  Competing declarations
    that imply different geometries are ambiguous and fail closed.
    """
    if spec.label != "INVENTORY_TRANSFER":
        return None
    instance_offset = spec.item_instance_offset
    base_length = spec.single_record_message_length
    if instance_offset is None or base_length is None:
        return None

    # Counts are wrapper metadata and therefore must precede the calibrated
    # first item.  Skip the five-byte generic frame header itself.
    search_end = min(spec.item_offset, len(message))
    geometries: dict[tuple[int, Optional[int]], list[int]] = {}
    for count_offset in range(5, max(5, search_end - 1)):
        declared_count = int.from_bytes(
            message[count_offset : count_offset + 2], "little"
        )
        if declared_count <= 0:
            continue

        if declared_count == 1:
            if len(message) != base_length:
                continue
            stride: Optional[int] = None
            deltas = [0]
        else:
            stride = infer_repeat_stride(len(message), base_length, declared_count)
            if stride is None:
                continue
            prefix_length = base_length - stride
            if prefix_length < 5 or count_offset + 2 > prefix_length:
                continue
            if len(message) - prefix_length != declared_count * stride:
                continue

            if not fields_fit_record(
                prefix_length,
                stride,
                (
                    (spec.item_offset, 4),
                    (spec.quantity_offset, _INVENTORY_SNAPSHOT_QUANTITY_BYTES),
                    (instance_offset, 8),
                ),
            ):
                continue
            deltas = [stride * index for index in range(declared_count)]

        if not all(
            _has_plausible_transfer_record_values(
                message,
                item_offset=spec.item_offset + delta,
                quantity_offset=spec.quantity_offset + delta,
                instance_offset=instance_offset + delta,
                quantity_bytes=_INVENTORY_SNAPSHOT_QUANTITY_BYTES,
            )
            for delta in deltas
        ):
            continue
        geometries[(declared_count, stride)] = deltas

    if len(geometries) != 1:
        return None
    return next(iter(geometries.values()))


def _declared_storage_record_deltas(
    spec: EventSpec,
    message: bytes,
) -> Optional[list[int]]:
    """Validate storage records against the calibration-learned count field.

    The count position is profile data discovered from record geometry; it is
    not a decoder layout constant.  A different header byte can coincidentally
    equal the right count, so production decoding must never select a count
    column independently for each message.  Missing authority or any
    contradiction returns an empty list and therefore cannot fall back to
    marker-only partial decoding.
    """
    if spec.label != "INVENTORY_TO_STORAGE":
        return None
    instance_offset = _structural_instance_offset(spec)
    base_length = spec.single_record_message_length
    count_offset = spec.record_count_offset
    if instance_offset is None or base_length is None or count_offset is None:
        return []
    if count_offset < 5 or count_offset + 2 > min(spec.item_offset, len(message)):
        return []

    declared_count = int.from_bytes(
        message[count_offset : count_offset + 2],
        "little",
    )
    if declared_count <= 0:
        return []
    if declared_count == 1:
        if len(message) != base_length:
            return []
        deltas = [0]
    else:
        stride = infer_repeat_stride(len(message), base_length, declared_count)
        if stride is None:
            return []
        prefix_length = base_length - stride
        if (
            prefix_length < 5
            or count_offset + 2 > prefix_length
            or len(message) - prefix_length != declared_count * stride
        ):
            return []

        if not fields_fit_record(
            prefix_length,
            stride,
            (
                (spec.item_offset, 4),
                (spec.quantity_offset, _TRANSFER_QUANTITY_BYTES),
                (instance_offset, 8),
            ),
        ):
            return []
        deltas = [stride * index for index in range(declared_count)]

    if not all(
        _has_plausible_transfer_record_values(
            message,
            item_offset=spec.item_offset + delta,
            quantity_offset=spec.quantity_offset + delta,
            instance_offset=instance_offset + delta,
            quantity_bytes=_TRANSFER_QUANTITY_BYTES,
        )
        for delta in deltas
    ):
        return []
    return deltas


def _structural_record_deltas(
    spec: EventSpec,
    message: bytes,
    declared_storage_deltas: Optional[list[int]],
) -> Optional[list[int]]:
    """Find every repeated transfer record without trusting a saved stride.

    Profiles calibrated from a single action know the first-record offsets and
    base message length but cannot know the distance to a record that was never
    observed. Storage wrappers use their calibration-owned count field above;
    other transfer families may use their item-record marker and relative
    instance offset. The base-length equation guards against marker-like bytes
    elsewhere in the same message.

    None means structural validation is unsupported for this spec. An empty
    list means it was attempted and rejected; configured-stride fallback must
    not turn that rejection into a partial or unvalidated event.
    """
    if declared_storage_deltas is not None:
        return declared_storage_deltas

    instance_offset = _structural_instance_offset(spec)
    if instance_offset is None or not _supports_structural_record_scan(spec):
        return None
    instance_delta = instance_offset - spec.item_offset

    offsets: list[int] = []
    search_at = spec.item_offset + _TRANSFER_RECORD_MARKER_DELTA
    while True:
        marker_at = message.find(_TRANSFER_RECORD_MARKER, search_at)
        if marker_at < 0:
            break
        search_at = marker_at + 1
        item_offset = marker_at - _TRANSFER_RECORD_MARKER_DELTA
        if item_offset < spec.item_offset:
            continue
        if _looks_like_transfer_record(message, item_offset, instance_delta):
            offsets.append(item_offset)

    # The calibrated first record is the anchor. Refuse a partial or shifted
    # match instead of turning an embedded item structure into an event.
    if not offsets or offsets[0] != spec.item_offset:
        return []

    if len(offsets) > 1:
        candidate_stride = uniform_stride(offsets)
        minimum_stride = max(20, instance_delta + 8)
        if candidate_stride is None or candidate_stride < minimum_stride:
            return []
        inferred_stride = candidate_stride
    else:
        inferred_stride = 0

    base_length = spec.single_record_message_length
    if base_length is not None:
        expected_length = base_length + (len(offsets) - 1) * inferred_stride
        if len(message) != expected_length:
            return []

    return [offset - spec.item_offset for offset in offsets]


def _configured_message_length_matches_spec(
    spec: EventSpec,
    message_length: int,
) -> bool:
    base_length = spec.single_record_message_length
    if base_length is None:
        return True
    if spec.repeat_stride is None:
        return message_length == base_length
    extra_records_length = message_length - base_length
    return extra_records_length >= 0 and extra_records_length % spec.repeat_stride == 0


# One chain of length fields that has not been disproven, as a list.
_POINTS = 0  # evidence so far
_ORIGIN = 1  # where the chain began; never moves, so it says which is older
_EVIDENCED = 2  # the first boundary from which the chain is proven, or -1
_LAST = 3  # start of the chain's last frame
_COUNTED = 4  # 1 if that frame's own header counted as evidence
_HELD_FROM = 5  # the chain's first boundary whose bytes are still held
_FRAMES = 6  # frames so far
_BORN_AT_EDGE = 7  # 1 if the chain began at a segment edge
_CONTESTED = 8  # the last boundary where it beat a chain that may be the stream's
_BORN_SEGMENT = 9  # segments fed before the edge it began at


def _chain(position: int) -> list[int]:
    return [0, position, -1, position, 0, position, 0, 0, 0, 0]


def _chain_at_edge(position: int, segments: int) -> list[int]:
    return [1, position, -1, position, 0, position, 0, 1, 0, segments]


class FrameCollectorScanner:
    """Collect length-framed BDO messages from one reassembled stream.

    At a known message boundary every length field is trusted. When the
    boundary is not known (the stream was joined inside a connection, or
    bytes were lost) a length field alone proves nothing, so the scanner
    follows every chain of length fields at once and delivers nothing until
    one chain is proven. Two things count as evidence for a chain: one of
    its boundaries falls on a TCP segment edge, or one of its frames carries
    a flag and opcode this connection has already shown in a proven frame.
    A chain with ``_PROOF_POINTS`` of them is proven, and so is one that
    runs from the first byte after a start or gap to the end of one of the
    first segments. The messages held so far are then delivered, each with the context of the segment that
    completed it.
    """

    _PROOF_POINTS = 3
    # A chain that began at a segment edge and meets another within this
    # many segments is taken to have begun on a boundary.
    _BIRTH_SEGMENTS = 4
    # At a gap or the end of the connection no more evidence can arrive.
    _FLUSH_POINTS = 2
    # Unproven bytes held so that a chain proven late still has its messages.
    _MAX_HELD_BYTES = 8 * 1024 * 1024
    _MAX_HELD_SEGMENTS = 8192

    def __init__(
        self,
        callback: Callable[[BDOFrame], None],
        known_opcodes: Iterable[int] = (),
    ) -> None:
        self._callback = callback
        # Opcodes counted as already seen on every connection.
        self._known_opcodes = frozenset(known_opcodes)
        self._buffer = bytearray()
        self._buffer_start_sequence: Optional[int] = None
        self._frame_index = 0
        self._synchronized = False
        self._framed_stream_start: Optional[int] = None
        # Headers of proven frames: flag << 16 | opcode.
        self._seen: set[int] = set()
        # The search for a boundary. Offsets count stream bytes this scanner
        # was fed and never go back; ``_base`` is the offset of ``_buffer[0]``.
        self._base = 0
        self._position = 0
        self._resume = 0
        self._at_segment_start = True
        # Offset of the first byte after a start or gap, while the search
        # that began there goes on; segments searched so far.
        self._first_byte = -1
        self._segments = 0
        # Boundary -> the best chain that ends a frame there.
        self._chains: dict[int, list[int]] = {}
        self._segment_ends: deque[tuple[int, PacketContext]] = deque()

    def reset(self) -> None:
        """Bytes were lost: deliver what is proven enough, then start over."""
        self._flush()
        self._base += len(self._buffer)
        self._buffer.clear()
        self._buffer_start_sequence = None
        self._synchronized = False
        self._framed_stream_start = None
        self._restart_search()
        self._at_segment_start = True

    def finish(self) -> None:
        """The connection is over: no more evidence will arrive."""
        self.reset()

    def start_at_boundary(self) -> None:
        """The next byte fed is the first of the connection (a SYN was seen)."""
        if not self._buffer:
            self._synchronized = True
            self._at_segment_start = False

    def can_anchor_at_start(self, data: bytes) -> bool:
        """Return whether byte zero is an evidence-backed frame boundary."""
        if len(data) < 5:
            return False
        first_length = int.from_bytes(data[0:2], "little")
        if not 5 <= first_length <= MAX_TARGET_MESSAGE_LENGTH:
            return False
        opcode = int.from_bytes(data[3:5], "little")
        if opcode in self._known_opcodes:
            return True
        if first_length == len(data):
            return True
        if first_length + 5 > len(data):
            return False
        second_length = int.from_bytes(
            data[first_length : first_length + 2], "little"
        )
        return (
            5 <= second_length <= MAX_TARGET_MESSAGE_LENGTH
            and first_length + second_length <= len(data)
        )

    def feed(self, data: bytes, context: PacketContext) -> None:
        if not data:
            return
        if not self._buffer:
            self._buffer_start_sequence = context.stream_start
        if self._at_segment_start:
            # The first byte after a gap or a midstream start begins a segment.
            self._at_segment_start = False
            start = self._base + len(self._buffer)
            self._first_byte = start
            self._chains[start] = _chain_at_edge(start, self._segments)
        self._buffer.extend(data)
        if self._synchronized:
            self._scan(context)
        else:
            self._search(context)

    def scan_standalone(self, data: bytes, context: PacketContext) -> None:
        """Frame retransmitted bytes from before the first byte in the stream.

        They are judged as a stream of their own that ends at once: one
        segment, delivered if a chain fills it exactly or has the evidence
        ``_flush`` asks for.
        """
        if not data:
            return
        # Bytes the stream already holds must not gain new boundaries when a
        # retransmission cuts into an outer frame: neither framed bytes nor
        # held ones. Only an earlier prefix can be recovered by itself.
        stream_start = self._framed_stream_start
        if stream_start is None and self._buffer:
            stream_start = self._buffer_start_sequence
        if stream_start is not None and context.stream_start is not None:
            prefix_length = stream_start - context.stream_start
            if prefix_length <= 0:
                return
            data = data[:prefix_length]
        probe = FrameCollectorScanner(self._callback, self._known_opcodes)
        probe._seen = self._seen
        probe._frame_index = self._frame_index
        probe.feed(bytes(data), context)
        probe.finish()
        self._frame_index = probe._frame_index

    def _discard_prefix(self, byte_count: int) -> None:
        if byte_count <= 0:
            return
        del self._buffer[:byte_count]
        self._base += byte_count
        if self._buffer_start_sequence is not None:
            self._buffer_start_sequence += byte_count
        if not self._buffer:
            self._buffer_start_sequence = None

    def _restart_search(self) -> None:
        self._chains.clear()
        self._segment_ends.clear()
        self._position = self._resume = self._base
        self._first_byte = -1

    def _emit(self, length: int, context: PacketContext) -> None:
        buffer = self._buffer
        frame = BDOFrame(
            index=self._frame_index,
            message=bytes(buffer[:length]),
            context=context,
            stream_sequence=self._buffer_start_sequence,
        )
        self._frame_index += 1
        self._seen.add(buffer[2] << 16 | buffer[4] << 8 | buffer[3])
        if self._framed_stream_start is None:
            self._framed_stream_start = self._buffer_start_sequence
        self._callback(frame)

    def _scan(self, context: PacketContext) -> None:
        """Frame from a proven boundary."""
        buffer = self._buffer
        while len(buffer) >= 5:
            length = buffer[0] | buffer[1] << 8
            if length < 5:
                # No message is this short, so the boundary was lost. Look
                # again from the next byte, with nothing taken on trust.
                self._synchronized = False
                self._discard_prefix(1)
                self._restart_search()
                self._search(context)
                return
            if length > len(buffer):
                # Fragmentation is normal after a boundary has been proven.
                # Bytes inside this incomplete frame are never read as a
                # header; only a gap or an impossible length ends the trust.
                return
            self._emit(length, context)
            self._discard_prefix(length)

    def _search(self, context: PacketContext) -> None:
        """Follow every chain of length fields through the new bytes."""
        buffer, chains = self._buffer, self._chains
        seen, hints = self._seen, self._known_opcodes
        base = self._base
        end = base + len(buffer)
        self._segment_ends.append((end, context))
        self._segments += 1
        position = self._position
        proof = self._PROOF_POINTS
        early = self._resume + MAX_TARGET_MESSAGE_LENGTH
        last_header = end - 5
        while position <= last_header:
            index = position - base
            length = buffer[index] | buffer[index + 1] << 8
            if length < 5:
                # No chain continues here, and none starts.
                chains.pop(position, None)
                position += 1
                continue
            chain = chains.pop(position, None)
            if chain is None:
                chain = _chain(position)
            else:
                chain[_LAST] = position
                chain[_COUNTED] = 0
            chain[_FRAMES] += 1
            opcode = buffer[index + 3] | buffer[index + 4] << 8
            if (buffer[index + 2] << 16 | opcode) in seen or opcode in hints:
                chain[_POINTS] += 1
                chain[_COUNTED] = 1
                if chain[_EVIDENCED] < 0:
                    chain[_EVIDENCED] = position
                if chain[_POINTS] >= proof:
                    self._commit(chain, position)
                    self._scan(context)
                    return
            target = position + length
            other = chains.get(target)
            if other is None:
                chains[target] = chain
            else:
                chains[target] = self._meeting(chain, other, target, early)
            position += 1
        self._position = position
        # This segment ends here: evidence for a chain with a boundary here.
        chain = chains.get(end)
        if chain is None:
            chains[end] = _chain_at_edge(end, self._segments)
        else:
            # A chain from a false start rarely meets a segment edge, and
            # then mostly far on. One that began at an edge and meets
            # another this soon began on a boundary.
            since_birth = self._segments - chain[_BORN_SEGMENT]
            near = (
                chain[_BORN_AT_EDGE]
                and chain[_EVIDENCED] < 0
                and since_birth <= self._BIRTH_SEGMENTS
            )
            chain[_POINTS] += 1
            chain[_LAST] = end
            chain[_COUNTED] = 0
            if chain[_EVIDENCED] < 0:
                chain[_EVIDENCED] = chain[_ORIGIN] if near else end
            if chain[_POINTS] >= proof or (
                # From the first byte after a start or gap: no other chain
                # had that edge, so the one meeting is enough.
                near and chain[_ORIGIN] == self._first_byte
            ):
                del chains[end]
                self._commit(chain, end)
                return
        self._bound_held_bytes()

    @staticmethod
    def _meeting(
        chain: list[int], other: list[int], target: int, early: int
    ) -> list[int]:
        """Two frames end at ``target``: which chain goes on from there?

        At most one is the stream's. Two more points of evidence decide it;
        one point is too often chance. Otherwise the chain that began
        earlier wins: a run of nested records begins inside the message
        that holds it. The exception is a chain that began inside a cut
        message, before the stream's own could: of two chains that began
        within one maximum message of where the search started, neither
        inside the other's last frame, one with over twice the frames wins.
        Evidence here is what a chain had before this frame, less the edge
        it began at. The winner keeps the better score.
        """
        mine = chain[_POINTS] - chain[_COUNTED] - chain[_BORN_AT_EDGE]
        theirs = other[_POINTS] - other[_COUNTED] - other[_BORN_AT_EDGE]
        older, younger = (chain, other) if chain[_ORIGIN] < other[_ORIGIN] else (other, chain)
        # A chain that began inside the older one's last frame may be a run
        # of records in that message.
        nested = younger[_ORIGIN] > older[_LAST]
        if mine - theirs >= 2 or theirs - mine >= 2:
            winner = chain if mine > theirs else other
            doubt = not nested
        elif (
            not nested
            and younger[_ORIGIN] <= early
            and younger[_FRAMES] >= 2 * older[_FRAMES] + 2
        ):
            winner = younger
            doubt = False
        else:
            winner = older
            doubt = not nested and older[_FRAMES] < 2 * younger[_FRAMES] + 2
        loser = other if winner is chain else chain
        if loser[_POINTS] > winner[_POINTS]:
            winner[_POINTS] = loser[_POINTS]
        if doubt and loser[_ORIGIN] <= early:
            # The loser is old enough to be the stream's own and was not
            # clearly outnumbered: what the winner held before this
            # boundary is in doubt.
            winner[_CONTESTED] = target
        return winner

    def _commit(self, chain: list[int], boundary: int) -> None:
        """Deliver the proven chain's held messages and frame on from ``boundary``.

        The chain is proven from its first evidence on. So is any part more
        than one maximum message after the point where the search began and
        after the last boundary where it beat a chain that may have been the
        stream's own: a chain that began inside a cut message has met the
        stream's own by then. Earlier held messages are delivered only as
        far back as each carries a flag and opcode the proven part, or the
        connection before it, also shows; the first one that does not ends
        it.
        """
        evidenced, held_from = chain[_EVIDENCED], chain[_HELD_FROM]
        buffer, ends = self._buffer, self._segment_ends
        seen, hints = self._seen, self._known_opcodes
        if held_from < self._base:
            held_from = boundary
        self._discard_prefix(held_from - self._base)
        base = self._base
        proven_from = max(chain[_CONTESTED], self._resume + MAX_TARGET_MESSAGE_LENGTH)
        if 0 <= evidenced < proven_from:
            proven_from = evidenced
        unproven: list[tuple[int, int, int]] = []
        shown: set[int] = set()
        position = base
        while position < boundary:
            index = position - base
            length = buffer[index] | buffer[index + 1] << 8
            header = buffer[index + 2] << 16 | buffer[index + 4] << 8 | buffer[index + 3]
            if position < proven_from:
                unproven.append((position, length, header))
            else:
                shown.add(header)
            position += length
        deliver_from = base
        for position, length, header in unproven:
            if not (header in shown or header in seen or header & 0xFFFF in hints):
                deliver_from = position + length
        while self._base < boundary:
            position = self._base
            length = buffer[0] | buffer[1] << 8
            if position >= deliver_from:
                finished = position + length
                while ends[0][0] < finished:
                    ends.popleft()
                self._emit(length, ends[0][1])
            self._discard_prefix(length)
        self._synchronized = True
        self._restart_search()

    def _flush(self) -> None:
        """Deliver the best unproven chain if two things speak for it."""
        if self._synchronized or not self._buffer:
            return
        end = self._base + len(self._buffer)
        best: Optional[tuple[list[int], int]] = None
        for target, chain in self._chains.items():
            boundary = target if target <= end else chain[_LAST]
            if chain[_POINTS] < self._FLUSH_POINTS or chain[_HELD_FROM] >= boundary:
                continue
            if best is None or (chain[_POINTS], -chain[_ORIGIN]) > (
                best[0][_POINTS],
                -best[0][_ORIGIN],
            ):
                best = (chain, boundary)
        if best is not None:
            self._commit(*best)
            self._synchronized = False

    def _bound_held_bytes(self) -> None:
        """Keep the held bytes and segments within their limits."""
        buffer, ends = self._buffer, self._segment_ends
        drop = len(buffer) - self._MAX_HELD_BYTES
        if drop <= MAX_TARGET_MESSAGE_LENGTH:
            drop = 0
        if len(ends) > self._MAX_HELD_SEGMENTS + 512:
            oldest_kept = ends[len(ends) - self._MAX_HELD_SEGMENTS - 1][0]
            drop = max(drop, oldest_kept - self._base)
        if drop <= 0:
            return
        base = self._base
        new_base = base + drop
        for target, chain in self._chains.items():
            # A chain that began in the bytes now dropped keeps its messages
            # from its first boundary that is still held.
            at = chain[_HELD_FROM]
            if at >= new_base:
                continue
            last = chain[_LAST]
            while at < new_base and at < last:
                index = at - base
                at += buffer[index] | buffer[index + 1] << 8
            chain[_HELD_FROM] = at if at >= new_base else target
        self._discard_prefix(drop)
        while ends and ends[0][0] <= new_base:
            ends.popleft()


def _message_length_matches_spec(spec: EventSpec, message_length: int) -> bool:
    # A structurally self-validating transfer may carry a stride that was
    # absent from a single-record calibration or changed after a patch.
    # Let the complete message reach the structural validator.
    if _supports_structural_record_scan(spec):
        return True
    return _configured_message_length_matches_spec(spec, message_length)


def _decode_candidates(
    candidates: tuple[EventSpec, ...],
    message: bytes,
    context: PacketContext,
    stream_sequence: Optional[int],
    message_observer: Optional[MessageObserver],
) -> Optional[list[LootEvent]]:
    """Decode one complete message that these layouts all claim.

    Returns the records of the one layout that proves its geometry, or None
    when none or more than one does. A storage layout among the candidates
    is reported to ``message_observer`` as decoded or rejected.
    """
    valid_decodes: list[tuple[EventSpec, list[LootEvent]]] = []
    for spec in candidates:
        source_context_candidate = None
        if spec.source_context_offset is not None:
            source_context_end = spec.source_context_offset + 4
            source_context_candidate = bytes(
                message[spec.source_context_offset : source_context_end]
            )

        decoded_events = _decode_events_from_message(
            spec=spec,
            message=message,
            source_context_candidate=source_context_candidate,
            context=context,
            stream_sequence=stream_sequence,
        )
        if decoded_events is not None:
            valid_decodes.append((spec, decoded_events))

    storage_candidate = next(
        (spec for spec in candidates if spec.label == "INVENTORY_TO_STORAGE"),
        None,
    )
    if storage_candidate is not None and message_observer is not None:
        storage_decodes = tuple(
            decoded
            for decoded in valid_decodes
            if decoded[0].label == "INVENTORY_TO_STORAGE" and decoded[1]
        )
        # A different same-opcode layout that validates uniquely is not
        # a rejected storage wrapper. It belongs to that other family.
        if not (valid_decodes and not storage_decodes):
            decoded_storage = (
                storage_decodes[0]
                if len(valid_decodes) == 1 and len(storage_decodes) == 1
                else None
            )
            message_observer(
                storage_candidate.opcode,
                len(message),
                "decoded" if decoded_storage is not None else "rejected",
                context,
                stream_sequence,
            )

    if len(valid_decodes) != 1:
        return None
    return valid_decodes[0][1]


class FrameMessageDecoder:
    """Decode target messages from whole frames of the one framer.

    A frame is a candidate when its flag byte and opcode are a layout's
    signature and its length is one that layout accepts. Nothing inside a
    frame is searched, so a nested signature is never a message.
    """

    def __init__(
        self,
        event_specs: Iterable[EventSpec],
        message_observer: Optional[MessageObserver] = None,
    ) -> None:
        self._message_observer = message_observer
        groups: dict[bytes, list[EventSpec]] = {}
        for spec in event_specs:
            groups.setdefault(spec.signature, []).append(spec)
        self._groups = {signature: tuple(specs) for signature, specs in groups.items()}

    def decode(self, frame: BDOFrame) -> Optional[list[LootEvent]]:
        """The frame's records; None when it is no target or does not decode."""
        message = frame.message
        specs = self._groups.get(message[2:5])
        if specs is None:
            return None
        length = len(message)
        candidates = tuple(
            spec
            for spec in specs
            if spec.min_message_length <= length <= MAX_TARGET_MESSAGE_LENGTH
            and _message_length_matches_spec(spec, length)
        )
        if not candidates:
            return None
        return _decode_candidates(
            candidates, message, frame.context, frame.stream_sequence, self._message_observer
        )


def _decode_events_from_message(
    *,
    spec: EventSpec,
    message: bytes,
    source_context_candidate: Optional[bytes],
    context: PacketContext,
    stream_sequence: Optional[int],
) -> Optional[list[LootEvent]]:
    is_inventory_snapshot = (
        spec.label == "INVENTORY_TRANSFER"
        and source_context_candidate == CHARACTER_LOAD_CONTEXT
    )
    quantity_bytes = (
        _INVENTORY_SNAPSHOT_QUANTITY_BYTES
        if is_inventory_snapshot
        else _TRANSFER_QUANTITY_BYTES
    )
    declared_storage_deltas = (
        _declared_storage_record_deltas(spec, message)
        if spec.label == "INVENTORY_TO_STORAGE"
        else None
    )

    if is_inventory_snapshot:
        # Character-load frames are all-or-nothing.  They may resemble a
        # normal transfer record, but must never fall back to record-one
        # or marker scanning when their declared layout is malformed.
        snapshot_deltas = _declared_inventory_snapshot_record_deltas(
            spec,
            message,
        )
        if snapshot_deltas is None:
            return None
        candidate_deltas = snapshot_deltas
    else:
        structural_deltas = _structural_record_deltas(
            spec,
            message,
            declared_storage_deltas,
        )
        if structural_deltas is not None:
            candidate_deltas = structural_deltas
        else:
            # None means this layout cannot use structural validation.
            # A supported layout that fails it returns [] and must never
            # reach this weaker configured-stride decoder. _scan already
            # proved the configured length for these layouts.
            candidate_deltas = []
            offset_delta = 0
            while True:
                required_end = max(
                    spec.item_offset + offset_delta + 4,
                    spec.quantity_offset
                    + offset_delta
                    + _TRANSFER_QUANTITY_BYTES,
                )
                if spec.inventory_slot_offset is not None:
                    required_end = max(
                        required_end,
                        spec.inventory_slot_offset + offset_delta + 1,
                    )
                if spec.item_instance_offset is not None:
                    required_end = max(
                        required_end,
                        spec.item_instance_offset + offset_delta + 8,
                    )
                if spec.storage_instance_offset is not None:
                    required_end = max(
                        required_end,
                        spec.storage_instance_offset + offset_delta + 8,
                    )
                if required_end > len(message):
                    break
                candidate_deltas.append(offset_delta)
                if spec.repeat_stride is None:
                    break
                offset_delta += spec.repeat_stride

    records: list[tuple[int, int]] = []
    for offset_delta in candidate_deltas:
        item_offset = spec.item_offset + offset_delta
        quantity_offset = spec.quantity_offset + offset_delta
        required_end = max(
            item_offset + 4,
            quantity_offset + quantity_bytes,
        )
        if spec.inventory_slot_offset is not None:
            required_end = max(
                required_end, spec.inventory_slot_offset + offset_delta + 1
            )
        if spec.item_instance_offset is not None:
            required_end = max(
                required_end, spec.item_instance_offset + offset_delta + 8
            )
        if spec.storage_instance_offset is not None:
            required_end = max(
                required_end, spec.storage_instance_offset + offset_delta + 8
            )
        if required_end > len(message):
            continue
        records.append((offset_delta, item_offset))

    storage_id: Optional[int] = None
    if spec.label == "INVENTORY_TO_STORAGE" and records:
        if (
            spec.source_context_offset is not None
            and source_context_candidate is not None
            and len(source_context_candidate) == 4
        ):
            # Calibration owns this column. Runtime never scans for a
            # known-looking town key: an incomplete profile stays
            # unresolved, and a new numeric ID stays attached to its true
            # field for an explicit registry diagnostic.
            storage_id = int.from_bytes(source_context_candidate, "little")
        # Framing proves records and destination only.  Operation semantics
        # are stateful: decrement evidence proves manual live activity,
        # the shared-token companion chain proves worker live activity,
        # and a hydration cohort proves snapshot state.  No patch-specific
        # mode or token byte is consulted here, so every storage record
        # leaves the decoder neutral.

    events: list[LootEvent] = []
    for record_index, (offset_delta, item_offset) in enumerate(records, 1):
        quantity_offset = spec.quantity_offset + offset_delta
        item_id = int.from_bytes(message[item_offset : item_offset + 4], "little")
        quantity = int.from_bytes(
            message[quantity_offset : quantity_offset + quantity_bytes],
            "little",
        )

        if item_id <= 0 or item_id > MAX_PLAUSIBLE_ITEM_ID or quantity <= 0:
            continue

        inventory_slot = (
            message[spec.inventory_slot_offset + offset_delta]
            if spec.inventory_slot_offset is not None
            else None
        )
        item_instance = (
            bytes(
                message[
                    spec.item_instance_offset
                    + offset_delta : spec.item_instance_offset
                    + offset_delta
                    + 8
                ]
            )
            if spec.item_instance_offset is not None
            else None
        )
        storage_instance = (
            bytes(
                message[
                    spec.storage_instance_offset
                    + offset_delta : spec.storage_instance_offset
                    + offset_delta
                    + 8
                ]
            )
            if spec.storage_instance_offset is not None
            else None
        )
        events.append(
            LootEvent(
                label=spec.label,
                opcode=spec.opcode,
                item_id=item_id,
                quantity=quantity,
                inventory_slot=inventory_slot,
                source_context_candidate=source_context_candidate,
                item_instance=item_instance,
                storage_instance=storage_instance,
                message_length=len(message),
                default_context=spec.default_context,
                context=context,
                stream_sequence=stream_sequence,
                record_offset=item_offset,
                record_index=record_index if len(records) > 1 else None,
                record_count=len(records) if len(records) > 1 else None,
                storage_id=storage_id,
            )
        )
    if events:
        return events
    return [] if is_inventory_snapshot and not candidate_deltas else None
