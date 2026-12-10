"""Midstream-safe generic BDO framing used by Solare structural discovery."""

from __future__ import annotations

from heapq import heappop, heappush
from typing import Callable, Optional

from bdo_toolkit._protocol import BDOFrame, PacketContext

from ._constants import (
    BDO_HEADER_SIZE,
    BDO_MAX_FRAME_SIZE,
    DISCOVERY_MAX_FRAME_LENGTH,
    DISCOVERY_MIN_FRAME_LENGTH,
    DISCOVERY_SYNC_BUFFER_LIMIT,
    DISCOVERY_SYNC_HEADERS,
)


def _u16le(data: bytes | bytearray, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little")


# Verdicts of one synchronization test at one buffer offset. A positive value
# is the buffer length at which the verdict can first change.
_PROVEN = 0
_REJECTED = -1


class _SyncSearch:
    """Remember which stream positions a synchronization test has settled.

    Bytes already buffered never change, so a rejected position stays rejected
    and an undecided one can only change once enough later bytes arrive. Both
    are recorded by absolute stream position so the unsynchronized buffer is
    not searched again from its first byte for every arriving segment.
    """

    __slots__ = ("next_position", "waiting")

    def __init__(self) -> None:
        self.next_position = 0
        self.waiting: list[tuple[int, int]] = []

    def clear(self) -> None:
        self.next_position = 0
        self.waiting.clear()


class SolareDiscoveryStreamScanner:
    """Emit generic frames without trusting a known Solare opcode.

    Live capture can attach in the middle of an application message. The
    scanner therefore requires either two equal large-family headers or three
    consecutive generic flag-zero headers before it declares synchronization.
    """

    def __init__(
        self,
        callback: Callable[[BDOFrame], None],
        reset_callback: Optional[Callable[[], None]] = None,
    ) -> None:
        self._callback = callback
        self._reset_callback = reset_callback
        self._buffer = bytearray()
        self._buffer_start_sequence: Optional[int] = None
        self._locked = False
        self._frame_index = 0
        # Bytes dropped from the front of the buffer so far; the absolute
        # stream position of buffer offset zero.
        self._discarded = 0
        self._large_family_search = _SyncSearch()
        self._generic_chain_search = _SyncSearch()

    def reset(self) -> None:
        self._discarded += len(self._buffer)
        self._buffer.clear()
        self._buffer_start_sequence = None
        self._locked = False
        self._large_family_search.clear()
        self._generic_chain_search.clear()
        if self._reset_callback is not None:
            self._reset_callback()

    def can_anchor_at_start(self, data: bytes) -> bool:
        """Return whether byte zero already satisfies the discovery sync proof."""

        def header_length(offset: int) -> Optional[int]:
            if offset + BDO_HEADER_SIZE > len(data):
                return None
            message_length = _u16le(data, offset)
            if not BDO_HEADER_SIZE <= message_length <= BDO_MAX_FRAME_SIZE:
                return -1
            if data[offset + 2] != 0:
                return -1
            return message_length

        position = 0
        generic_chain = True
        for index in range(DISCOVERY_SYNC_HEADERS):
            message_length = header_length(position)
            if message_length is None or message_length < BDO_HEADER_SIZE:
                generic_chain = False
                break
            if index != DISCOVERY_SYNC_HEADERS - 1:
                if position + message_length > len(data):
                    generic_chain = False
                    break
                position += message_length
        if generic_chain:
            return True

        first_length = header_length(0)
        if first_length is None or not (
            DISCOVERY_MIN_FRAME_LENGTH
            <= first_length
            <= DISCOVERY_MAX_FRAME_LENGTH
        ):
            return False
        second_offset = first_length
        return (
            header_length(second_offset) == first_length
            and second_offset + BDO_HEADER_SIZE <= len(data)
            and _u16le(data, 3) == _u16le(data, second_offset + 3)
        )

    def feed(self, data: bytes, context: PacketContext) -> None:
        if not data:
            return
        if not self._buffer:
            self._buffer_start_sequence = context.stream_start
        self._buffer.extend(data)
        self._scan(context)

    def scan_standalone(self, data: bytes, context: PacketContext) -> None:
        # FlowManager invokes this for overlap/retransmission bytes already
        # represented in the primary stream. Ignoring them prevents duplicate
        # discovery frames.
        return

    def _discard_prefix(self, byte_count: int) -> None:
        if byte_count <= 0:
            return
        del self._buffer[:byte_count]
        self._discarded += byte_count
        if self._buffer_start_sequence is not None:
            self._buffer_start_sequence += byte_count
        if not self._buffer:
            self._buffer_start_sequence = None

    def _header_length(self, offset: int) -> Optional[int]:
        if offset + BDO_HEADER_SIZE > len(self._buffer):
            return None
        message_length = _u16le(self._buffer, offset)
        if not BDO_HEADER_SIZE <= message_length <= BDO_MAX_FRAME_SIZE:
            return -1
        if self._buffer[offset + 2] != 0:
            return -1
        return message_length

    def _generic_chain_verdict(self, offset: int) -> int:
        position = offset
        for index in range(DISCOVERY_SYNC_HEADERS):
            message_length = self._header_length(position)
            if message_length is None:
                return position + BDO_HEADER_SIZE
            if message_length < BDO_HEADER_SIZE:
                return _REJECTED
            if index == DISCOVERY_SYNC_HEADERS - 1:
                return _PROVEN
            position += message_length
            if position > len(self._buffer):
                return position + BDO_HEADER_SIZE
        return _PROVEN

    def _large_family_verdict(self, offset: int) -> int:
        message_length = self._header_length(offset)
        if message_length is None or not (
            DISCOVERY_MIN_FRAME_LENGTH
            <= message_length
            <= DISCOVERY_MAX_FRAME_LENGTH
        ):
            return _REJECTED
        next_offset = offset + message_length
        next_length = self._header_length(next_offset)
        if next_length is None:
            return next_offset + BDO_HEADER_SIZE
        if next_length != message_length:
            return _REJECTED
        if _u16le(self._buffer, offset + 3) != _u16le(self._buffer, next_offset + 3):
            return _REJECTED
        return _PROVEN

    def _lowest_proven_offset(
        self,
        search: _SyncSearch,
        verdict_at: Callable[[int], int],
    ) -> Optional[int]:
        """Return the lowest buffer offset the test proves, or ``None``.

        Only positions whose verdict can differ from the previous call are
        tested: undecided ones whose awaited bytes have arrived, then positions
        that were not in the buffer before.
        """

        base = self._discarded
        end = base + len(self._buffer)
        waiting = search.waiting
        due: list[int] = []
        while waiting and waiting[0][0] <= end:
            _, position = heappop(waiting)
            if position >= base:
                due.append(position)
        due.sort()
        first_new = max(search.next_position, base)
        after_last = max(first_new, end - BDO_HEADER_SIZE + 1)
        for positions in (due, range(first_new, after_last)):
            for position in positions:
                verdict = verdict_at(position - base)
                if verdict == _PROVEN:
                    return position - base
                if verdict != _REJECTED:
                    heappush(waiting, (base + verdict, position))
        search.next_position = after_last
        return None

    def _scan(self, context: PacketContext) -> None:
        while True:
            if not self._locked:
                sync_offset = self._lowest_proven_offset(
                    self._large_family_search, self._large_family_verdict
                )
                if sync_offset is None:
                    sync_offset = self._lowest_proven_offset(
                        self._generic_chain_search, self._generic_chain_verdict
                    )
                if sync_offset is None:
                    if len(self._buffer) > DISCOVERY_SYNC_BUFFER_LIMIT:
                        self._discard_prefix(
                            len(self._buffer) - DISCOVERY_SYNC_BUFFER_LIMIT
                        )
                    return
                if sync_offset:
                    self._discard_prefix(sync_offset)
                self._locked = True
                # A later loss of lock searches the then-current buffer afresh.
                self._large_family_search.clear()
                self._generic_chain_search.clear()

            message_length = self._header_length(0)
            if message_length is None:
                return
            if message_length < BDO_HEADER_SIZE:
                self._locked = False
                self._discard_prefix(1)
                continue
            if message_length > len(self._buffer):
                return

            message = bytes(self._buffer[:message_length])
            frame = BDOFrame(
                index=self._frame_index,
                message=message,
                context=context,
                stream_sequence=self._buffer_start_sequence,
            )
            self._frame_index += 1
            self._callback(frame)
            self._discard_prefix(message_length)
