"""How the framer finds its place in a stream it joined late or lost bytes of.

Every case runs on both cores through the hub. At a known boundary the
framer trusts each length field. Without one it follows every chain of
length fields and delivers nothing until the stream itself proves a chain:
a segment that ends on one of its boundaries, or a flag and opcode the
connection has already shown.
"""

from __future__ import annotations

import random

import pytest

from bdo_toolkit._hub import FrameHub, HubModule
from bdo_toolkit._protocol import BDOFrame, FlowKey

from _support.captured import packet
from test_frame_core import frame
from test_raw_cores import RUN_CORES, select

FLOW = FlowKey("192.0.2.1", 8889, "192.0.2.2", 40000)
START = 5000
SYN = 0x02


@pytest.fixture(params=RUN_CORES, autouse=True)
def core(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    select(monkeypatch, request.param)
    return str(request.param)


class _Tap(HubModule):
    name = "tap"

    def __init__(self) -> None:
        self.frames: list[BDOFrame] = []

    def on_frame(self, frame: BDOFrame) -> None:
        self.frames.append(frame)


class Stream:
    """One server connection fed to a hub, segment by segment."""

    def __init__(self, *, syn: bool = False) -> None:
        # A live hub: its owner's clock ends the wait for an earlier segment
        # when a connection is joined with no SYN.
        self.hub = FrameHub((8889,), live=True)
        self.tap = _Tap()
        self.hub.attach(self.tap)
        self.position = START
        self.at = 1000.0
        self._taken = 0
        if syn:
            self._feed(START - 1, b"", SYN)

    def _feed(self, sequence: int, payload: bytes, flags: int = 0x18) -> None:
        item = packet(FLOW, self.at, sequence, payload, flags=flags)
        self.hub.feed(item.link_type, item.timestamp, item.data)

    def _new(self) -> list[tuple[int, bytes]]:
        """(offset from the first byte sent, message) of each new frame."""
        new = self.tap.frames[self._taken:]
        self._taken = len(self.tap.frames)
        return [((item.stream_sequence - START) & 0xFFFFFFFF, item.message) for item in new]

    def send(self, payload: bytes) -> list[tuple[int, bytes]]:
        self.at += 0.01
        self._feed(self.position, payload)
        self.position += len(payload)
        self.hub.service_gaps(self.at)
        return self._new()

    def join(self, payload: bytes) -> list[tuple[int, bytes]]:
        """The first segment seen of a connection, taken as its start once
        no earlier one has come within the grace period."""
        out = self.send(payload)
        self.wait(0.3)
        self.hub.service_gaps(self.at)
        return out + self._new()

    def send_all(self, stream: bytes, sizes: list[int]) -> list[tuple[int, bytes]]:
        """Send ``stream`` cut into segments of the given sizes, then the rest."""
        out, at = [], 0
        for size in sizes:
            out += self.send(stream[at:at + size])
            at += size
        if at < len(stream):
            out += self.send(stream[at:])
        return out

    def lose(self, count: int) -> None:
        self.position += count

    def resend(self, offset: int, payload: bytes) -> list[tuple[int, bytes]]:
        self.at += 0.01
        self._feed(START + offset, payload)
        return self._new()

    def wait(self, seconds: float) -> None:
        self.at += seconds

    def finish(self) -> list[tuple[int, bytes]]:
        self.hub.finish()
        return self._new()


def messages(*items: bytes) -> list[tuple[int, bytes]]:
    out, at = [], 0
    for item in items:
        out.append((at, item))
        at += len(item)
    return out


A = frame(0x1111, 40)
B = frame(0x2222, 61, flag=1)
C = frame(0x3333, 9)
# A message whose body reads as twelve whole frames that end where it ends.
NESTED = frame(0x4444, 20, fill=0x55)
CONTAINER = frame(0x7000, 5 + 12 * len(NESTED))[:5] + NESTED * 12
# A message whose body is 0xFF: read from inside, lengths of 65,535.
FILLED = frame(0x7001, 3000, fill=0xFF)


# A known boundary ----------------------------------------------------------


@pytest.mark.parametrize("size", [1, 7, 97, 1460])
def test_the_byte_after_a_syn_is_a_boundary(size: int) -> None:
    stream = Stream(syn=True)
    data = CONTAINER + FILLED + A
    sizes = [size] * (len(data) // size)
    assert stream.send_all(data, sizes) + stream.finish() == messages(CONTAINER, FILLED, A)


def test_bytes_inside_an_unfinished_message_are_never_read_as_a_header() -> None:
    stream = Stream(syn=True)
    assert stream.send(CONTAINER[:100]) == []
    # The rest never arrives in this capture: the records inside stay inside.
    assert stream.finish() == []


def test_an_impossible_length_ends_the_trust_and_the_search_restarts() -> None:
    stream = Stream(syn=True)
    assert stream.send(A + B) == messages(A, B)
    # Four bytes that cannot begin a message, then traffic seen before.
    assert stream.send(b"\x01\x00\x00\x00" + A + B + A) == [
        (len(A + B) + 4, A), (len(A + B) + 4 + len(A), B), (len(A + B) + 4 + len(A + B), A)]


# A start with no SYN -----------------------------------------------------


def test_a_whole_message_at_the_first_byte_seen_is_delivered_at_once() -> None:
    stream = Stream()
    assert stream.send(A) == messages(A)
    assert stream.send(B + C) == [(len(A), B), (len(A + B), C)]


@pytest.mark.parametrize("pieces", [2, 3, 4])
def test_a_message_from_the_first_byte_is_proven_by_an_early_segment_end(pieces: int) -> None:
    stream = Stream()
    big = frame(0x1111, 400)
    size = len(big) // pieces + 1
    assert stream.send_all(big, [size] * (pieces - 1)) == messages(big)


def test_a_segment_end_far_from_the_first_byte_is_one_point_only() -> None:
    # A chain from a false start does meet a segment end now and then, but
    # mostly far on. After four segments the first byte's edge no longer
    # speaks for the chain's own start.
    stream = Stream()
    big = frame(0x1111, 600)
    assert stream.send_all(big, [100] * 5) == []
    # Third point: the first byte's edge and two segment ends. The big
    # message came before the first evidence and nothing proven shows its
    # header, so it stays undelivered.
    assert stream.send(B) == [(len(big), B)]
    assert stream.send(B) + stream.finish() == [(len(big + B), B)]


def test_a_cut_message_is_skipped_and_the_next_ones_wait_for_proof() -> None:
    stream = Stream()
    tail = FILLED[1700:]
    assert stream.join(tail + A + B) == []
    assert stream.send(C + A) == []
    # The third segment end on the chain proves it. A and B came before the
    # first evidence: both are delivered, because the proven part shows
    # their headers again.
    assert stream.send(B + C) == [
        (len(tail), A), (len(tail + A), B),
        (len(tail + A + B), C), (len(tail + A + B + C), A),
        (len(tail + A + B + C + A), B), (len(tail + A + B + C + A + B), C)]


def test_before_the_first_evidence_an_unknown_header_ends_the_delivery() -> None:
    stream = Stream()
    tail = FILLED[1700:]
    once = frame(0x6666, 30)
    assert stream.join(tail + A + once + B) == []
    assert stream.send(A) == []
    # ``once`` never comes again, so nothing says it is no false frame that
    # only leads onto the chain. It and what precedes it are not delivered.
    base = len(tail + A + once)
    assert stream.send(B) == [(base, B), (base + len(B), A), (base + len(B + A), B)]


def test_a_cut_message_in_its_own_segment_costs_nothing_after_it() -> None:
    stream = Stream()
    tail = FILLED[1700:]
    once = frame(0x6666, 30)
    assert stream.join(tail) == []
    # The next message begins at a segment edge and ends at one.
    assert stream.send(once) == []
    assert stream.send(A) == [(len(tail), once), (len(tail + once), A)]


def test_one_segment_end_is_not_enough_when_the_capture_ends() -> None:
    stream = Stream()
    assert stream.join(FILLED[1700:] + A + B) == []
    assert stream.finish() == []


def test_two_points_are_enough_when_the_capture_ends() -> None:
    stream = Stream()
    tail = FILLED[1700:]
    assert stream.join(tail + A) == []
    assert stream.send(A + B) == []
    assert stream.finish() == [(len(tail), A), (len(tail + A), A), (len(tail + A + A), B)]


# What must never be delivered -------------------------------------------


def test_records_inside_a_message_do_not_outvote_it() -> None:
    stream = Stream()
    # The message begins at a segment edge after a cut one; its twelve
    # records form a longer chain that ends where it ends.
    assert stream.join(FILLED[1700:]) == []
    assert stream.send(CONTAINER) == []
    assert stream.send(A) == [(1300, CONTAINER), (1300 + len(CONTAINER), A)]


def test_a_chain_inside_a_cut_message_is_not_delivered() -> None:
    stream = Stream()
    # Cut inside the container, between two records: the rest of its body
    # is a chain of whole frames up to the true boundary.
    cut = 5 + 3 * len(NESTED) + 7
    tail = CONTAINER[cut:]
    assert stream.join(tail + A + B) == []
    assert stream.send(A) == []
    got = stream.send(B) + stream.finish()
    assert got == [(len(tail), A), (len(tail + A), B), (len(tail + A + B), A),
                   (len(tail + A + B + A), B)]


def test_lengths_of_65535_inside_a_cut_message_lead_nowhere() -> None:
    stream = Stream()
    tail = FILLED[100:]
    got = stream.join(tail[:1460]) + stream.send(tail[1460:] + A + B + C)
    for _ in range(39):
        got += stream.send(A + B + C)
    got += stream.finish()
    assert got == messages(tail, *([A, B, C] * 40))[1:]


def test_a_retransmission_into_held_bytes_makes_no_frame() -> None:
    stream = Stream()
    outer = frame(0x7777, 180)
    held = FILLED[1700:] + outer[:20] + A + outer[20 + len(A):]
    assert stream.join(held) == []
    # The same bytes again, cut so that the segment is exactly the inner
    # frame-shaped span.
    assert stream.resend(1300 + 20, A) == []
    assert stream.finish() == []


def test_earlier_bytes_that_arrive_later_are_framed_by_themselves() -> None:
    stream = Stream()
    stream.lose(len(A))
    assert stream.send(B) == [(len(A), B)]
    assert stream.resend(0, A) == [(0, A)]


def test_known_limit_a_cut_message_that_reads_as_frames_from_its_first_byte_seen() -> None:
    # The capture begins exactly on a record inside a message, and the
    # segment ends where the message ends. From the first byte seen to a
    # segment end the bytes read as whole frames: nothing in the stream
    # tells them from messages. In the recordings 6 of 19,062 segments that
    # begin inside a message read this way.
    stream = Stream()
    tail = CONTAINER[5 + 9 * len(NESTED):]
    assert stream.send(tail) == messages(NESTED, NESTED, NESTED)


def test_known_limit_nested_records_with_a_header_the_connection_has_shown() -> None:
    # Records inside a message that carry the flag and opcode of a message
    # delivered earlier, entered through a hole inside their message. Three
    # of them are the same evidence three messages would be.
    stream = Stream(syn=True)
    record = frame(0x1111, 20, fill=0x55)
    holder = frame(0x7000, 5 + 12 * len(record))[:5] + record * 12
    assert stream.send(A + holder[:85]) == messages(A)
    stream.lose(40)
    assert stream.send(holder[125:]) == []
    stream.wait(2.0)
    got = stream.send(B)
    assert [message for _offset, message in got] == [record] * 6 + [B]


# After lost bytes ---------------------------------------------------------


def lossy_stream() -> tuple[Stream, int]:
    stream = Stream(syn=True)
    assert stream.send(A + B + C) == messages(A, B, C)
    stream.lose(700)
    return stream, len(A + B + C) + 700


def test_after_a_gap_headers_seen_before_prove_the_chain_without_any_edge() -> None:
    stream, base = lossy_stream()
    tail = FILLED[2000:]
    data = tail + B + A + C + A + frame(0x1111, 300)
    # No segment ends on a boundary; the gap times out on the second one.
    first = stream.send(data[:1100])
    stream.wait(2.0)
    got = first + stream.send(data[1100:1105]) + stream.send(data[1105:])
    at = base + len(tail)
    assert got[:4] == [(at, B), (at + len(B), A), (at + len(B + A), C), (at + len(B + A + C), A)]
    assert got[4:] == [(at + len(B + A + C + A), frame(0x1111, 300))]


def test_after_a_gap_unknown_headers_wait_for_segment_ends() -> None:
    stream, base = lossy_stream()
    new, other = frame(0x5555, 50), frame(0x5556, 70)
    tail = FILLED[2000:]
    assert stream.send(tail + new + other) == []
    stream.wait(2.0)
    assert stream.send(new) == []
    at = base + len(tail)
    assert stream.send(other) == [
        (at, new), (at + len(new), other), (at + len(new + other), new),
        (at + len(new + other + new), other)]


def test_held_messages_keep_the_time_of_the_segment_that_completed_them() -> None:
    stream = Stream()
    tail = FILLED[1700:]
    times = []
    stream.join(tail + A)
    times.append(stream.at - 0.3)
    for payload in (A + A[:10], A[10:]):
        assert stream.send(payload) == []
        times.append(stream.at)
    # Proven only now; each held message still carries its own time.
    assert len(stream.send(A)) == 4
    times.append(stream.at)
    assert [round(item.context.timestamp, 2) for item in stream.tap.frames] == [
        round(at, 2) for at in times]


def test_what_was_held_at_a_gap_is_delivered_if_two_points_speak_for_it() -> None:
    stream = Stream()
    tail = FILLED[1700:]
    assert stream.join(tail + A) == []
    assert stream.send(A) == []
    stream.lose(300)
    assert stream.send(FILLED[2500:] + A) == []
    stream.wait(2.0)
    # The timeout gives up on the hole: the two messages before it leave.
    got = stream.send(A)
    assert got[:2] == [(len(tail), A), (len(tail + A), A)]


# Generated streams ----------------------------------------------------------


def _generated(rng: random.Random) -> tuple[list[bytes], bytes]:
    parts = []
    for _ in range(rng.randrange(30, 120)):
        kind = rng.random()
        if kind < 0.08:
            # Records shaped like frames, with an opcode no message has.
            inner = frame(0x4444, rng.choice((9, 20, 58)), fill=rng.getrandbits(8))
            count = rng.randrange(2, 40)
            parts.append(frame(0x7000, 5 + count * len(inner))[:5] + inner * count)
        elif kind < 0.14:
            parts.append(frame(0x7001, rng.randrange(600, 9000), fill=0xFF))
        elif kind < 0.2:
            parts.append(frame(0x7002, rng.randrange(1500, 20000), fill=rng.getrandbits(8)))
        else:
            parts.append(frame(rng.choice((0x1111, 0x2222, 0x3333, 0x1234, rng.randrange(0x0C00, 0x1A00))),
                               rng.choice((5, 9, 31, 62, 200, rng.randrange(5, 1400))),
                               fill=rng.getrandbits(8), flag=rng.choice((0, 0, 0, 1))))
    return parts, b"".join(parts)


def _segments(rng: random.Random, parts: list[bytes]) -> list[tuple[int, int]]:
    """(start, end) of each segment: full ones inside a write, a short one at
    its end, with several messages often sharing a write."""
    out, at, write = [], 0, 0
    for index, part in enumerate(parts):
        write += len(part)
        if rng.random() < 0.6 and index + 1 < len(parts):
            continue
        while write > 1460:
            out.append((at, at + 1460))
            at += 1460
            write -= 1460
        if write:
            out.append((at, at + write))
            at += write
            write = 0
    return out


@pytest.mark.parametrize("seed", range(40))
def test_generated_streams_never_deliver_a_span_that_is_not_a_message(seed: int) -> None:
    rng = random.Random(f"framer-recovery-{seed}")
    delivered = missed = 0
    for _ in range(12):
        parts, data = _generated(rng)
        truth = dict(messages(*parts))
        segments = _segments(rng, parts)
        first = rng.randrange(1, len(segments) // 2)
        lost = {rng.randrange(first + 1, len(segments)) for _ in range(rng.choice((0, 1, 1, 2)))}
        stream = Stream()
        stream.position = START + segments[first][0]
        got = []
        for index in range(first, len(segments)):
            start, end = segments[index]
            if index in lost:
                stream.lose(end - start)
                stream.wait(2.0)
                continue
            got += stream.join(data[start:end]) if index == first else stream.send(data[start:end])
        got += stream.finish()
        for offset, message in got:
            assert truth.get(offset) == message, (seed, offset, len(message), message[:8].hex())
        assert len(got) == len(set(got))
        delivered += len(got)
        missed += sum(1 for offset in truth if offset >= segments[first][0]) - len(got)
    # Most of what follows the start is recovered.
    assert delivered > 4 * missed
