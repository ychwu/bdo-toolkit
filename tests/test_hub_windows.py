"""Delivery windows: the messages after a trigger opcode, on both cores.

A module names its opcodes and, for some of them, how many of the
connection's next messages it also wants. The window is delivery only: it
changes no frame and no other module's frames.
"""

from __future__ import annotations

import random
from collections.abc import Mapping
from typing import Any

import pytest

from bdo_toolkit._hub import FrameHub, HubModule
from bdo_toolkit._protocol import BDOFrame, FlowKey

from _support.captured import packet
from test_frame_core import frame as message, random_capture
from test_hub import ACK, GAME, OTHER, SYN, Wire, feed, feed_raw, make_hub, settle_gap
from _support.frame_core import core_available
from test_raw_cores import RUN_CORES, once, select

STORAGE, DECREMENT, RECEIPT = 0x1643, 0x0E6A, 0x2222
WINDOWS = {STORAGE: 3, DECREMENT: 1}


@pytest.fixture(params=RUN_CORES, autouse=True)
def core(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    select(monkeypatch, request.param)
    return str(request.param)


class Watcher(HubModule):
    """Records what it is given, and the marks the hub shows with a frame."""

    def __init__(self, opcodes: set[int] | None, windows: Mapping[int, int] | None = None) -> None:
        self.name = "watcher"
        self.wanted = None if opcodes is None else frozenset(opcodes)
        self._windows = dict(windows or {})
        self.calls: list[Any] = []
        # For a frame's place in ``calls``: which dispatch delivered it.
        self.dispatch: dict[int, int] = {}
        self.hub: FrameHub | None = None

    def opcodes(self) -> frozenset[int] | None:
        return self.wanted

    def windows(self) -> Mapping[int, int]:
        return self._windows

    def attached(self, hub: FrameHub, flows: Any) -> None:
        self.hub = hub

    def on_frame(self, frame: BDOFrame) -> None:
        assert self.hub is not None
        context = frame.context
        self.calls.append(("frame", context.flow_generation, frame.stream_sequence, frame.opcode,
                           frame.message, self.hub.frame_behind, self.hub.flow_latest))
        self.dispatch[len(self.calls) - 1] = self.hub._call

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        self.calls.append(("gap", generation))

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        self.calls.append(("close", generation))

    def fills(self) -> str:
        """The fill letter of each frame received, in order."""
        return "".join(chr(call[4][5]) for call in self.calls if call[0] == "frame")


def stream(text: str) -> list[bytes]:
    """S a storage message, D a decrement, R a receipt, lower case anything else."""
    opcodes = {"S": STORAGE, "D": DECREMENT, "R": RECEIPT}
    return [message(opcodes.get(letter, 0x7000 + ord(letter)), 12, fill=ord(letter)) for letter in text]


def run(text: str, *, together: bool = True, others: tuple[HubModule, ...] = ()) -> Watcher:
    """``text`` on one connection, in one segment or one per message.

    ``|`` cuts a segment, ``!`` loses bytes, ``^`` reconnects.
    """
    wire, hub = Wire(), make_hub()
    watcher = Watcher({STORAGE, DECREMENT, RECEIPT}, WINDOWS)
    hub.attach(watcher)
    for other in others:
        hub.attach(other)
    feed(hub, wire.flag(SYN))
    for part in text.replace("!", "|!|").replace("^", "|^|").split("|"):
        if part == "!":
            wire.lose()
            settle_gap(wire, hub)
        elif part == "^":
            feed(hub, wire.flag(SYN))
        elif together:
            feed(hub, wire.send(b"".join(stream(part))))
        else:
            feed(hub, *(wire.send(one) for one in stream(part)))
    hub.finish()
    return watcher


@pytest.mark.parametrize("text, received", [
    ("abSwxyzcd", "Swxy"),              # the three messages after a storage message
    ("abDwxyzcd", "Dw"),                # the one after a decrement
    ("abRwxyzcd", "R"),                 # a profile opcode without a window
    ("SaDbcde", "SaDb"),                # a shorter window inside does not shorten it
    ("SabDcde", "SabDc"),               # nor end it early: the decrement is the third, c its one
    ("SaSbcdef", "SaSbcd"),             # a second trigger extends to its own count
    ("DSabcd", "DSabc"),                # the wider window wins at once
    ("SaRbcd", "SaRb"),                 # a profile message inside counts as one of the three
    ("abcd", ""),
])
def test_a_window_delivers_the_messages_after_a_trigger(text: str, received: str) -> None:
    assert run(text, together=False).fills() == received


@pytest.mark.parametrize("text, received", [
    ("abSwxyzcd", "Swxyzcd"),           # everything the same packet frames after a trigger
    ("abDwxyz|cd", "Dwxyz"),            # and nothing of the next packet beyond the count
    ("Sa|bcdef", "Sabc"),               # the count crosses packets
    ("Sabcde|fg", "Sabcde"),            # and is used up inside the packet
    ("abRwxyz", "R"),
])
def test_the_rest_of_a_packet_after_a_trigger_is_delivered(text: str, received: str) -> None:
    # A module cannot ask for more until the packet has been dispatched, so
    # what the packet holds after a trigger comes with it.
    assert run(text).fills() == received


def test_lost_bytes_close_a_window() -> None:
    wire, hub = Wire(), make_hub()
    watcher = Watcher({STORAGE}, WINDOWS)
    hub.attach(watcher)
    feed(hub, wire.flag(SYN))
    s, a, b, c, d = stream("Sabcd")
    feed(hub, wire.send(s), wire.send(a))
    wire.lose()
    held = [wire.send(b), wire.send(c)]
    feed(hub, *held)
    # The segments behind the hole are released one packet later, when
    # the hole is given up: no count is left for them.
    settle_gap(wire, hub)
    feed(hub, wire.send(d))
    assert watcher.fills() == "Sa"
    assert [call[0] for call in watcher.calls].count("gap") == 1


def test_a_reconnect_closes_a_window() -> None:
    watcher = run("Sa^bcdDxy", together=False)
    assert watcher.fills() == "SaDx"
    generations = {call[1] for call in watcher.calls if call[0] == "frame"}
    assert len(generations) == 2


def test_windows_are_counted_per_connection() -> None:
    wire, hub = Wire(), make_hub()
    watcher = Watcher({STORAGE}, WINDOWS)
    hub.attach(watcher)
    feed(hub, wire.flag(SYN), wire.flag(SYN, OTHER))
    a, b, c, d, e, s = stream("abcdeS")
    feed(hub, wire.send(s), wire.send(a, OTHER), wire.send(b, OTHER), wire.send(c),
         wire.send(d), wire.send(e), wire.send(a))
    assert watcher.fills() == "Scde"


def test_repeated_bytes_are_delivered_with_a_window_but_not_counted() -> None:
    # A connection joined midstream, then a retransmission of bytes from
    # before its first byte: a storage message and two that follow it.
    wire, hub = Wire(), make_hub()
    watcher, everything = Watcher({STORAGE}, WINDOWS), Watcher(None)
    hub.attach(watcher)
    hub.attach(everything)
    first = b"".join(stream("abcdefgh"))
    feed(hub, *(wire.send(first[at:at + 24]) for at in range(0, len(first), 24)))
    earlier = b"".join(stream("Sxy"))
    feed(hub, packet(GAME, wire.at, 5000 - len(earlier), earlier, flags=ACK))
    feed(hub, *(wire.send(one) for one in stream("ijklm")))
    hub.finish()
    marks = {chr(call[4][5]): call[5] for call in everything.calls if call[0] == "frame"}
    assert [letter for letter, behind in marks.items() if behind] == ["S", "x", "y"]
    # The repeated messages come with the window; the three counted are
    # the next three of the stream itself.
    assert watcher.fills() == "Sxyijk"


def test_the_latest_time_of_a_connection_counts_messages_not_received() -> None:
    wire, hub = Wire(), make_hub()
    watcher = Watcher({RECEIPT})
    hub.attach(watcher)
    feed(hub, wire.flag(SYN))
    a, b, r = stream("abR")
    feed(hub, wire.send(r), wire.send(a), wire.send(b))
    late = wire.at
    feed(hub, packet(GAME, late - 5.0, wire.positions[GAME], r, flags=ACK))
    received = [call for call in watcher.calls if call[0] == "frame"]
    assert len(received) == 2
    assert received[1][6] == late


def expected(everything: Watcher, opcodes: frozenset[int], windows: Mapping[int, int]) -> list[Any]:
    """The window rule, applied to everything a connection framed."""
    calls = everything.calls
    left: dict[int, int] = {}
    triggered: dict[int, int] = {}
    out = []
    for place, call in enumerate(calls):
        if call[0] == "gap":
            left.pop(call[1], None)
            out.append(call)
            continue
        if call[0] == "close":
            left.pop(call[1], None)
            triggered.pop(call[1], None)
            out.append(call)
            continue
        generation, opcode, behind, dispatch = call[1], call[3], call[5], everything.dispatch[place]
        remaining = left.get(generation, 0)
        if remaining or triggered.get(generation) == dispatch or opcode in opcodes:
            out.append(call)
        if remaining and not behind:
            remaining -= 1
        if opcode in windows:
            triggered[generation] = dispatch
        left[generation] = max(remaining, windows.get(opcode, 0))
    return out


@pytest.mark.parametrize("seed", range(6))
def test_a_window_module_gets_its_frames_whatever_else_is_attached(seed: int) -> None:
    rng = random.Random(f"windows-{seed}")
    opened = 0
    for _ in range(25):
        packets = random_capture(rng)
        wanted = frozenset({STORAGE, DECREMENT})
        wider = {STORAGE: 7, DECREMENT: 5, 0x1111: 2}

        def play(*modules: HubModule) -> None:
            hub = make_hub()
            for module in modules:
                hub.attach(module)
            feed_raw(hub, packets)
            hub.finish()

        alone = Watcher(set(wanted), WINDOWS)
        play(alone)
        everything, beside_everything = Watcher(None), Watcher(set(wanted), WINDOWS)
        play(everything, beside_everything)
        beside_wider, wide, plain = Watcher(set(wanted), WINDOWS), Watcher({STORAGE}, wider), Watcher({0x0E6A})
        play(plain, wide, beside_wider)

        model = expected(everything, wanted, WINDOWS)
        assert alone.calls == model
        assert beside_everything.calls == model
        assert beside_wider.calls == model
        # The neighbours are not changed by the windows either.
        assert wide.calls == expected(everything, frozenset({STORAGE}), wider)
        assert plain.calls == expected(everything, frozenset({0x0E6A}), {})
        opened += sum(1 for call in model if call[0] == "frame" and call[3] not in wanted)
    assert opened > 50


def test_a_module_can_ask_for_everything_and_stop_again() -> None:
    wire, hub = Wire(), make_hub()
    watcher, plain = Watcher({RECEIPT}), Watcher({RECEIPT})
    hub.attach(watcher)
    hub.attach(plain)
    feed(hub, wire.flag(SYN))
    a, b, c, r = stream("abcR")
    feed(hub, wire.send(a), wire.send(r))
    watcher.wanted = None
    hub.refresh(watcher)
    feed(hub, wire.send(b), wire.send(r))
    watcher.wanted = frozenset({RECEIPT})
    hub.refresh(watcher)
    feed(hub, wire.send(c), wire.send(r))
    assert watcher.fills() == "RbRR"
    assert plain.fills() == "RRR"


@pytest.mark.skipif(not core_available(), reason="compiled frame core is not built")
@once
def test_both_cores_mark_the_same_frames_and_deliver_the_same_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    rng = random.Random("windows-both-cores")
    marked = 0
    for _ in range(40):
        packets = random_capture(rng)
        seen = []
        for name in ("python", "rust"):
            select(monkeypatch, name)
            hub = make_hub()
            everything, watcher = Watcher(None), Watcher({STORAGE, DECREMENT}, WINDOWS)
            hub.attach(everything)
            hub.attach(watcher)
            feed_raw(hub, packets)
            hub.finish()
            # Without the connection's clock: a held frame keeps its own
            # segment's time on the Python core only.
            seen.append([[call[:6] for call in module.calls] for module in (everything, watcher)])
        assert seen[0] == seen[1]
        marked += sum(1 for call in seen[0][0] if call[0] == "frame" and call[5])
    assert marked
