"""Raw replay and the Raw live session give the same result on both cores.

Each test runs once per core. The Python core is the reference; the compiled
core must deliver the same messages, the same health apart from the ``core``
field, the same tracker calls and the same errors. Captures are written by
hand so that the file holds exactly the bytes under test.
"""

from __future__ import annotations

import os
import random
import struct
from pathlib import Path
from typing import Any

import pytest

from bdo_toolkit import _core, _tracked_capture
from bdo_toolkit._protocol import BDOFrame, FlowKey
from bdo_toolkit._captured_packets import CapturedPacket
from bdo_toolkit._tracked_capture import CaptureHealth, StandaloneModule, TrackedReplay
from bdo_toolkit.raw import LiveRawSession, replay_raw

from _support.frame_core import core_available, ipv4_tcp_packet
from test_agris_session import FakeCapture, wait_stopped
from test_frame_core import frame, random_capture

CORES = ("python", pytest.param("rust", marks=pytest.mark.skipif(
    not core_available(), reason="compiled frame core is not built")))


def _cores_of_this_run() -> tuple[Any, ...]:
    """The core ``BDO_TOOLKIT_CORE`` names, or both when it names none.

    The suite is run once per core with the variable set; a file that
    would run every test on both cores in each of those runs follows it.
    """
    chosen = os.environ.get(_core.CORE_ENVIRONMENT_VARIABLE, "").strip().lower()
    named = tuple(core for core in CORES if (core if isinstance(core, str) else core.values[0]) == chosen)
    return named or CORES


RUN_CORES = _cores_of_this_run()
# For a test in such a file that does not depend on the core: one run.
once = pytest.mark.parametrize("core", RUN_CORES[:1], indirect=True)


def select(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Make ``name`` the process's core for one test."""
    monkeypatch.setattr(_core, "_selected", None)
    monkeypatch.setenv(_core.CORE_ENVIRONMENT_VARIABLE, name)
    assert _core.core_info().name == name


@pytest.fixture(params=CORES)
def core(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    select(monkeypatch, request.param)
    return str(request.param)


def write_pcap(path: Path, packets: list[tuple[float, bytes]], link_type: int = 1) -> Path:
    with path.open("wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, link_type))
        for timestamp, data in packets:
            seconds = int(timestamp)
            micros = round((timestamp - seconds) * 1_000_000)
            out.write(struct.pack("<IIII", seconds, micros, len(data), len(data)) + data)
    return path


class Recorder(StandaloneModule[None]):
    """A module that records every call the hub makes."""

    def __init__(self, publish: Any) -> None:
        self.calls: list[tuple[Any, ...]] = []

    def on_frame(self, observed: BDOFrame) -> None:
        context = observed.context
        self.calls.append(("frame", context.flow, context.flow_generation, observed.index,
                           observed.stream_sequence, context.timestamp.hex(), observed.message))

    def on_flow_start(self, flow: FlowKey, generation: int) -> None:
        self.calls.append(("start", flow, generation))

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        self.calls.append(("gap", flow, generation))

    def on_evicted(self, flow: FlowKey, generation: int) -> None:
        self.calls.append(("evicted", flow, generation))

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        self.calls.append(("close", flow, generation, cause))

    def snapshot(self) -> None:
        return None

    def withdrawn(self, status: None, reason: str) -> None:
        return None

    def invalidate(self, reason: str) -> Any:
        raise AssertionError(reason)


def health_fields(health: Any) -> dict[str, object]:
    fields = health.to_dict()
    fields.pop("core")
    return fields


def tracked(path: Path) -> tuple[list[tuple[Any, ...]], dict[str, object], str | None]:
    """Every tracker call, the final health and the error, on the selected core."""
    recorder: list[Recorder] = []

    def make(publish: Any) -> Recorder:
        recorder.append(Recorder(publish))
        return recorder[0]

    replay: TrackedReplay[Any, None] = TrackedReplay(
        path, ports=(8884, 8885, 8889), label="Raw", make_module=make)
    error = None
    try:
        for _ in replay:
            pass
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    health = CaptureHealth(messages_observed=replay._hub.messages, **replay._health_counts())
    return recorder[0].calls, health_fields(health), error


def on_both(monkeypatch: pytest.MonkeyPatch, path: Path) -> tuple[Any, Any]:
    select(monkeypatch, "python")
    expected = tracked(path)
    select(monkeypatch, "rust")
    return expected, tracked(path)


needs_core = pytest.mark.skipif(not core_available(), reason="compiled frame core is not built")


def test_health_names_the_active_core(core: str, tmp_path: Path) -> None:
    path = write_pcap(tmp_path / "one.pcap", [
        (10.0, ipv4_tcp_packet(sequence=99, flags=0x02)),
        (10.5, ipv4_tcp_packet(sequence=100, payload=frame(0x1234, 9))),
    ])

    with replay_raw(path) as replay:
        rows = list(replay)
        health = replay.health

    assert [row.message for row in rows] == [frame(0x1234, 9)]
    assert (rows[0].observed_at, rows[0].connection_epoch, rows[0].index) == (10.5, 1, 0)
    assert health.core == core and health.to_dict()["core"] == core
    assert (health.packets_processed, health.packets_accepted, health.messages_observed) == (2, 2, 1)
    assert LiveRawSession().health.core == core


@needs_core
def test_random_captures_give_the_same_calls_health_and_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    rng = random.Random(20261215)
    closes = gaps = 0
    for number in range(120):
        path = write_pcap(tmp_path / f"random-{number}.pcap", random_capture(rng))
        expected, actual = on_both(monkeypatch, path)
        assert actual == expected, f"capture {number}"
        closes += sum(1 for call in expected[0] if call[0] == "close")
        gaps += int(expected[1]["tcp_gap_resets"])  # type: ignore[call-overload]
    # The generator must actually exercise closes and gaps.
    assert closes > 50 and gaps > 50


@needs_core
def test_closes_reach_the_tracker_but_not_at_end_of_input(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    packets: list[tuple[float, bytes]] = []
    for flow in range(70):  # more connections than the 64 the plumbing keeps
        port = 51000 + flow
        packets.append((1.0 + flow, ipv4_tcp_packet(sequence=9, flags=0x02, destination_port=port)))
        packets.append((1.5 + flow, ipv4_tcp_packet(
            sequence=10, payload=frame(flow, 20), destination_port=port)))
    packets.append((90.0, ipv4_tcp_packet(sequence=30, flags=0x11, destination_port=51069)))
    packets.append((91.0, ipv4_tcp_packet(sequence=30, flags=0x04, destination_port=51068)))
    packets.append((92.0, ipv4_tcp_packet(sequence=500, flags=0x02, destination_port=51067)))
    path = write_pcap(tmp_path / "closes.pcap", packets)

    expected, actual = on_both(monkeypatch, path)

    assert actual == expected
    calls, health, error = actual
    # Six evictions, a FIN, a RST and a reopened tuple; the 62 connections
    # still open at the end of the file are told apart by their cause.
    causes = [call[3] for call in calls if call[0] == "close"]
    assert {cause: causes.count(cause) for cause in causes} == {
        "evicted": 6, "fin": 1, "rst": 1, "reopened": 1, "finish": 62}
    assert (health["flow_state_evictions"], health["messages_observed"], error) == (6, 70, None)


def _edit(data: bytes, offset: int, value: bytes) -> bytes:
    return data[:offset] + value + data[offset + len(value):]


REFUSED = {
    "truncated capture": lambda d: d[:-3],
    "more fragments": lambda d: _edit(d, 20, b"\x20\x00"),
    "ip version 5": lambda d: _edit(d, 14, b"\x55"),
    "tcp header length 4 words": lambda d: _edit(d, 46, b"\x40"),
    "total length below headers": lambda d: _edit(d, 16, (42).to_bytes(2, "big")),
}


@needs_core
@pytest.mark.parametrize("case", sorted(REFUSED))
def test_a_refused_packet_raises_the_same_error_at_the_same_place(
    case: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    good = ipv4_tcp_packet(sequence=100, payload=frame(1, 12), tcp_options=bytes(4))
    bad = REFUSED[case](ipv4_tcp_packet(sequence=112, payload=frame(2, 12), tcp_options=bytes(4)))
    path = write_pcap(tmp_path / "refused.pcap", [
        (1.0, ipv4_tcp_packet(sequence=99, flags=0x02)), (2.0, good), (3.0, bad),
        (4.0, ipv4_tcp_packet(sequence=124, payload=frame(3, 12))),
    ])

    expected, actual = on_both(monkeypatch, path)

    assert actual == expected
    calls, health, error = actual
    assert error is not None and error.startswith("ValueError: ")
    assert [call[6] for call in calls if call[0] == "frame"] == [frame(1, 12)]
    assert health["packets_processed"] == 2


@needs_core
def test_unreadable_and_missing_files_fail_the_same_way(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    garbage = tmp_path / "garbage.pcap"
    garbage.write_bytes(b"this is not a capture file at all")
    cut_short = write_pcap(tmp_path / "short.pcap", [
        (1.0, ipv4_tcp_packet(sequence=100, payload=frame(1, 12)))])
    cut_short.write_bytes(cut_short.read_bytes()[:-5])

    wanted = {garbage: "Could not read capture", cut_short: "truncated IPv4 packet",
              tmp_path / "absent.pcap": "Capture file does not exist"}
    for path, text in wanted.items():
        errors = []
        for name in ("python", "rust"):
            select(monkeypatch, name)
            with pytest.raises((ValueError, FileNotFoundError), match=text) as caught:
                with replay_raw(path) as replay:
                    list(replay)
            errors.append((type(caught.value), str(caught.value)))
        assert errors[0] == errors[1]


@needs_core
def test_a_link_layer_the_core_does_not_parse_still_replays(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    def cooked(packet: bytes) -> bytes:
        # Linux cooked capture: 16 bytes in place of the Ethernet header.
        return bytes(14) + b"\x08\x00" + packet[14:]

    packets = [
        (1.0, cooked(ipv4_tcp_packet(sequence=99, flags=0x02))),
        (2.0, cooked(ipv4_tcp_packet(sequence=100, payload=frame(7, 30)))),
        (3.0, cooked(ipv4_tcp_packet(sequence=130, payload=frame(8, 30))[:-4])),
    ]
    path = write_pcap(tmp_path / "cooked.pcap", packets, link_type=113)

    expected, actual = on_both(monkeypatch, path)

    assert actual == expected
    assert [call[6] for call in actual[0] if call[0] == "frame"] == [frame(7, 30)]
    assert actual[2] is not None and "truncated" in actual[2]


@needs_core
def test_a_core_failure_fails_the_replay_and_never_switches_core(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    from bdo_toolkit import _framecore

    path = write_pcap(tmp_path / "two.pcap", [
        (1.0, ipv4_tcp_packet(sequence=100, payload=frame(1, 12))),
        (2.0, ipv4_tcp_packet(sequence=112, payload=frame(2, 12))),
    ])
    select(monkeypatch, "rust")
    replay = replay_raw(path)
    assert next(replay).opcode == 1
    with pytest.raises(_framecore.CoreError):
        replay._hub._source._core._fail_for_test()  # type: ignore[attr-defined]

    with pytest.raises(_framecore.CoreError, match="failed earlier"):
        next(replay)

    assert isinstance(replay.error, _framecore.CoreError)
    assert replay.health.core == "rust" and replay.health.messages_observed == 1
    assert list(replay) == []


def sniffed(data: bytes, at: float) -> Any:
    return CapturedPacket(1, at, data)


def test_live_session_with_a_hole_saves_and_replays_the_same_messages(
    core: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    wire = [
        ipv4_tcp_packet(sequence=99, flags=0x02),
        ipv4_tcp_packet(sequence=100, payload=frame(1, 40)),
        ipv4_tcp_packet(sequence=190, payload=frame(3, 40), padding=bytes(6)),  # 50 bytes lost
        ipv4_tcp_packet(sequence=230, payload=frame(4, 40)),
        ipv4_tcp_packet(sequence=100, payload=frame(1, 40)),  # a late retransmission
    ]

    class Capture(FakeCapture):
        def start(self) -> None:
            self.running = True
            for index, data in enumerate(wire):
                self.callback(sniffed(data, 1000.0 + index))

    monkeypatch.setattr(_tracked_capture, "LivePacketCapture", lambda **kwargs: Capture(**kwargs))
    saved = tmp_path / "live.pcap"
    owner = LiveRawSession(capture_seconds=0.3, save_pcap=saved)
    with owner:
        wait_stopped(owner)
        rows = list(owner.events())
    health = owner.health

    assert [row.opcode for row in rows] == [1, 3, 4]
    assert [row.stream_sequence for row in rows] == [100, 190, 230]
    assert [row.observed_at for row in rows] == [1001.0, 1002.0, 1003.0]
    assert (health.core, health.packets_processed, health.packets_accepted) == (core, 5, 5)
    assert (health.messages_observed, health.tcp_gap_resets) == (3, 1)
    # The saved file holds the packets as captured, whichever core framed them.
    with replay_raw(saved) as replay:
        assert list(replay) == rows
        assert replay.health.tcp_gap_resets == 1


def test_a_refused_live_packet_fails_the_session(
    core: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    whole = ipv4_tcp_packet(sequence=100, payload=frame(1, 40))

    class Capture(FakeCapture):
        def start(self) -> None:
            self.running = True
            self.callback(sniffed(whole[:-7], 1000.0))

    monkeypatch.setattr(_tracked_capture, "LivePacketCapture", lambda **kwargs: Capture(**kwargs))
    owner = LiveRawSession(capture_seconds=0.3)
    try:
        owner.start()
    except ValueError:
        pass  # Worker failure may race with startup readiness.
    wait_stopped(owner)

    with pytest.raises(ValueError, match="truncated IPv4 packet: header declares 80 bytes, capture has 73"):
        owner.poll(0)
    assert owner.health.core == core and owner.health.messages_observed == 0
