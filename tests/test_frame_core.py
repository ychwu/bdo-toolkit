"""The compiled frame core against the Python reassembler and framer.

The Python path is the reference. These tests need no capture files: they
build packets by hand, run them through both sides and require the same
records in the same order. Core tests are skipped when the extension is not
built; CI separately fails if a built wheel runs the Python core.
"""

from __future__ import annotations

import random
from typing import Any

import pytest

from bdo_toolkit import _core
from bdo_toolkit._capture_backend import make_packet_handler

from _support.frame_core import (
    ComparedPair,
    Variant,
    _SegmentRecorder,
    core_available,
    core_header_outcome,
    dissect,
    ipv4_tcp_packet,
    reference_header_outcome,
)

needs_core = pytest.mark.skipif(
    not core_available(), reason="compiled frame core is not built"
)

PORTS = (8884, 8885, 8889)


def frame(opcode: int, length: int, fill: int = 0x41, flag: int = 0) -> bytes:
    assert 5 <= length <= 0xFFFF
    return (
        length.to_bytes(2, "little")
        + bytes([flag])
        + opcode.to_bytes(2, "little")
        + bytes([fill]) * (length - 5)
    )


def new_core(**options: Any) -> Any:
    from bdo_toolkit import _framecore

    options.setdefault("server_ports", PORTS)
    core = _framecore.FrameCore(**options)
    core.set_wanted(None)
    return core


def kinds(records: list[Any]) -> list[str]:
    return [type(record).__name__ for record in records]


# --- which core is active -------------------------------------------------


@pytest.fixture
def fresh_selection(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    monkeypatch.setattr(_core, "_selected", None)
    monkeypatch.delenv(_core.CORE_ENVIRONMENT_VARIABLE, raising=False)
    return monkeypatch


def _importer(error: BaseException | None = None, module: object = None) -> Any:
    def load(name: str) -> object:
        assert name == "bdo_toolkit._framecore"
        if error is not None:
            raise error
        return module

    return load


def test_absent_extension_selects_the_python_core(fresh_selection: pytest.MonkeyPatch) -> None:
    missing = ModuleNotFoundError("No module named 'bdo_toolkit._framecore'")
    missing.name = "bdo_toolkit._framecore"
    fresh_selection.setattr(_core, "import_module", _importer(missing))

    info = _core.core_info()

    assert (info.name, info.version) == ("python", None)
    assert info.reason == "compiled core is not installed"
    assert "python core" in info.describe()
    with pytest.raises(_core.CoreUnavailableError, match="rust core was required"):
        _core.core_info(require="rust")
    with pytest.raises(_core.CoreUnavailableError, match="rust core was required"):
        _core.load_frame_core()


def test_present_but_broken_extension_is_an_error_not_a_fallback(
    fresh_selection: pytest.MonkeyPatch,
) -> None:
    fresh_selection.setattr(
        _core, "import_module", _importer(ImportError("DLL load failed"))
    )

    with pytest.raises(_core.CoreUnavailableError, match="failed to load"):
        _core.core_info()


def test_missing_dependency_of_the_extension_is_an_error(
    fresh_selection: pytest.MonkeyPatch,
) -> None:
    other = ModuleNotFoundError("No module named 'something_else'")
    other.name = "something_else"
    fresh_selection.setattr(_core, "import_module", _importer(other))

    with pytest.raises(_core.CoreUnavailableError, match="could not be imported"):
        _core.core_info()


def test_interface_version_mismatch_is_an_error(fresh_selection: pytest.MonkeyPatch) -> None:
    class Stale:
        INTERFACE_VERSION = _core.INTERFACE_VERSION + 1
        __version__ = "9.9.9"

    fresh_selection.setattr(_core, "import_module", _importer(module=Stale))

    with pytest.raises(_core.CoreUnavailableError, match="interface"):
        _core.core_info()


def test_the_choice_is_made_once(fresh_selection: pytest.MonkeyPatch) -> None:
    missing = ModuleNotFoundError("absent")
    missing.name = "bdo_toolkit._framecore"
    fresh_selection.setattr(_core, "import_module", _importer(missing))
    first = _core.core_info()

    class Later:
        INTERFACE_VERSION = _core.INTERFACE_VERSION
        __version__ = "1.0.0"

    fresh_selection.setattr(_core, "import_module", _importer(module=Later))

    assert _core.core_info() is first
    with pytest.raises(ValueError, match="require"):
        _core.core_info(require="fast")  # type: ignore[arg-type]


def test_environment_can_force_the_python_core(fresh_selection: pytest.MonkeyPatch) -> None:
    def never(name: str) -> object:
        raise AssertionError("the extension must not even be imported")

    fresh_selection.setattr(_core, "import_module", never)
    fresh_selection.setenv(_core.CORE_ENVIRONMENT_VARIABLE, " Python ")

    info = _core.core_info()

    assert (info.name, info.reason) == ("python", "BDO_TOOLKIT_CORE=python")
    assert _core.active_core_summary() == ("python", "python core (BDO_TOOLKIT_CORE=python)")
    # Read once: a later change does not move a running process.
    fresh_selection.setenv(_core.CORE_ENVIRONMENT_VARIABLE, "rust")
    assert _core.core_info() is info


def test_environment_can_require_the_rust_core(fresh_selection: pytest.MonkeyPatch) -> None:
    missing = ModuleNotFoundError("No module named 'bdo_toolkit._framecore'")
    missing.name = "bdo_toolkit._framecore"
    fresh_selection.setattr(_core, "import_module", _importer(missing))
    fresh_selection.setenv(_core.CORE_ENVIRONMENT_VARIABLE, "rust")

    with pytest.raises(_core.CoreUnavailableError, match="BDO_TOOLKIT_CORE=rust"):
        _core.core_info()
    name, line = _core.active_core_summary()
    assert name == "unavailable" and "not installed" in line


def test_unknown_environment_value_is_an_error(fresh_selection: pytest.MonkeyPatch) -> None:
    fresh_selection.setenv(_core.CORE_ENVIRONMENT_VARIABLE, "fast")

    with pytest.raises(_core.CoreUnavailableError, match="must be 'python' or 'rust'"):
        _core.core_info()


@needs_core
def test_built_extension_reports_the_rust_core(fresh_selection: pytest.MonkeyPatch) -> None:
    info = _core.core_info(require="rust")

    assert info.name == "rust" and info.reason is None
    assert info.interface_version == _core.load_frame_core().INTERFACE_VERSION
    with pytest.raises(_core.CoreUnavailableError, match="python core was required"):
        _core.core_info(require="python")


# --- header parsing --------------------------------------------------------


HEADER_CASES = {
    "plain data": dict(sequence=1, payload=b"hello"),
    "empty ack with padding": dict(sequence=1, padding=bytes(6)),
    "data with padding": dict(sequence=1, payload=b"abc", padding=bytes(3)),
    "ip and tcp options": dict(
        sequence=1, payload=b"xyz", ip_options=bytes(8), tcp_options=bytes(12)
    ),
    "syn": dict(sequence=7, flags=0x02),
    "syn ack with data": dict(sequence=7, flags=0x12, payload=b"tfo"),
    "fin": dict(sequence=7, flags=0x11, payload=b"bye"),
    "rst": dict(sequence=7, flags=0x04),
    "one vlan tag": dict(sequence=1, payload=b"tag", vlan_tags=1),
    "two vlan tags": dict(sequence=1, payload=b"tags", vlan_tags=2),
    "other port": dict(sequence=1, payload=b"web", source_port=80),
    "other port fragmented": dict(sequence=1, source_port=80, more_fragments=True),
    "first fragment of a game flow": dict(sequence=1, payload=b"frag", more_fragments=True),
    "later fragment": dict(sequence=1, payload=b"frag", fragment_offset=3),
    "udp": dict(sequence=1, payload=b"udp", protocol=17),
    "sequence wrap": dict(sequence=0xFFFFFFFF, payload=b"wrap"),
}


@needs_core
@pytest.mark.parametrize("case", sorted(HEADER_CASES))
def test_header_parsing_matches_the_python_handler(case: str) -> None:
    data = ipv4_tcp_packet(**HEADER_CASES[case])
    recorder = _SegmentRecorder(PORTS)
    handler = make_packet_handler(recorder)

    expected = reference_header_outcome(handler, recorder, dissect(data))

    assert core_header_outcome(new_core(), 1, data) == expected


def _edit(data: bytes, offset: int, value: bytes) -> bytes:
    return data[:offset] + value + data[offset + len(value):]


@needs_core
@pytest.mark.parametrize(
    ("name", "mutate", "outcome"),
    (
        ("truncated payload", lambda d: d[:-3], ("reject", "truncated")),
        ("total length below headers", lambda d: _edit(d, 16, (42).to_bytes(2, "big")),
         ("reject", "bad_header")),
        ("total length leaves no tcp header", lambda d: _edit(d, 16, (39).to_bytes(2, "big")),
         ("skip",)),
        ("zero total length", lambda d: _edit(d, 16, bytes(2)), ("reject", "bad_header")),
        ("tcp header length too small", lambda d: _edit(d, 46, b"\x40"),
         ("reject", "bad_header")),
        ("ip version 5", lambda d: _edit(d, 14, b"\x55"), ("reject", "bad_header")),
        ("ipv6 ethertype", lambda d: _edit(d, 12, b"\x86\xdd"), ("skip",)),
        ("arp ethertype", lambda d: _edit(d, 12, b"\x08\x06"), ("skip",)),
        ("cut inside the tcp header", lambda d: d[:14 + 20 + 12], ("skip",)),
        ("cut inside the ip header", lambda d: d[:14 + 11], ("skip",)),
        ("cut inside ethernet", lambda d: d[:9], ("skip",)),
        ("empty", lambda d: b"", ("skip",)),
    ),
)
def test_malformed_packets_match_the_python_handler(
    name: str, mutate: Any, outcome: tuple[str, ...]
) -> None:
    data = mutate(ipv4_tcp_packet(sequence=1, payload=b"payload!", tcp_options=bytes(4)))
    recorder = _SegmentRecorder(PORTS)
    handler = make_packet_handler(recorder)

    assert reference_header_outcome(handler, recorder, dissect(data)) == outcome, name
    assert core_header_outcome(new_core(), 1, data) == outcome, name


@needs_core
def test_skips_and_rejections_are_counted_and_never_raise() -> None:
    core = new_core()
    good = ipv4_tcp_packet(sequence=1, payload=frame(0x1234, 9))

    assert core.feed(9999, 1.0, good) == []
    assert core.feed(1, 1.0, _edit(good, 12, b"\x86\xdd")) == []
    assert core.feed(1, 1.0, ipv4_tcp_packet(sequence=1, protocol=17)) == []
    assert core.feed(1, 1.0, ipv4_tcp_packet(sequence=1, fragment_offset=2)) == []
    assert core.feed(1, 1.0, ipv4_tcp_packet(sequence=1, source_port=80)) == []
    assert core.feed(1, 1.0, ipv4_tcp_packet(sequence=1)) == []  # bare ACK, no state
    (rejected,) = core.feed(1, 2.5, good[:-2])
    (fragment,) = core.feed(1, 2.5, ipv4_tcp_packet(sequence=1, more_fragments=True))

    assert (rejected.reason, rejected.timestamp, rejected.source_port) == (
        "truncated", 2.5, 8889)
    assert fragment.reason == "fragmented"
    counters = core.counters()
    assert counters["packets"] == 8
    assert [counters[name] for name in (
        "skip_link_type", "skip_not_ipv4", "skip_not_tcp", "skip_no_tcp_header",
        "skip_other_port", "skip_no_state", "reject_truncated", "reject_fragmented",
    )] == [1] * 8
    assert counters["segments_accepted"] == 0


@needs_core
def test_raw_ip_and_loopback_link_types_are_parsed() -> None:
    ethernet = ipv4_tcp_packet(sequence=5, payload=b"data")
    ip = ethernet[14:]
    core = new_core()
    expected = core.parse(1, ethernet)

    assert expected[0] == "segment"
    assert core.parse(101, ip) == expected
    assert core.parse(0, (2).to_bytes(4, "little") + ip) == expected
    assert core.parse(0, (2).to_bytes(4, "big") + ip) == expected
    assert core.parse(0, (24).to_bytes(4, "little") + ip) == ("skip", "not_ipv4")
    assert core.parse(101, b"\x60" + ip[1:]) == ("skip", "not_ipv4")


# --- hostile input ---------------------------------------------------------


@needs_core
def test_hostile_packets_never_crash_and_match_or_are_counted() -> None:
    """Random and mutated packets through both sides.

    The core must agree with the Python handler, with two tolerated
    differences, both counted skips: a packet with more than two VLAN tags
    (scapy follows any depth), and an IP header length under five words,
    where scapy's reading of the garbage decides whether the handler raises.
    The core may never pass on a segment the handler would not, or a
    different one.
    """

    rng = random.Random(20261214)
    recorder = _SegmentRecorder((8889,))
    handler = make_packet_handler(recorder)
    core = new_core(server_ports=(8889,))
    tolerated = 0
    total = 4000
    for _ in range(total):
        base = ipv4_tcp_packet(
            sequence=rng.getrandbits(32),
            payload=rng.randbytes(rng.choice((0, 1, 5, 40, 300))),
            flags=rng.choice((0x10, 0x18, 0x02, 0x12, 0x11, 0x04, rng.getrandbits(8))),
            source_port=rng.choice((8889, 8889, 8889, 80)),
            ip_options=bytes(rng.choice((0, 0, 4, 8))),
            tcp_options=bytes(rng.choice((0, 0, 4, 12))),
            padding=bytes(rng.choice((0, 0, 6))),
            vlan_tags=rng.choice((0, 0, 0, 1, 2, 3)),
            more_fragments=rng.random() < 0.05,
            fragment_offset=rng.choice((0,) * 15 + (1,)),
            protocol=rng.choice((6,) * 15 + (17,)),
        )
        kind = rng.randrange(4)
        if kind == 0:
            data = rng.randbytes(rng.randrange(0, 120))
        elif kind == 1:
            data = base[: rng.randrange(0, len(base) + 1)]
        else:
            mutable = bytearray(base)
            for _ in range(rng.choice((1, 1, 2, 4))):
                mutable[rng.randrange(0, min(len(mutable), 70))] = rng.getrandbits(8)
            data = bytes(mutable)
        link_type = rng.choice((1,) * 20 + (0, 101, 113, 9999))

        expected = reference_header_outcome(handler, recorder, dissect(data, 1.0, link_type))
        actual = core_header_outcome(core, link_type, data)
        core.feed(link_type, 1.0, data)

        if actual != expected:
            reason = core.parse(link_type, data)[1]
            assert actual == ("skip",) and (
                reason == "not_ipv4"
                or (reason == "no_tcp_header" and expected[0] == "reject")
            ), (data.hex(), expected[:6], actual[:6])
            tolerated += 1

    counters = core.counters()
    assert counters["packets"] == total
    accounted = sum(
        value for name, value in counters.items()
        if name.startswith(("skip_", "reject_")) or name == "segments_accepted"
    )
    assert accounted == total
    assert tolerated < total // 20


@needs_core
def test_internal_failure_raises_core_error_and_disables_that_core() -> None:
    from bdo_toolkit import _framecore

    core = new_core()

    with pytest.raises(_framecore.CoreError, match="internal failure"):
        core._fail_for_test()
    # An ordinary handler catches it: it is an Exception, not a BaseException.
    assert issubclass(_framecore.CoreError, Exception)
    with pytest.raises(_framecore.CoreError, match="cannot be used again"):
        core.feed(1, 1.0, ipv4_tcp_packet(sequence=1))
    with pytest.raises(_framecore.CoreError):
        core.finish()

    # Another core object is unaffected.
    assert kinds(new_core().finish()) == ["End"]


@needs_core
@pytest.mark.parametrize(
    ("options", "error"),
    (
        (dict(server_ports=()), ValueError),
        (dict(server_ports=(0,)), ValueError),
        (dict(server_ports=(70000,)), ValueError),
        (dict(server_ports=("8889",)), TypeError),
        (dict(clock="wall"), ValueError),
        (dict(max_flows=0), ValueError),
        (dict(max_pending_segments=0), ValueError),
        (dict(max_pending_bytes=0), ValueError),
        (dict(idle_seconds=0.0), ValueError),
        (dict(sync_hints=(70000,)), ValueError),
    ),
)
def test_constructor_validates_its_arguments(options: dict[str, Any], error: type) -> None:
    from bdo_toolkit import _framecore

    options.setdefault("server_ports", PORTS)
    with pytest.raises(error):
        _framecore.FrameCore(**options)


# --- reassembly and framing against the reference ---------------------------


def run_pair(
    variant: Variant,
    packets: list[tuple[float, bytes]],
    rng: random.Random | None = None,
) -> ComparedPair:
    pair = ComparedPair(variant, PORTS)
    for number, (timestamp, data) in enumerate(packets):
        pair.packet(number, dissect(data, timestamp), 1, timestamp, data)
        if variant.clock == "service" and rng is not None and rng.random() < 0.3:
            # The owner services its clock whenever its packet queue is empty.
            pair.service(timestamp + rng.choice((0.0, 0.1, 0.3, 1.6, 30.0)))
    pair.finish()
    return pair


def random_capture(rng: random.Random) -> list[tuple[float, bytes]]:
    """A small capture with reordering, loss, overlap, wrap and flow churn."""

    flows = rng.randrange(1, 6)
    streams = []
    for flow in range(flows):
        opcodes = [rng.choice((0x1643, 0x0E6A, rng.getrandbits(16))) for _ in range(40)]
        body = b"".join(
            frame(opcode, rng.choice((5, 6, 9, 30, 200, 1500, rng.randrange(5, 4000))),
                  fill=rng.getrandbits(8), flag=rng.choice((0, 0, 0, 1)))
            for opcode in opcodes[: rng.randrange(1, 40)]
        )
        if rng.random() < 0.15:
            body = rng.randbytes(rng.randrange(1, 400)) + body
        start = rng.choice((1000, 0xFFFFFF00, 0xFFFFFFFF, rng.getrandbits(32)))
        segments: list[tuple[int, bytes, int]] = []
        has_syn = rng.random() < 0.5
        if has_syn:
            segments.append((start, b"", 0x02))
        position = 0
        base = (start + 1) & 0xFFFFFFFF if has_syn else start
        while position < len(body):
            size = rng.choice((1, 3, 7, 100, 536, 1460, 1460, 1460))
            segments.append(((base + position) & 0xFFFFFFFF, body[position:position + size], 0x18))
            position += size
        if not has_syn and rng.random() < 0.5:
            del segments[: rng.randrange(0, min(4, len(segments)))]
        mutated: list[tuple[int, bytes, int]] = []
        for sequence, payload, flags in segments:
            roll = rng.random()
            if roll < 0.06 and payload:
                continue  # lost
            mutated.append((sequence, payload, flags))
            if roll > 0.9:
                mutated.append((sequence, payload, flags))  # duplicate
            elif roll > 0.85 and len(payload) > 4:
                shift = rng.randrange(1, len(payload))
                mutated.append(((sequence - shift) & 0xFFFFFFFF,
                                rng.randbytes(shift) + payload[: rng.randrange(0, len(payload))],
                                flags))  # overlapping retransmission
        for index in range(len(mutated) - 1):
            if rng.random() < 0.15:
                swap = min(len(mutated) - 1, index + rng.randrange(1, 6))
                mutated[index], mutated[swap] = mutated[swap], mutated[index]
        closing = rng.random()
        if closing < 0.3:
            end = (base + len(body)) & 0xFFFFFFFF
            mutated.insert(rng.randrange(max(0, len(mutated) - 3), len(mutated) + 1),
                           (end, b"", 0x11))
        elif closing < 0.4:
            mutated.append((rng.getrandbits(32), b"", 0x04))
        if rng.random() < 0.2:
            mutated.append((rng.getrandbits(32), b"", 0x02))  # the tuple is reopened
            mutated.append((rng.getrandbits(32), frame(0x1643, 12), 0x18))
        streams.append((flow, mutated))

    clock = 1_700_000_000.0
    cursors = [0] * len(streams)
    result: list[tuple[float, bytes]] = []
    while True:
        live = [index for index, (_, segments) in enumerate(streams)
                if cursors[index] < len(segments)]
        if not live:
            break
        index = rng.choice(live)
        flow, segments = streams[index]
        sequence, payload, flags = segments[cursors[index]]
        cursors[index] += 1
        clock += rng.choice((0.0, 0.001, 0.01, 0.2, 0.2, 1.0, 2.0))
        result.append((clock, ipv4_tcp_packet(
            sequence=sequence, payload=payload, flags=flags,
            source_port=PORTS[flow % len(PORTS)], destination_port=51000 + flow,
            padding=bytes(rng.choice((0, 0, 6))),
        )))
    return result


FUZZ_VARIANTS = (
    Variant("default"),
    Variant("hinted", hints=(0x1643, 0x0E6A)),
    Variant("tight", max_pending_segments=3, max_pending_bytes=2000),
    Variant("few flows", max_flows=2, max_pending_segments=8, max_pending_bytes=None),
    Variant("service clock", clock="service", idle_seconds=20.0),
    Variant("service clock hinted", clock="service", hints=(0x1643,), max_flows=3),
)


@needs_core
@pytest.mark.parametrize("variant", FUZZ_VARIANTS, ids=lambda variant: variant.name)
def test_random_captures_release_identical_records(variant: Variant) -> None:
    rng = random.Random(f"frame-core-{variant.name}")
    seen = {"frame": 0, "gap": 0, "evicted": 0, "standalone": 0}
    for _ in range(150):
        pair = run_pair(variant, random_capture(rng), rng)
        assert pair.result.differences == []
        seen["frame"] += pair.result.frames
        seen["gap"] += pair.result.gaps
        seen["evicted"] += pair.result.evictions
        seen["standalone"] += pair.result.standalone_frames
    # The generator must actually reach the paths the archive rarely shows.
    assert seen["frame"] > 1000 and seen["gap"] > 50
    if variant.name == "few flows":
        assert seen["evicted"] > 10


@needs_core
def test_frame_fields_and_notices_for_one_clean_connection() -> None:
    from bdo_toolkit import _framecore

    core = new_core()
    first, second = frame(0x1643, 40, flag=0), frame(0x0E6A, 9, flag=3)
    stream = first + second

    start = core.feed(1, 10.0, ipv4_tcp_packet(sequence=999, flags=0x02))
    partial = core.feed(1, 10.5, ipv4_tcp_packet(sequence=1000, payload=stream[:30]))
    rest = core.feed(1, 11.0, ipv4_tcp_packet(sequence=1030, payload=stream[30:]))
    closing = core.feed(1, 12.0, ipv4_tcp_packet(sequence=1049, flags=0x11))

    (flow,) = start
    assert isinstance(flow, _framecore.FlowStart)
    assert (flow.generation, flow.source_ip, flow.source_port, flow.destination_ip,
            flow.destination_port, flow.timestamp, flow.syn) == (
        1, "203.0.113.10", 8889, "198.51.100.20", 51000, 10.0, True)
    assert partial == []
    a, b = rest
    assert (a.generation, a.index, a.stream_sequence, a.timestamp, a.flag, a.opcode,
            a.length, a.message, a.standalone) == (1, 0, 1000, 11.0, 0, 0x1643, 40, first, False)
    assert (b.index, b.stream_sequence, b.flag, b.opcode, b.message) == (
        1, 1040, 3, 0x0E6A, second)
    (close,) = closing
    assert (type(close).__name__, close.generation, close.cause) == ("FlowClose", 1, "fin")
    assert kinds(core.finish()) == ["End"]
    assert kinds(core.finish()) == ["End"]  # safe to call twice

    # The core stays usable and generations keep counting upward.
    (again,) = core.feed(1, 20.0, ipv4_tcp_packet(sequence=5, flags=0x02))
    assert again.generation == 2
    assert [(r.generation, r.cause) for r in core.finish()[:-1]] == [(2, "finish")]


@needs_core
def test_wanted_opcodes_filter_delivery_without_moving_boundaries() -> None:
    stream = b"".join(frame(opcode, 20) for opcode in (0x10, 0x20, 0x10, 0x30, 0x20))
    packets = [
        ipv4_tcp_packet(sequence=99, flags=0x02),
        ipv4_tcp_packet(sequence=100, payload=stream[:55]),
        ipv4_tcp_packet(sequence=155, payload=stream[55:]),
    ]

    everything = new_core()
    filtered = new_core()
    filtered.set_wanted({0x20})
    nothing = new_core()
    nothing.set_wanted(())
    all_frames = [r for p in packets for r in everything.feed(1, 1.0, p)][1:]
    some = [r for p in packets for r in filtered.feed(1, 1.0, p)][1:]
    none = [r for p in packets for r in nothing.feed(1, 1.0, p)]

    assert [f.index for f in all_frames] == [0, 1, 2, 3, 4]
    assert [(f.index, f.stream_sequence, f.opcode) for f in some] == [
        (1, 120, 0x20), (4, 180, 0x20)]
    assert kinds(none) == ["FlowStart"]  # notices are always delivered
    counters = filtered.counters()
    assert (counters["frames"], counters["frames_delivered"], counters["frames_unwanted"]) == (
        5, 2, 3)
    assert nothing.counters()["bytes_framed"] == everything.counters()["bytes_framed"] == 100

    # A change applies from the next frame.
    filtered.set_wanted(None)
    (late,) = filtered.feed(1, 2.0, ipv4_tcp_packet(sequence=200, payload=frame(0x99, 7)))
    assert (late.index, late.opcode) == (5, 0x99)


@needs_core
def test_feed_many_equals_feeding_one_at_a_time() -> None:
    rng = random.Random(7)
    packets = [(1, timestamp, data) for timestamp, data in random_capture(rng)]
    single, batch = CoreSide(), CoreSide()

    one = [record for packet in packets for record in single.core.feed(*packet)]
    many = batch.core.feed_many(packets)

    assert single.reduce(one) == batch.reduce(many)
    assert single.core.counters() == batch.core.counters()
    with pytest.raises(TypeError):
        batch.core.feed_many([(1, 1.0, "not bytes")])


class CoreSide:
    def __init__(self, **options: Any) -> None:
        from _support.frame_core import CoreRecorder

        self._recorder = CoreRecorder(ports=PORTS, **options)
        self.core = self._recorder.core

    def reduce(self, records: list[Any]) -> list[Any]:
        return self._recorder.normalise(records)


# --- clocks -----------------------------------------------------------------


@needs_core
def test_packet_clock_expires_a_gap_only_on_a_later_out_of_order_segment() -> None:
    core = new_core()
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=99, flags=0x02))
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=100, payload=frame(1, 10)))

    held = core.feed(1, 1.0, ipv4_tcp_packet(sequence=130, payload=frame(2, 10)))
    still = core.feed(1, 2.0, ipv4_tcp_packet(sequence=140, payload=frame(3, 10)))
    released = core.feed(1, 2.6, ipv4_tcp_packet(sequence=150, payload=frame(4, 10)))

    assert held == [] and still == []
    assert kinds(released) == ["Gap", "Frame", "Frame", "Frame"]
    gap = released[0]
    assert (gap.generation, gap.resume_sequence, gap.lost_bytes, gap.cause) == (
        1, 130, 20, "timeout")
    # Each waiting segment keeps its own capture time.
    assert [f.timestamp for f in released[1:]] == [1.0, 2.0, 2.6]
    with pytest.raises(ValueError, match="clock='service'"):
        core.service(10.0)
    assert core.counters()["bytes_lost"] == 20


@needs_core
def test_service_clock_expires_gaps_starts_and_idle_flows_only_when_serviced() -> None:
    core = new_core(clock="service", idle_seconds=300.0)
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=99, flags=0x02))
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=100, payload=frame(1, 10)))
    for offset, timestamp in ((130, 1.0), (140, 50.0), (150, 99.0)):
        # Packets alone never expire anything on this clock.
        assert core.feed(1, timestamp, ipv4_tcp_packet(
            sequence=offset, payload=frame(2, 10))) == []
    assert core.counters()["pending_segments"] == 3

    assert core.service(2.0) == []
    released = core.service(2.5)

    assert kinds(released) == ["Gap", "Frame", "Frame", "Frame"]
    assert released[0].cause == "timeout"

    # A connection first seen mid-stream waits for the start grace.
    lone = ipv4_tcp_packet(sequence=5000, payload=frame(7, 12)[:8], destination_port=52000)
    assert kinds(core.feed(1, 100.0, lone)) == ["FlowStart"]
    tail = ipv4_tcp_packet(sequence=5008, payload=frame(7, 12)[8:], destination_port=52000)
    assert core.service(100.1) == []
    assert core.service(100.25) == []  # committed, frame still incomplete
    (completed,) = core.feed(1, 100.3, tail)
    assert (completed.stream_sequence, completed.length) == (5000, 12)

    assert core.service(398.9) == []
    idle = core.service(400.5)
    assert sorted((r.generation, r.cause) for r in idle) == [(1, "idle"), (2, "idle")]
    assert core.counters()["active_flows"] == 0


@needs_core
def test_fin_ahead_of_missing_bytes_reports_the_loss() -> None:
    core = new_core()
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=99, flags=0x02))
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=100, payload=frame(1, 10)))
    assert core.feed(1, 0.1, ipv4_tcp_packet(sequence=150, flags=0x11)) == []

    drained = core.finish()

    assert kinds(drained) == ["Gap", "FlowClose", "End"]
    assert (drained[0].resume_sequence, drained[0].lost_bytes, drained[0].cause) == (
        150, 40, "fin")
    assert drained[1].cause == "finish"


@needs_core
def test_eviction_is_announced_before_the_evicted_flow_is_drained() -> None:
    core = new_core(max_flows=1)
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=99, flags=0x02))
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=120, payload=frame(9, 10)))  # waits

    records = core.feed(1, 0.5, ipv4_tcp_packet(
        sequence=7, flags=0x02, destination_port=52000))

    assert kinds(records) == ["Evicted", "Gap", "Frame", "FlowClose", "FlowStart"]
    assert records[0].generation == 1
    assert (records[1].cause, records[1].lost_bytes) == ("drain", 20)
    assert (records[3].generation, records[3].cause) == (1, "evicted")
    assert records[4].generation == 2
    assert core.counters()["flow_state_evictions"] == 1


@needs_core
def test_total_cap_resets_the_flow_holding_the_most_until_under_the_cap() -> None:
    core = new_core(max_total_pending_bytes=60)
    for port in (51000, 52000):
        core.feed(1, 0.0, ipv4_tcp_packet(sequence=99, flags=0x02, destination_port=port))
    # Flow 1 waits behind a hole with 40 bytes, flow 2 with 20: under the cap.
    assert core.feed(1, 0.1, ipv4_tcp_packet(sequence=120, payload=frame(1, 20))) == []
    assert core.feed(1, 0.2, ipv4_tcp_packet(sequence=150, payload=frame(2, 20))) == []
    assert core.feed(1, 0.3, ipv4_tcp_packet(
        sequence=120, payload=frame(3, 20), destination_port=52000)) == []
    assert core.counters()["pending_bytes"] == 60

    # One more byte anywhere exceeds the total; flow 1 holds the most.
    records = core.feed(1, 0.4, ipv4_tcp_packet(
        sequence=150, payload=frame(4, 5), destination_port=52000))

    assert kinds(records) == ["Gap", "Frame"]
    gap, released = records
    assert (gap.generation, gap.resume_sequence, gap.lost_bytes, gap.cause) == (
        1, 120, 20, "capacity")
    assert (released.generation, released.opcode, released.timestamp) == (1, 1, 0.1)
    counters = core.counters()
    assert counters["pending_bytes"] == 45
    assert counters["peak_pending_bytes"] == 65
    assert counters["peak_flow_pending_bytes"] == 40
    assert (counters["gap_capacity_total"], counters["gap_capacity"]) == (1, 1)
    assert counters["tcp_gap_resets"] == 1


@needs_core
def test_total_cap_repeats_and_starts_a_flow_that_has_no_origin_yet() -> None:
    core = new_core(max_total_pending_bytes=30)
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=99, flags=0x02))
    core.feed(1, 0.1, ipv4_tcp_packet(sequence=120, payload=frame(1, 10)))
    core.feed(1, 0.2, ipv4_tcp_packet(sequence=140, payload=frame(2, 10)))
    core.feed(1, 0.3, ipv4_tcp_packet(sequence=160, payload=frame(3, 10)))
    # A connection first seen mid-stream: 25 bytes that prove no boundary.
    records = core.feed(1, 0.4, ipv4_tcp_packet(
        sequence=5000, payload=frame(9, 40)[:25], destination_port=52000))

    # 55 held. Flow 1 (30) gives up one hole, leaving 20 against 25. The
    # newcomer is then the largest holder; it has no stream position, so it
    # starts at its earliest byte without a gap and holds nothing.
    assert kinds(records) == ["FlowStart", "Gap", "Frame"]
    assert (records[1].generation, records[1].cause) == (1, "capacity")
    counters = core.counters()
    assert counters["pending_bytes"] == 20
    assert (counters["gap_capacity_total"], counters["tcp_gap_resets"]) == (1, 1)

    (completed,) = core.feed(1, 0.5, ipv4_tcp_packet(
        sequence=5025, payload=frame(9, 40)[25:], destination_port=52000))
    assert (completed.generation, completed.stream_sequence, completed.length) == (2, 5000, 40)


@needs_core
def test_total_cap_can_be_switched_off_and_must_be_positive() -> None:
    core = new_core(max_total_pending_bytes=None, max_pending_bytes=None)
    core.feed(1, 0.0, ipv4_tcp_packet(sequence=99, flags=0x02))
    assert core.feed(1, 0.1, ipv4_tcp_packet(sequence=120, payload=bytes(1400))) == []
    assert core.counters()["gap_capacity_total"] == 0
    with pytest.raises(ValueError, match="max_total_pending_bytes"):
        new_core(max_total_pending_bytes=0)
