"""Unit tests for engine behaviors the pcap fixtures do not exercise."""

import dataclasses
import random

import pytest

from fixture_paths import JULY17_OPCODE_PROFILE
from bdo_toolkit import EventFilter
from bdo_toolkit._engine import toolkit_event_from_record
from _support.packets import ItemEngine, decode_message
from bdo_toolkit._framing import FrameCollectorScanner
from bdo_toolkit._protocol import (
    BDOFrame,
    EventSpec,
    FlowKey,
    LootEvent,
    PacketContext,
    STORAGE_DELTA_CONTEXTS,
    source_label,
)


@pytest.mark.parametrize(
    ("candidate", "default", "expected"),
    [
        # A known context wins over the spec default.
        (STORAGE_DELTA_CONTEXTS[1], "Storage", "Heidel"),
        # The default applies only when the message carries no context bytes.
        (None, "Gathering", "Gathering"),
        (None, None, None),
        # A new/unpatched context value must not silently match an existing
        # raw-context label. Public storage events keep endpoint identity separate.
        (bytes.fromhex("deadbeef"), "Storage", "UNKNOWN(0xdeadbeef)"),
        (bytes.fromhex("deadbeef"), None, "UNKNOWN(0xdeadbeef)"),
    ],
)
def test_source_label_resolution(candidate, default, expected):
    assert source_label(candidate, default) == expected


def _loot_preview_frame(item_id: int, quantity: int) -> bytes:
    # LOOT_PREVIEW spec: opcode 0x1643, item @23, quantity @27, min length 31.
    message = bytearray(244)
    message[0:2] = (244).to_bytes(2, "little")
    message[2] = 0
    message[3:5] = (0x1643).to_bytes(2, "little")
    message[23:27] = item_id.to_bytes(4, "little")
    message[27:31] = quantity.to_bytes(4, "little")
    return bytes(message)


SYNTHETIC_EVENT_SPECS = (
    EventSpec(
        label="LOOT_PREVIEW",
        opcode=0x1643,
        item_offset=23,
        quantity_offset=27,
        min_message_length=31,
        default_context="Gathering",
    ),
)


def _make_engine(events):
    return ItemEngine(
        server_ports=(8889,),
        event_specs=SYNTHETIC_EVENT_SPECS,
        on_event=lambda event, raw: events.append(event),
    )


def _segment(engine, sequence, payload, timestamp=1000.0):
    engine.process_tcp_segment(
        source_ip="10.0.0.1",
        source_port=8889,
        destination_ip="10.0.0.2",
        destination_port=50000,
        sequence=sequence,
        payload=payload,
        timestamp=timestamp,
    )


def _generic_frame(opcode: int, length: int = 13) -> bytes:
    message = bytearray(length)
    message[0:2] = length.to_bytes(2, "little")
    message[3:5] = opcode.to_bytes(2, "little")
    return bytes(message)


def _frame_context(sequence: int = 100) -> PacketContext:
    return PacketContext(
        timestamp=1000.0,
        flow=FlowKey("10.0.0.1", 8889, "10.0.0.2", 50000),
        stream_start=sequence,
    )


def test_known_item_sources_reach_events_and_exact_filters():
    observed = (
        (bytes.fromhex("60260000"), "Event Adventures"),
        (bytes.fromhex("3e010000"), "Remote Inventory"),
        (bytes.fromhex("d0f205a3"), "Storage"),
    )

    for raw_context, expected_source in observed:
        event = toolkit_event_from_record(
            LootEvent(
                label="INVENTORY_TRANSFER",
                opcode=0x1234,
                item_id=7003,
                quantity=1,
                inventory_slot=None,
                source_context_candidate=raw_context,
                item_instance=None,
                storage_instance=None,
                message_length=64,
                default_context=None,
                context=_frame_context(),
            )
        )

        assert event.event_type == "item_received"
        assert event.source == expected_source
        assert event.raw_context == f"0x{raw_context.hex()}"
        assert EventFilter(sources={expected_source}).allows(event)
        assert not EventFilter(
            sources={f"UNKNOWN(0x{raw_context.hex()})"}
        ).allows(event)


def test_a_hinted_opcode_counts_as_already_seen_on_the_connection():
    # Two bytes that read as a huge length, then one frame that ends the
    # segment. The segment end is one point of evidence; a hinted opcode is
    # a second, which is enough when the connection ends.
    for hints, expected in (((0x1234,), [(0x1234, 102)]), ((), [])):
        frames: list[BDOFrame] = []
        scanner = FrameCollectorScanner(frames.append, known_opcodes=hints)
        scanner.feed(b"\xff\xff" + _generic_frame(0x1234), _frame_context())
        assert frames == []
        scanner.finish()
        assert [(frame.opcode, frame.stream_sequence) for frame in frames] == expected


def test_a_start_inside_a_message_is_proven_by_three_segment_ends():
    frames: list[BDOFrame] = []
    scanner = FrameCollectorScanner(frames.append)
    first, second, third = (_generic_frame(opcode) for opcode in (0x1234, 0x5678, 0x1234))
    sequence = 100

    for payload in (b"\xff\xff" + first, second):
        scanner.feed(payload, _frame_context(sequence=sequence))
        sequence += len(payload)
        assert frames == []
    scanner.feed(third, _frame_context(sequence=sequence))

    # The first message came before any evidence. It is delivered because
    # the proven part shows its flag and opcode again.
    assert [(frame.opcode, frame.stream_sequence) for frame in frames] == [
        (0x1234, 102),
        (0x5678, 102 + len(first)),
        (0x1234, 102 + len(first) + len(second)),
    ]


def test_a_known_opcode_recovers_from_every_midframe_attachment_offset():
    partial_source = _generic_frame(0x7777, length=37)
    target = _generic_frame(0x1234, length=19)

    for offset in range(1, len(partial_source)):
        frames: list[BDOFrame] = []
        scanner = FrameCollectorScanner(frames.append, known_opcodes=(0x1234,))
        sequence = 100 + offset
        for payload in (partial_source[offset:] + target, target):
            scanner.feed(payload, _frame_context(sequence=sequence))
            sequence += len(payload)

        assert [frame.opcode for frame in frames] == [0x1234, 0x1234], offset
        assert frames[0].stream_sequence == 100 + len(partial_source)


def _same_opcode_layout_frame(*, populate_first: bool, populate_second: bool) -> bytes:
    message = bytearray(40)
    message[0:2] = len(message).to_bytes(2, "little")
    message[3:5] = (0x4321).to_bytes(2, "little")
    if populate_first:
        message[12:16] = (7003).to_bytes(4, "little")
        message[16:20] = (2).to_bytes(4, "little")
    if populate_second:
        message[24:28] = (7307).to_bytes(4, "little")
        message[28:32] = (8).to_bytes(4, "little")
    return bytes(message)


def test_same_opcode_layout_selection_is_not_profile_order_dependent():
    first = EventSpec("LOOT_PREVIEW", 0x4321, 12, 16, 20)
    second = EventSpec("LOOT_PREVIEW", 0x4321, 24, 28, 32)

    for ordered_specs in ((first, second), (second, first)):
        events = decode_message(
            ordered_specs,
            _same_opcode_layout_frame(
                populate_first=False,
                populate_second=True,
            ),
            _frame_context(),
        )

        assert [(event.item_id, event.quantity) for event in events] == [(7307, 8)]


def test_same_opcode_layout_ambiguity_fails_closed():
    events = decode_message(
        (
            EventSpec("LOOT_PREVIEW", 0x4321, 12, 16, 20),
            EventSpec("LOOT_PREVIEW", 0x4321, 24, 28, 32),
        ),
        _same_opcode_layout_frame(populate_first=True, populate_second=True),
        _frame_context(),
    )

    assert events == []


def test_finish_drains_pending_segment_after_gap():
    events = []
    engine = _make_engine(events)

    # Establish the flow, then simulate a lost segment: the next payload
    # arrives beyond the expected sequence and sits in pending.
    _segment(engine, 1000, b"\x00" * 8)
    frame = _loot_preview_frame(item_id=7003, quantity=3)
    _segment(engine, 2000, frame)

    assert events == []  # stranded in pending at "end of capture"
    engine.finish()
    assert [(event.item_id, event.quantity) for event in events] == [(7003, 3)]


def test_finish_is_idempotent_and_safe_on_empty_flows():
    events = []
    engine = _make_engine(events)
    engine.finish()

    _segment(engine, 1000, _loot_preview_frame(item_id=5960, quantity=1))
    assert len(events) == 1
    engine.finish()
    engine.finish()
    assert len(events) == 1


def test_identical_reconnect_payload_is_not_deduplicated_across_flow_generations():
    """A reused TCP four-tuple starts a new event identity at each SYN."""
    events = []
    engine = _make_engine(events)
    frame = _loot_preview_frame(item_id=7003, quantity=3)

    for timestamp in (1000.0, 1001.0):
        engine.process_tcp_segment(
            source_ip="10.0.0.1",
            source_port=8889,
            destination_ip="10.0.0.2",
            destination_port=50000,
            sequence=999,
            payload=frame,
            timestamp=timestamp,
            syn=True,
        )

    assert [(event.item_id, event.quantity) for event in events] == [
        (7003, 3),
        (7003, 3),
    ]
    assert [event.stream_sequence for event in events] == [1000, 1000]
    assert [event.context.flow_generation for event in events] == [1, 2]
    normalized = [toolkit_event_from_record(event) for event in events]
    assert [event._flow_generation for event in normalized] == [1, 2]

    first = normalized[0]
    another_generation = dataclasses.replace(first, _flow_generation=2)
    assert first == another_generation
    assert hash(first) == hash(another_generation)
    assert first.to_dict() == another_generation.to_dict()

    event = dataclasses.replace(
        first,
        _flow_generation=9,
        extra={
            **first.extra,
            "_flow_generation": "user-owned",
            "_vendor_extension": "preserved",
        },
    )
    serialized_extra = event.to_dict()["extra"]
    assert serialized_extra == {
        "stream_sequence": 1000,
        "_flow_generation": "user-owned",
        "_vendor_extension": "preserved",
    }
    assert event._flow_generation == 9
    assert "_flow_generation=9" not in repr(event)


def test_item_engine_bounds_active_flows_and_reports_resource_eviction():
    engine = _make_engine([])

    for index in range(65):
        engine.process_tcp_segment(
            source_ip="10.0.0.1",
            source_port=8889,
            destination_ip="10.0.0.2",
            destination_port=40000 + index,
            sequence=1000,
            payload=b"",
            timestamp=float(index),
            syn=True,
        )

    assert engine.flow_state_evictions == 1
    engine.finish()


def test_replay_pcap_round_trip_with_synthetic_capture(tmp_path):
    """Cover the pcap-reading path without any private capture files."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcap

    from bdo_toolkit import replay_pcap

    frame = _loot_preview_frame(item_id=7003, quantity=6)
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="203.0.113.10", dst="198.51.100.20")
        / TCP(sport=8889, dport=51000, seq=1000, flags="PA")
        / frame
    )
    pcap_path = tmp_path / "synthetic.pcapng"
    wrpcap(str(pcap_path), [packet])

    events = list(
        replay_pcap(pcap_path, opcode_profile=JULY17_OPCODE_PROFILE)
    )
    assert [(event.event_type, event.item_id, event.quantity) for event in events] == [
        ("loot_preview", 7003, 6)
    ]
    assert events[0].source == "Gathering"

