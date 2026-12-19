"""Synthetic item packets and passive engine input for regression tests."""

from bdo_toolkit._captured_packets import RAW_IP_LINK_TYPE, segment_packet
from bdo_toolkit._framing import FrameMessageDecoder
from bdo_toolkit._hub import FrameHub, HubModule
from bdo_toolkit._protocol import EventSpec


def decode_message(specs, message, context):
    """The records of one whole message, as the item path decodes it."""
    from bdo_toolkit._protocol import BDOFrame

    frame = BDOFrame(index=0, message=bytes(message), context=context,
                     stream_sequence=context.stream_start)
    return FrameMessageDecoder(tuple(specs)).decode(frame) or []


def decoding_scanner(on_event, specs):
    """A stream scanner for reassembly tests: the framer, then the decoder."""
    from bdo_toolkit._framing import FrameCollectorScanner

    decoder = FrameMessageDecoder(tuple(specs))

    def framed(frame):
        for record in decoder.decode(frame) or ():
            on_event(record, frame.message)

    # Hinted like the item path's own tap was: these tests are about reassembly.
    return FrameCollectorScanner(framed, known_opcodes=[spec.opcode for spec in specs])


class ItemEngine:
    """TCP segments to decoded records: the hub's framer and the frame decoder.

    The smallest item path for decoder tests, without filters, origin or
    hydration. ``on_event`` gets each record with its whole message.
    """

    def __init__(self, *, server_ports, event_specs, on_event, frame_observer=None,
                 message_observer=None):
        self.event_specs = tuple(event_specs)
        decoder = FrameMessageDecoder(self.event_specs, message_observer)
        seen = set()

        class Decode(HubModule):
            name = "items"

            def on_frame(self, frame):
                if frame_observer is not None:
                    frame_observer(frame)
                identity = (frame.context.flow, frame.context.flow_generation, frame.stream_sequence)
                records = decoder.decode(frame)
                if not records or identity in seen:
                    return
                seen.add(identity)
                for record in records:
                    on_event(record, frame.message)

        self._hub = FrameHub(server_ports)
        self._hub.attach(Decode())

    @property
    def tcp_gap_resets(self):
        return self._hub.tcp_gap_resets

    @property
    def flow_state_evictions(self):
        return self._hub.evictions

    def process_tcp_segment(self, *, source_ip, source_port, destination_ip, destination_port,
                            sequence, payload, timestamp, syn=False, rst=False, fin=False):
        self._hub.feed(RAW_IP_LINK_TYPE, timestamp, segment_packet(
            source_ip=source_ip, source_port=source_port, destination_ip=destination_ip,
            destination_port=destination_port, sequence=sequence, payload=payload,
            syn=syn, rst=rst, fin=fin))

    def finish(self):
        self._hub.finish()


def loot_preview_frame(item_id: int = 7003, quantity: int = 3) -> bytes:
    message = bytearray(244)
    message[0:2] = (244).to_bytes(2, "little")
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
    EventSpec(
        label="INVENTORY_TO_STORAGE",
        opcode=0x0E6A,
        item_offset=37,
        quantity_offset=41,
        min_message_length=80,
        source_context_offset=8,
        record_count_offset=6,
        storage_instance_offset=72,
        repeat_stride=226,
        single_record_message_length=261,
        default_context="Storage",
    ),
)


def make_item_engine(events: list) -> ItemEngine:
    return ItemEngine(
        server_ports=(8889,),
        event_specs=SYNTHETIC_EVENT_SPECS,
        on_event=lambda event, raw: events.append(event),
    )


def feed_engine(
    engine: ItemEngine,
    sequence: int,
    payload: bytes,
    *,
    fin: bool = False,
    syn: bool = False,
) -> None:
    engine.process_tcp_segment(
        source_ip="203.0.113.1",
        source_port=8889,
        destination_ip="198.51.100.2",
        destination_port=50000,
        sequence=sequence,
        payload=payload,
        timestamp=1000.0,
        fin=fin,
        syn=syn,
    )
