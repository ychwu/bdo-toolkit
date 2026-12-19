"""Event normalization: decoded records into app-facing events."""

from __future__ import annotations

from typing import Optional

from ._protocol import (
    CHARACTER_LOAD_CONTEXT,
    LootEvent,
    source_label,
    split_item_id_enhancement,
    storage_location,
)
from .events import BDOEvent, Flow


def toolkit_event_from_record(event: LootEvent) -> BDOEvent:
    """Normalize a decoded protocol record into the stable app-facing event."""
    decoded_base_item_id, enhancement_level, enhancement = split_item_id_enhancement(
        event.item_id
    )
    base_item_id: Optional[int] = (
        decoded_base_item_id if enhancement_level is not None else None
    )

    is_storage = event.label == "INVENTORY_TO_STORAGE"
    storage_id = event.storage_id
    if storage_id is not None and not 0 < storage_id <= 0xFFFFFFFF:
        storage_id = None
    location = storage_location(storage_id) if is_storage else None
    source = (
        None
        if is_storage
        else source_label(event.source_context_candidate, event.default_context)
    )

    extra = {}
    if event.stream_sequence is not None:
        extra["stream_sequence"] = event.stream_sequence
    return BDOEvent(
        event_type=_event_type_for_record(event),
        timestamp=event.context.timestamp,
        flow=Flow(
            source_ip=event.context.flow.source_ip,
            source_port=event.context.flow.source_port,
            destination_ip=event.context.flow.destination_ip,
            destination_port=event.context.flow.destination_port,
        ),
        item_id=event.item_id,
        quantity=event.quantity,
        source=source,
        raw_context=_hex(event.source_context_candidate),
        opcode=event.opcode,
        message_length=event.message_length,
        base_item_id=base_item_id,
        enhancement_level=enhancement_level,
        enhancement=enhancement,
        inventory_slot=event.inventory_slot,
        item_instance=_hex(event.item_instance),
        storage_instance=_hex(event.storage_instance),
        storage_id=storage_id,
        storage_name=location.name if location is not None else None,
        storage_name_confidence=(
            location.confidence if location is not None else None
        ),
        record_index=event.record_index,
        record_count=event.record_count,
        record_offset=event.record_offset,
        confidence="observed",
        extra=extra,
        _flow_generation=event.context.flow_generation,
    )


def _event_type_for_record(event: LootEvent) -> str:
    if event.label == "INVENTORY_TRANSFER":
        if event.source_context_candidate == CHARACTER_LOAD_CONTEXT:
            return "inventory_snapshot"
        if event.source_context_candidate is None:
            # Without a calibrated context field, hydration and ordinary
            # receipts cannot be separated safely. Keep the record neutral so
            # an incomplete post-patch profile cannot flood activity filters.
            return "inventory_record"
        return "item_received"
    if event.label == "INVENTORY_TO_STORAGE":
        # The decoder cannot tell a deposit from a hydration row. The origin
        # tracker promotes a record to storage_delta and the hydration tracker
        # promotes one to storage_snapshot; until then it stays neutral.
        return "storage_record"
    return event.label.lower()


def _hex(value: Optional[bytes]) -> Optional[str]:
    if value is None:
        return None
    return f"0x{value.hex()}"
