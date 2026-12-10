from dataclasses import replace

import pytest

from bdo_toolkit import EventFilter, storage_location
from bdo_toolkit._engine import toolkit_event_from_record
from bdo_toolkit._protocol import FlowKey, LootEvent, PacketContext
from bdo_toolkit.events import BDOEvent


_OPERATION_EVENT_TYPES = {
    "live": "storage_delta",
    "snapshot": "storage_snapshot",
    "unknown": "storage_record",
}


def _storage_event(
    *,
    context: bytes,
    operation: str = "unknown",
    storage_id: int | None = None,
) -> BDOEvent:
    # The decoder emits every storage row as a neutral storage_record. The
    # origin and hydration trackers promote it afterwards by replacing
    # event_type, which is what this helper reproduces.
    event = toolkit_event_from_record(
        _storage_record(context=context, storage_id=storage_id)
    )
    return replace(event, event_type=_OPERATION_EVENT_TYPES[operation])


def _storage_record(
    *,
    context: bytes,
    storage_id: int | None = None,
) -> LootEvent:
    if storage_id is None:
        # The decoder always carries the calibrated destination field's value.
        storage_id = int.from_bytes(context, "little")
    return LootEvent(
        label="INVENTORY_TO_STORAGE",
        opcode=0x126D,
        item_id=8508,
        quantity=1,
        inventory_slot=None,
        source_context_candidate=context,
        item_instance=None,
        storage_instance=bytes.fromhex("6fecd08ccc1b8e00"),
        message_length=257,
        default_context="Storage",
        context=PacketContext(
            timestamp=1000.0,
            flow=FlowKey("10.0.0.1", 8889, "10.0.0.2", 50000),
            stream_start=1234,
        ),
        stream_sequence=1234,
        record_offset=35,
        record_index=1,
        record_count=1,
        storage_id=storage_id,
    )


def test_storage_location_metadata_preserves_mapping_confidence():
    assert storage_location(0x0058).name == "Olvia"
    assert storage_location(0x0058).confidence == "observed"
    assert storage_location(0x0034).name == "Glish"
    assert storage_location(0x0034).confidence == "observed"
    assert storage_location(0x0590).name == "Godu Village"
    assert storage_location(0x0590).confidence == "observed"
    assert storage_location(0x05A4).name == "Bukpo"
    assert storage_location(0x05A4).confidence == "observed"
    assert storage_location(0x06C5).name == "Angavu Outpost"
    assert storage_location(0x06C5).confidence == "observed"
    assert storage_location(0x02B6).name == "Muiquun"
    assert storage_location(0x02B6).confidence == "probable"
    assert storage_location(0xDEADBEEF) is None


def test_live_storage_delta_exposes_canonical_destination_fields():
    event = _storage_event(context=bytes.fromhex("20000000"), operation="live")

    assert event.event_type == "storage_delta"
    assert event.source is None
    assert event.raw_context == "0x20000000"
    assert event.storage_id == 0x0020
    assert event.storage_name == "Heidel"
    assert event.storage_name_confidence == "observed"


@pytest.mark.parametrize(
    ("storage_id", "name"),
    ((0x00E5, "Valencia City"), (0x0259, "Shakatu")),
)
@pytest.mark.parametrize("operation", ("live", "snapshot"))
def test_valencia_and_shakatu_names_preserve_numeric_destinations(
    storage_id, name, operation,
):
    location = storage_location(storage_id)
    assert location.name == name
    assert location.confidence == "inferred"
    event = _storage_event(
        context=storage_id.to_bytes(4, "little"),
        operation=operation,
    )

    assert event.storage_id == storage_id
    assert event.storage_name == name
    assert event.storage_name_confidence == "inferred"
    assert event.event_type == (
        "storage_delta" if operation == "live" else "storage_snapshot"
    )
    assert EventFilter(storage_ids={storage_id}).allows(event)
    other_id = 0x0259 if storage_id == 0x00E5 else 0x00E5
    assert not EventFilter(storage_ids={other_id}).allows(event)
    assert event.to_dict()["storage_name"] == name


def test_angavu_storage_delta_uses_registered_town_name():
    event = _storage_event(
        context=bytes.fromhex("c5060000"),
        operation="live",
        storage_id=0x06C5,
    )

    assert event.event_type == "storage_delta"
    assert event.source is None
    assert event.storage_id == 0x06C5
    assert event.storage_name == "Angavu Outpost"
    assert event.storage_name_confidence == "observed"
    assert EventFilter(event_types={"storage_delta"}).allows(event)
    assert EventFilter(storage_ids={0x06C5}).allows(event)
    assert not EventFilter(storage_ids={0x0020}).allows(event)


def test_initial_load_snapshot_is_not_a_deposit_event():
    event = _storage_event(context=bytes.fromhex("58000000"), operation="snapshot")

    assert event.event_type == "storage_snapshot"
    assert event.source is None
    assert event.storage_id == 0x0058
    assert event.storage_name == "Olvia"
    assert "STORAGE_SNAPSHOT" in event.format_human()
    assert "destination='Olvia'" in event.format_human()
    assert "storage_id=0x00000058" in event.format_human()
    assert "storage_name_confidence=observed" in event.format_human()


def test_unknown_storage_key_remains_visible_without_inventing_a_name():
    event = _storage_event(context=bytes.fromhex("efbeadde"), operation="live")

    assert event.storage_id == 0xDEADBEEF
    assert event.storage_name is None
    assert event.storage_name_confidence is None
    assert event.source is None
    assert event.raw_context == "0xefbeadde"
    assert "destination='UNKNOWN_STORAGE(0xdeadbeef)'" in event.format_human()
    assert EventFilter(storage_ids={0xDEADBEEF}).allows(event)


def test_unrecognized_current_wrapper_operation_fails_closed():
    event = _storage_event(context=bytes.fromhex("20000000"), operation="unknown")

    assert event.event_type == "storage_record"
    assert event.source is None
    assert not EventFilter(
        event_types={"item_received", "storage_delta"}
    ).allows(event)


def test_event_filter_presets_separate_activity_snapshot_and_all_events():
    storage_delta = _storage_event(context=bytes.fromhex("20000000"), operation="live")
    storage_snapshot = _storage_event(context=bytes.fromhex("58000000"), operation="snapshot")
    storage_record = _storage_event(context=bytes.fromhex("20000000"), operation="unknown")
    item_received = replace(storage_delta, event_type="item_received")
    inventory_snapshot = replace(storage_delta, event_type="inventory_snapshot")
    loot_preview = replace(storage_delta, event_type="loot_preview")

    activity = EventFilter.activity()
    assert activity.event_types == frozenset(
        {"loot_preview", "item_received", "storage_delta"}
    )
    assert activity.allows(loot_preview)
    assert activity.allows(item_received)
    assert activity.allows(storage_delta)
    assert not activity.allows(inventory_snapshot)
    assert not activity.allows(storage_snapshot)
    assert not activity.allows(storage_record)

    snapshots = EventFilter.snapshot_records()
    assert snapshots.event_types == frozenset(
        {"inventory_snapshot", "storage_snapshot"}
    )
    assert snapshots.allows(inventory_snapshot)
    assert snapshots.allows(storage_snapshot)
    assert not snapshots.allows(item_received)
    assert not snapshots.allows(storage_delta)
    assert not snapshots.allows(storage_record)

    all_events = EventFilter.all()
    assert all_events == EventFilter()
    assert all(
        all_events.allows(event)
        for event in (
            item_received,
            inventory_snapshot,
            storage_delta,
            storage_snapshot,
            storage_record,
            loot_preview,
        )
    )


def test_zero_storage_context_is_not_promoted_to_a_location_key():
    event = _storage_event(
        context=b"\x00" * 4,
        storage_id=0,
    )

    assert event.event_type == "storage_record"
    assert event.storage_id is None
    assert event.storage_name is None
    assert event.source is None


def test_storage_id_filter_composes_with_other_fields_using_and_semantics():
    event = _storage_event(context=bytes.fromhex("20000000"), operation="live")

    event_filter = EventFilter.from_values(
        event_types={"storage_delta"},
        storage_ids={0x0020},
        item_ids={8508},
    )
    assert event_filter.storage_ids == frozenset({0x0020})
    assert event_filter.allows(event)
    assert not EventFilter(
        event_types={"storage_snapshot"}, storage_ids={0x0020}
    ).allows(event)
