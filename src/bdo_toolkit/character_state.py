"""Earlier names for :mod:`bdo_toolkit.item_state`.

Every name here is the same object as its ``item_state`` counterpart, kept so
existing imports and pickles keep working. New code should import from
``bdo_toolkit.item_state``.
"""

from .item_state import (
    CharacterLoadSession,
    InventoryContainerSummary,
    InventoryHydrationDiagnostics,
    InventorySnapshotSummary,
    ItemStateCaptureLimitError,
    ItemStateCaptureLimits,
    ItemStateCoverage,
    ItemStateDiagnostics,
    ItemStateProvenance,
    ItemStateSnapshot as CharacterStateSnapshot,
    SnapshotItem,
    StorageContents,
    StorageDestinationDiagnostics,
    StorageHydrationDiagnostics,
    StorageSnapshotSummary,
    analyze_item_state_pcap as analyze_character_load_pcap,
    format_item_state as format_character_state,
)

__all__ = [
    "CharacterLoadSession",
    "CharacterStateSnapshot",
    "InventoryContainerSummary",
    "InventorySnapshotSummary",
    "ItemStateCaptureLimitError",
    "ItemStateCaptureLimits",
    "ItemStateCoverage",
    "ItemStateDiagnostics",
    "ItemStateProvenance",
    "InventoryHydrationDiagnostics",
    "SnapshotItem",
    "StorageDestinationDiagnostics",
    "StorageHydrationDiagnostics",
    "StorageContents",
    "StorageSnapshotSummary",
    "analyze_character_load_pcap",
    "format_character_state",
]
