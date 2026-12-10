"""Experimental aggregate inventory, storage and character-load state.

This module owns the public names. Implementation lives in the private
``_item_state`` package. :mod:`bdo_toolkit.character_state` re-exports the same
objects under their earlier names. Neither module carries a package-root
stability promise.
"""

from __future__ import annotations

# The models use postponed annotations; these names must resolve here because
# the public objects below report this module as their home.
from typing import Optional

from ._item_state.character_models import (
    CharacterItem, CharacterLoadout, CharacterRoster, CharacterSection,
)
from ._item_state.character_profile import CharacterLayoutProfile
from ._item_state.formatting import format_item_state
from ._item_state.models import (
    InventoryContainerSummary,
    InventoryHydrationDiagnostics,
    InventorySnapshotSummary,
    ItemStateCaptureLimitError,
    ItemStateCaptureLimits,
    ItemStateCoverage,
    ItemStateDiagnostics,
    ItemStateProvenance,
    ItemStateSnapshot,
    SnapshotItem,
    StorageContents,
    StorageDestinationDiagnostics,
    StorageHydrationDiagnostics,
    StorageSnapshotSummary,
)
from ._item_state.session import CharacterLoadSession, analyze_item_state_pcap
from .diagnostics import DecoderHealth

__all__ = [
    "CharacterLoadSession",
    "CharacterItem",
    "CharacterLayoutProfile",
    "CharacterLoadout",
    "CharacterRoster",
    "CharacterSection",
    "InventoryContainerSummary",
    "InventoryHydrationDiagnostics",
    "InventorySnapshotSummary",
    "ItemStateCaptureLimitError",
    "ItemStateCaptureLimits",
    "ItemStateCoverage",
    "ItemStateDiagnostics",
    "ItemStateProvenance",
    "ItemStateSnapshot",
    "SnapshotItem",
    "StorageContents",
    "StorageDestinationDiagnostics",
    "StorageHydrationDiagnostics",
    "StorageSnapshotSummary",
    "analyze_item_state_pcap",
    "format_item_state",
]

# Public objects report this module, so repr, pickles and annotations resolve
# through the documented path. The character models and layout profile keep
# their defining module.
for _public in (
    CharacterLoadSession,
    InventoryContainerSummary,
    InventoryHydrationDiagnostics,
    InventorySnapshotSummary,
    ItemStateCaptureLimitError,
    ItemStateCaptureLimits,
    ItemStateCoverage,
    ItemStateDiagnostics,
    ItemStateProvenance,
    ItemStateSnapshot,
    SnapshotItem,
    StorageContents,
    StorageDestinationDiagnostics,
    StorageHydrationDiagnostics,
    StorageSnapshotSummary,
    analyze_item_state_pcap,
    format_item_state,
):
    _public.__module__ = __name__
del _public
