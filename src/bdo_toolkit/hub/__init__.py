"""One capture shared by several features.

A ``CaptureHub`` opens the capture once. ``raw()``, ``xp()``, ``agris()`` and
``items()`` attach a feature and return a handle with that feature's readings
and status. A lost packet does not end the hub: the features it affects
report ``ModuleInterrupted`` and, at their next reliable starting point,
``ModuleResumed``.

    from bdo_toolkit import hub

    with hub.CaptureHub(profile="opcodes.local") as shared:
        xp = shared.xp()
        for item in shared.items():
            ...

``replay`` reads a capture file through the same features, for testing a
consumer without the game. Importing this package opens nothing and loads no
capture backend.
"""
from .._capture_hub import HubHealth
from .._hub import BreakCause, ModuleInterrupted, ModuleResumed, ModuleState, ModuleStatus
from .._item_module import ItemModuleDetail
from ._front import FEATURES, CaptureHub, Feature, FeatureHandle, HubState, replay

__all__ = [
    "BreakCause",
    "CaptureHub",
    "FEATURES",
    "Feature",
    "FeatureHandle",
    "HubHealth",
    "HubState",
    "ItemModuleDetail",
    "ModuleInterrupted",
    "ModuleResumed",
    "ModuleState",
    "ModuleStatus",
    "replay",
]
