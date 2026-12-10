"""Internal entry points for fail-closed storage-origin correlation."""

from ._origin.models import DecrementSpec
from ._origin.tracker import DepositOriginTracker

__all__ = ["DecrementSpec", "DepositOriginTracker"]
