"""Which packet-to-frame core this process uses, and the guards around it.

The compiled core (``_framecore``) is optional: a source install without a
Rust toolchain is plain Python and uses the Python reassembler and framer.
The choice is made once per process and never changes afterwards. Only an
extension that is not installed selects the Python core; an extension that
is present but does not load, or speaks another interface version, is an
error and never a silent switch.

The environment variable ``BDO_TOOLKIT_CORE`` is read once, at selection:
``python`` forces the Python core even when the extension is installed, and
``rust`` makes a missing extension an error. Unset or empty selects the
compiled core when it is installed.

Every session and replay that frames messages runs on the selected core:
Raw, XP, Agris, items, Grind, item state and the public hub. Solare and
calibration use the Python reassembler and framer whatever is selected.

Live capture follows the core. With the compiled core on Windows, the
sessions that feed captured bytes to the frame hub read the capture driver
from a thread of the compiled core (the ``rust`` capture); everything else,
and every session under the Python core or on another platform, captures
through scapy (the ``python`` capture). ``BDO_TOOLKIT_CAPTURE`` is read
once, at selection: ``python`` forces scapy's capture under the compiled
core, and ``rust`` makes it an error when the compiled capture cannot be
used. A compiled capture that is selected and then fails is an error, never
a switch to the other one.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from importlib import import_module
from threading import Lock
from types import ModuleType
from typing import Literal, Optional

# Must equal ``_framecore.INTERFACE_VERSION``.
INTERFACE_VERSION = 7

_EXTENSION = "bdo_toolkit._framecore"
CORE_ENVIRONMENT_VARIABLE = "BDO_TOOLKIT_CORE"

CAPTURE_ENVIRONMENT_VARIABLE = "BDO_TOOLKIT_CAPTURE"

CoreName = Literal["rust", "python"]
CaptureName = Literal["rust", "python"]


class CoreUnavailableError(RuntimeError):
    """The compiled core was required, or is installed but unusable."""


@dataclass(frozen=True)
class CoreInfo:
    """The core selected for this process."""

    name: CoreName
    version: Optional[str]
    interface_version: int
    # Why the Python core is active; None for the compiled core.
    reason: Optional[str]

    def describe(self) -> str:
        if self.name == "rust":
            return f"rust core {self.version} (interface {self.interface_version})"
        return f"python core ({self.reason})"


_lock = Lock()
_selected: Optional[tuple[CoreInfo, Optional[ModuleType]]] = None


def _select() -> tuple[CoreInfo, Optional[ModuleType]]:
    wanted = os.environ.get(CORE_ENVIRONMENT_VARIABLE, "").strip().lower()
    if wanted not in ("", "python", "rust"):
        raise CoreUnavailableError(
            f"{CORE_ENVIRONMENT_VARIABLE} must be 'python' or 'rust', got {wanted!r}"
        )
    if wanted == "python":
        return (
            CoreInfo("python", None, INTERFACE_VERSION, f"{CORE_ENVIRONMENT_VARIABLE}=python"),
            None,
        )
    try:
        module = import_module(_EXTENSION)
    except ModuleNotFoundError as exc:
        if exc.name != _EXTENSION:
            raise CoreUnavailableError(
                f"the compiled frame core could not be imported: {exc}"
            ) from exc
        if wanted == "rust":
            raise CoreUnavailableError(
                f"{CORE_ENVIRONMENT_VARIABLE}=rust, but the compiled frame core is not installed"
            ) from exc
        return (
            CoreInfo("python", None, INTERFACE_VERSION, "compiled core is not installed"),
            None,
        )
    except ImportError as exc:
        raise CoreUnavailableError(
            f"the compiled frame core is installed but failed to load: {exc}"
        ) from exc

    found = getattr(module, "INTERFACE_VERSION", None)
    if found != INTERFACE_VERSION:
        raise CoreUnavailableError(
            "the compiled frame core speaks interface "
            f"{found!r}, but this package needs {INTERFACE_VERSION}; reinstall bdo-toolkit"
        )
    version = getattr(module, "__version__", None)
    return (
        CoreInfo("rust", str(version) if version is not None else None, INTERFACE_VERSION, None),
        module,
    )


def _selection() -> tuple[CoreInfo, Optional[ModuleType]]:
    global _selected
    with _lock:
        if _selected is None:
            _selected = _select()
        return _selected


def core_info(*, require: Optional[CoreName] = None) -> CoreInfo:
    """Report the active core; with ``require``, fail unless it is that one."""

    if require not in (None, "rust", "python"):
        raise ValueError("require must be 'rust', 'python' or None")
    info, _ = _selection()
    if require is not None and info.name != require:
        raise CoreUnavailableError(
            f"the {require} core was required, but this process runs the {info.describe()}"
        )
    return info


def active_core_summary() -> tuple[str, str]:
    """The active core's name and one describing line, for diagnostics.

    Never raises: an installed but unusable core is reported as
    ``("unavailable", reason)`` so that a diagnosis can still be shown.
    """

    try:
        info = core_info()
    except CoreUnavailableError as exc:
        return "unavailable", f"unavailable: {exc}"
    return info.name, info.describe()


@dataclass(frozen=True)
class CaptureInfo:
    """The live capture selected for this process."""

    name: CaptureName
    # Why scapy's capture is active; None for the compiled capture.
    reason: Optional[str]

    def describe(self) -> str:
        if self.name == "rust":
            return "rust capture (Npcap read by the compiled core)"
        return f"python capture ({self.reason})"


_selected_capture: Optional[CaptureInfo] = None


def _select_capture() -> CaptureInfo:
    wanted = os.environ.get(CAPTURE_ENVIRONMENT_VARIABLE, "").strip().lower()
    if wanted not in ("", "python", "rust"):
        raise CoreUnavailableError(
            f"{CAPTURE_ENVIRONMENT_VARIABLE} must be 'python' or 'rust', got {wanted!r}"
        )
    if wanted == "python":
        return CaptureInfo("python", f"{CAPTURE_ENVIRONMENT_VARIABLE}=python")
    reason = None
    if core_info().name != "rust":
        reason = "the python core is active"
    elif os.name != "nt":
        reason = "the compiled capture reads Npcap, on Windows only"
    if reason is None:
        return CaptureInfo("rust", None)
    if wanted == "rust":
        raise CoreUnavailableError(f"{CAPTURE_ENVIRONMENT_VARIABLE}=rust, but {reason}")
    return CaptureInfo("python", reason)


def capture_info() -> CaptureInfo:
    """Report the live capture this process uses; chosen once."""

    global _selected_capture
    info = _selected_capture
    if info is None:
        # Selecting the core takes the lock itself.
        info = _select_capture()
        with _lock:
            if _selected_capture is None:
                _selected_capture = info
            info = _selected_capture
    return info


def active_capture_summary() -> tuple[str, str]:
    """The active capture's name and one describing line; never raises."""

    try:
        info = capture_info()
    except CoreUnavailableError as exc:
        return "unavailable", f"unavailable: {exc}"
    return info.name, info.describe()


def load_frame_core() -> ModuleType:
    """Return the compiled core module, or fail clearly when it is absent."""

    info, module = _selection()
    if module is None:
        raise CoreUnavailableError(
            f"the rust core was required, but this process runs the {info.describe()}"
        )
    return module
