"""The public front of the shared capture: features, handles and replay."""
from __future__ import annotations

import math
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from threading import Condition
from types import TracebackType
from typing import Any, Literal, Self, cast

from .._capture_hub import CaptureHub as _PrivateCaptureHub
from .._capture_hub import HubHealth
from .._capture_options import LiveCaptureOptions
from .._capture_runtime import CaptureEndpoint
from .._frame_sources import iter_capture_file
from .._hub import (
    CALLER_WAIT_SECONDS,
    BreakCause,
    FrameHub,
    ModuleInterrupted,
    ModuleReader,
    ModuleResumed,
    ModuleStatus,
    SharedModule,
)
from .._item_module import DEFAULT_ITEM_QUEUE_SIZE, SharedItemModule
from .._profile_runtime import validate_runtime_profile
from .._protocol import DEFAULT_SERVER_PORTS
from ..agris._module import DEFAULT_AGRIS_QUEUE_SIZE, AgrisModule
from ..agris._profile import profile_layout as _agris_layout
from ..agris.models import AgrisDiscoveryOptions
from ..diagnostics import DecoderDiagnostic
from ..filters import EventFilter
from ..origin_learning import CompanionObservation
from ..profiles import OpcodeProfile, ProfileError, load_opcode_profile
from ..raw._module import DEFAULT_RAW_EVENT_QUEUE_SIZE, RawModule
from ..xp._module import DEFAULT_XP_QUEUE_SIZE, XPModule
from ..xp._tracker import profile_layout as _xp_layout

type Feature = Literal["raw", "xp", "agris", "items"]
type HubState = Literal["capturing", "reopening", "stopped"]
type _Maker = Callable[[OpcodeProfile | None], SharedModule[Any]]

FEATURES: tuple[Feature, ...] = ("raw", "xp", "agris", "items")

_NO_PROFILE = "this feature needs an opcode profile; the hub has none"


def _checked_timeout(timeout: float | None) -> float | None:
    if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                                or not math.isfinite(timeout) or timeout < 0):
        raise ValueError("timeout must be finite and nonnegative")
    return timeout


def _loaded(profile: str | Path | OpcodeProfile | None) -> OpcodeProfile | None:
    """The profile as an object, checked as a whole; raises ``ProfileError``."""
    if profile is None:
        return None
    if not isinstance(profile, OpcodeProfile):
        if not isinstance(profile, (str, Path)):
            raise TypeError("profile must be a path, an OpcodeProfile or None")
        path = Path(profile)
        if not path.is_file():
            raise FileNotFoundError(f"Opcode profile does not exist: {path}")
        profile = load_opcode_profile(path)
    validate_runtime_profile(profile)
    return profile


def _checked_opcodes(opcodes: Iterable[int] | None) -> frozenset[int] | None:
    if opcodes is None:
        return None
    if isinstance(opcodes, (str, bytes)):
        raise TypeError("opcodes must be an iterable of integers")
    chosen = frozenset(opcodes)
    for opcode in chosen:
        if isinstance(opcode, bool) or not isinstance(opcode, int) or not 0 <= opcode <= 0xFFFF:
            raise ValueError(f"an opcode is an integer from 0 to 65535, got {opcode!r}")
    if not chosen:
        raise ValueError("opcodes must name at least one opcode; omit it for every message")
    return chosen


# What each feature builds from a profile -------------------------------------


def _raw_maker(opcodes: Iterable[int] | None, queue_size: int) -> tuple[_Maker, bool]:
    chosen = _checked_opcodes(opcodes)
    return (lambda profile: RawModule(queue_size=queue_size, opcodes=chosen)), False


def _xp_maker(queue_size: int) -> tuple[_Maker, bool]:
    def make(profile: OpcodeProfile | None) -> SharedModule[Any]:
        if profile is None:
            raise ProfileError(_NO_PROFILE)
        return XPModule(_xp_layout(profile), queue_size=queue_size)

    return make, True


def _agris_maker(profile: OpcodeProfile | None, expected_maximum_points: int,
                 discovery_options: AgrisDiscoveryOptions | None, queue_size: int) -> tuple[_Maker, bool]:
    # With a layout in the profile Agris decodes by it; without one it
    # discovers the balance message itself and does not read the profile.
    by_profile = profile is not None and profile.agris is not None

    def make(current: OpcodeProfile | None) -> SharedModule[Any]:
        layout = None
        if by_profile:
            if current is None:
                raise ProfileError(_NO_PROFILE)
            layout = _agris_layout(current)
        return AgrisModule(expected_maximum_points=expected_maximum_points, options=discovery_options,
                           layout=layout, queue_size=queue_size)

    return make, by_profile


def _items_maker(event_filter: EventFilter | None,
                 origin_observer: Callable[[CompanionObservation], object] | None,
                 on_diagnostic: Callable[[DecoderDiagnostic], object] | None,
                 queue_size: int) -> tuple[_Maker, bool]:
    def make(profile: OpcodeProfile | None) -> SharedModule[Any]:
        if profile is None:
            raise ProfileError(_NO_PROFILE)
        module = SharedItemModule(profile, event_filter=event_filter, origin_observer=origin_observer,
                                  on_diagnostic=on_diagnostic, queue_size=queue_size)
        if not module.opcodes():
            raise ProfileError("the profile has no item layout this request can use")
        return module

    return make, True


# Handles ---------------------------------------------------------------------


class FeatureHandle[R]:
    """One attached feature: its readings, break notices and status.

    Read it from one thread with ``poll`` or by iterating. Each item is a
    reading of the feature, a ``ModuleInterrupted`` or a ``ModuleResumed``.
    A handle attached with ``shared=True`` is read through the hub instead.
    ``close`` detaches the feature; the capture and the others go on.
    """

    def __init__(self, owner: CaptureHub, feature: Feature, make: _Maker, uses_profile: bool,
                 shared: bool) -> None:
        self.feature: Feature = feature
        self.shared = shared
        self._owner = owner
        self._make = make
        self._uses_profile = uses_profile
        self._module: SharedModule[R] | None = None
        self._reader: ModuleReader[R] | None = None
        # The status while no module is attached: waiting for a profile
        # that serves the feature, or closed.
        self._parked: ModuleStatus | None = None
        # A shared feature's failure has been delivered through the hub.
        self._failure_told = False
        # The break a waiting feature is in: cause, reason, last status,
        # and the connection its readings came from.
        self._break: tuple[BreakCause, str, Any, Any] = ("profile_changed", "", None, None)
        self._closed = False

    def __repr__(self) -> str:
        return f"<{self.feature} handle, {self.status.state}>"

    @property
    def status(self) -> ModuleStatus:
        """Whether the feature's data can be trusted now and, if not, why."""
        module, parked = self._module, self._parked
        if parked is not None or module is None:
            return parked or ModuleStatus("waiting")
        return module.status

    @property
    def closed(self) -> bool:
        """No more items will come: closed, failed, or the hub stopped, and read to the end."""
        reader = self._reader
        return reader is None or reader.closed

    def poll(self, timeout: float | None = None) -> R | ModuleInterrupted | ModuleResumed | None:
        """The next item; ``None`` after ``timeout`` or at the end.

        Raises the error that ended the feature or the capture, after the
        items that came before it.
        """
        if self.shared:
            raise RuntimeError(f"the {self.feature} handle is shared; read it with the hub's poll()")
        return self._take(_checked_timeout(timeout))

    def _take(self, timeout: float | None) -> R | ModuleInterrupted | ModuleResumed | None:
        reader = self._reader
        assert reader is not None
        return reader.poll(timeout)

    def __iter__(self) -> Iterator[R | ModuleInterrupted | ModuleResumed]:
        while True:
            item = self.poll()
            if item is not None:
                yield item
            elif self.closed:
                return

    def close(self) -> None:
        """Detach the feature. Items already queued can still be read."""
        self._owner._close(self)


class CaptureHub:
    """One live capture that several features read at once.

    Attach features with ``raw()``, ``xp()``, ``agris()`` and ``items()``,
    before ``start()`` or at any time while it runs, from any thread. A loss
    does not end the hub: each feature reports the break on its own handle
    and recovers. Single-use, like the other sessions.

    A capture that fails after it had started is opened again, after 1, 2,
    5, 10 and then every 30 seconds, until that works or the hub is stopped;
    every feature receives ``ModuleInterrupted`` with the cause
    ``capture_restarted``. ``reopen=False`` ends the hub with the error
    instead. A capture that cannot be opened at ``start()`` always raises.
    """

    def __init__(self, *, profile: str | Path | OpcodeProfile | None = None,
                 live_options: LiveCaptureOptions | None = None,
                 capture_seconds: float | None = None,
                 save_pcap: str | Path | None = None, reopen: bool = True) -> None:
        self._profile = _loaded(profile)
        self._hub = _PrivateCaptureHub(live_options=live_options, capture_seconds=capture_seconds,
                                       save_pcap=save_pcap, reopen=reopen)
        self._hub.on_end.append(self._ended)
        self._handles: list[FeatureHandle[Any]] = []
        # Shared handles in the order their items arrived, one entry per item.
        self._arrivals: deque[FeatureHandle[Any]] = deque()
        self._arrived = Condition()

    # Features -------------------------------------------------------------

    def raw(self, *, opcodes: Iterable[int] | None = None,
            queue_size: int = DEFAULT_RAW_EVENT_QUEUE_SIZE, shared: bool = False) -> FeatureHandle[Any]:
        """Every framed message, or only those with one of ``opcodes``."""
        return self._attach("raw", *_raw_maker(opcodes, queue_size), shared)

    def xp(self, *, queue_size: int = DEFAULT_XP_QUEUE_SIZE, shared: bool = False) -> FeatureHandle[Any]:
        """XP readings, by the profile's XP layout."""
        return self._attach("xp", *_xp_maker(queue_size), shared)

    def agris(self, *, expected_maximum_points: int,
              discovery_options: AgrisDiscoveryOptions | None = None,
              queue_size: int = DEFAULT_AGRIS_QUEUE_SIZE, shared: bool = False) -> FeatureHandle[Any]:
        """Agris balances: by the profile's layout when it has one, else by discovery."""
        return self._attach("agris", *_agris_maker(self._profile, expected_maximum_points,
                                                   discovery_options, queue_size), shared)

    def items(self, *, event_filter: EventFilter | None = None,
              origin_observer: Callable[[CompanionObservation], object] | None = None,
              on_diagnostic: Callable[[DecoderDiagnostic], object] | None = None,
              queue_size: int = DEFAULT_ITEM_QUEUE_SIZE, shared: bool = False) -> FeatureHandle[Any]:
        """Item events, by the profile's item layouts.

        The two callbacks run on the hub's decode thread.
        """
        return self._attach("items", *_items_maker(event_filter, origin_observer, on_diagnostic,
                                                   queue_size), shared)

    def _attach(self, feature: Feature, make: _Maker, uses_profile: bool, shared: bool) -> FeatureHandle[Any]:
        if not isinstance(shared, bool):
            raise TypeError("shared must be a boolean")
        if self._hub.on_decode_thread:
            # It could only take effect after the packet being decoded,
            # and nothing could tell the caller whether it worked.
            raise RuntimeError(
                "a feature cannot be attached from a callback on the hub's decode thread; "
                "attach it from another thread")
        handle: FeatureHandle[Any] = FeatureHandle(self, feature, make, uses_profile, shared)

        def attach() -> None:
            # Built here, on the profile of this moment: a profile change
            # cannot slip between the check and the attachment.
            module = make(self._profile)
            if shared:
                module.reader = ModuleReader(module.reader._limit, lambda: self._announce(handle))
            handle._module, handle._reader = module, module.reader
            self._hub._attach(module)
            self._handles.append(handle)

        self._hub.between_packets(attach)
        return handle

    def _close(self, handle: FeatureHandle[Any]) -> None:
        def close() -> None:
            if handle._closed:
                return
            handle._closed = True
            if handle in self._handles:
                self._handles.remove(handle)
            module, reader = handle._module, handle._reader
            if handle._parked is None and module is not None:
                self._hub.frames.remove(module)
                handle._parked = module.status
            if reader is not None:
                reader.close()
            self._wake()

        self._hub.between_packets(close)

    # The profile ----------------------------------------------------------

    def set_profile(self, profile: str | Path | OpcodeProfile) -> None:
        """Use another opcode profile from the next packet on.

        The capture stays open. Every feature that reads the profile starts
        again on the new one: its handle receives ``ModuleInterrupted`` with
        the cause ``profile_changed`` and, at its next reliable starting
        point, ``ModuleResumed``. Raw is not interrupted. A feature the new
        profile cannot serve waits, with the reason in its status, and
        resumes when a later profile serves it. Raises, and changes nothing,
        only when the profile itself is invalid. The ports stay as they are.
        """
        new = _loaded(profile)
        if new is None:
            raise TypeError("profile must be a path or an OpcodeProfile")

        def swap() -> None:
            self._profile = new
            if self._hub.ended:
                return
            for handle in list(self._handles):
                if handle._uses_profile:
                    self._restart(handle, new, "profile_changed", "the opcode profile was changed")

        self._hub.between_packets(swap)

    def _restart(self, handle: FeatureHandle[Any], profile: OpcodeProfile, cause: BreakCause,
                 reason: str) -> None:
        """Replace a feature's module behind its handle; nothing is carried over."""
        frames = self._hub.frames
        reader = handle._reader
        assert reader is not None
        if handle._parked is None:
            old = handle._module
            assert old is not None
            if old.status.state == "failed":
                return
            old.break_now(cause, reason)
            handle._break = old.broken
            old.hand_over()
            frames.remove(old)
        try:
            module = handle._make(profile)
        except ProfileError as exc:
            handle._parked = ModuleStatus("waiting", f"the profile cannot serve {handle.feature}: {exc}",
                                          None, handle._break[2])
            return
        module.adopt(reader, *handle._break, frames.observed_at)
        handle._module, handle._parked = module, None
        self._hub._attach(module)

    def _ended(self, error: BaseException | None) -> None:
        # The attached modules have been told; these have none to tell them.
        for handle in self._handles:
            if handle._reader is not None:
                handle._reader.close(error)
        self._wake()

    # One consumer for several features -------------------------------------

    def _announce(self, handle: FeatureHandle[Any]) -> None:
        with self._arrived:
            self._arrivals.append(handle)
            self._arrived.notify()

    def _wake(self) -> None:
        with self._arrived:
            self._arrived.notify_all()

    def poll(self, timeout: float | None = None) -> tuple[FeatureHandle[Any], Any] | None:
        """The next item of any feature attached with ``shared=True``.

        Returns ``(handle, item)`` in the order the items arrived, across
        features; ``None`` after ``timeout`` or when the hub has stopped and
        everything is read. One consumer. A feature that failed delivers
        one last ``ModuleInterrupted`` with the cause ``failed`` and the
        error as its reason, then nothing more, and the others go on; an
        error that ended the capture is raised here once everything before
        it is read.
        """
        deadline = None if _checked_timeout(timeout) is None else time.monotonic() + cast(float, timeout)
        while True:
            with self._arrived:
                while not self._arrivals:
                    if self.stopped:
                        self._hub.raise_if_failed()
                        return None
                    remaining = CALLER_WAIT_SECONDS if deadline is None else deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                    self._arrived.wait(min(remaining, CALLER_WAIT_SECONDS))
                handle = self._arrivals.popleft()
            reader = handle._reader
            assert reader is not None
            try:
                item = reader.poll(0)
            except Exception:
                # The reader ended with an error. If it is the feature's own,
                # say so once; the capture's error is raised at the end.
                status = handle.status
                if status.state != "failed" or handle._failure_told:
                    continue
                handle._failure_told = True
                return handle, ModuleInterrupted(handle.feature, "failed", status.reason or "",
                                                 self._hub.frames.observed_at, status.previous)
            if item is not None:
                return handle, item

    def __iter__(self) -> Iterator[tuple[FeatureHandle[Any], Any]]:
        while True:
            entry = self.poll()
            if entry is not None:
                yield entry
            elif self.stopped:
                return

    # Lifecycle ------------------------------------------------------------

    def start(self) -> None:
        """Open the capture. Raises what kept it from opening."""
        self._hub.start()

    def stop(self) -> None:
        """Stop the capture and end every handle after what it holds."""
        try:
            self._hub.stop()
        finally:
            self._wake()

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_value: BaseException | None,
                 traceback: TracebackType | None) -> None:
        self._hub.__exit__(exc_type, exc_value, traceback)
        self._wake()

    @property
    def profile(self) -> OpcodeProfile | None:
        return self._profile

    @property
    def running(self) -> bool:
        return self._hub.running

    @property
    def stopped(self) -> bool:
        return self._hub.stopped

    @property
    def state(self) -> HubState:
        """``capturing``, ``reopening`` after the capture was lost, or ``stopped``."""
        return self._hub.capture_state

    @property
    def capture_error(self) -> BaseException | None:
        """Why the capture is not open, while the hub is reopening it."""
        return self._hub.capture_error

    @property
    def error(self) -> BaseException | None:
        """What ended the hub, if an error did."""
        return self._hub.error

    @property
    def stop_reason(self) -> str | None:
        return self._hub.stop_reason

    @property
    def health(self) -> HubHealth:
        return self._hub.health

    @property
    def endpoint(self) -> CaptureEndpoint | None:
        """The adapter and filter in use, once the capture is open."""
        return self._hub.endpoint

    @property
    def handles(self) -> tuple[FeatureHandle[Any], ...]:
        """The features attached now."""
        return tuple(self._handles)


# Replay ------------------------------------------------------------------------


class _ReplayReader:
    """Takes a module's items into the one list a replay yields from."""

    closed = False

    def __init__(self, feature: Feature, items: deque[tuple[Feature, Any]],
                 errors: list[BaseException]) -> None:
        self._feature, self._items, self._errors = feature, items, errors

    def put(self, item: Any) -> bool:
        self._items.append((self._feature, item))
        return True

    notice = put

    def ready(self) -> bool:
        return True

    def close(self, error: BaseException | None = None) -> None:
        if error is not None and not self.closed:
            self._errors.append(error)
        self.closed = True


def replay(path: str | Path, *, profile: str | Path | OpcodeProfile | None = None,
           features: Iterable[Feature] | Mapping[Feature, Mapping[str, Any]] = FEATURES,
           ports: Iterable[int] = DEFAULT_SERVER_PORTS) -> Iterator[tuple[Feature, Any]]:
    """Read a capture file through the hub's features, on the caller's thread.

    Yields ``(feature, item)`` in the order of the stream, where an item is
    what that feature's handle would deliver: a reading or a break notice.
    ``features`` names the features, or maps each to the keyword arguments
    of its method on ``CaptureHub`` (``{"agris": {"expected_maximum_points":
    100000}}``). A feature that fails ends alone; its error is raised after
    the last item of the others. Replay runs on the capture's own times.
    """
    loaded = _loaded(profile)
    if isinstance(features, str):
        raise TypeError("features must be an iterable of feature names or a mapping")
    wanted: dict[Feature, Mapping[str, Any]] = (
        dict(features) if isinstance(features, Mapping) else {feature: {} for feature in features})
    items: deque[tuple[Feature, Any]] = deque()
    errors: list[BaseException] = []
    hub = FrameHub(ports, isolate=True)
    for feature, options in wanted.items():
        if feature not in FEATURES:
            raise ValueError(f"unknown feature {feature!r}; choose from {', '.join(FEATURES)}")
        options = dict(options)
        if options.pop("shared", False) not in (False, True):
            raise TypeError("shared must be a boolean")
        if feature == "raw":
            make, _ = _raw_maker(options.pop("opcodes", None),
                                 options.pop("queue_size", DEFAULT_RAW_EVENT_QUEUE_SIZE))
        elif feature == "xp":
            make, _ = _xp_maker(options.pop("queue_size", DEFAULT_XP_QUEUE_SIZE))
        elif feature == "agris":
            if "expected_maximum_points" not in options:
                raise TypeError("agris needs expected_maximum_points")
            make, _ = _agris_maker(loaded, options.pop("expected_maximum_points"),
                                   options.pop("discovery_options", None),
                                   options.pop("queue_size", DEFAULT_AGRIS_QUEUE_SIZE))
        else:
            make, _ = _items_maker(options.pop("event_filter", None), options.pop("origin_observer", None),
                                   options.pop("on_diagnostic", None),
                                   options.pop("queue_size", DEFAULT_ITEM_QUEUE_SIZE))
        if options:
            raise TypeError(f"{feature} takes no argument {sorted(options)[0]!r}")
        module = make(loaded)
        module.reader = cast(Any, _ReplayReader(feature, items, errors))
        hub.attach(module)
    return _replayed(Path(path), hub, items, errors)


def _replayed(path: Path, hub: FrameHub, items: deque[tuple[Feature, Any]],
              errors: list[BaseException]) -> Iterator[tuple[Feature, Any]]:
    for _ in iter_capture_file(path, hub):
        hub.tick()
        while items:
            yield items.popleft()
    while items:
        yield items.popleft()
    hub.close(None)
    if errors:
        raise errors[0]


__all__ = ["CaptureHub", "FEATURES", "Feature", "FeatureHandle", "HubState", "replay", "BreakCause"]
