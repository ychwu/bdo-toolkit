"""Live capture read by the compiled core (private).

``RustPacketCapture`` is a capture object like ``LivePacketCapture``: start,
stop, running, its error, its counters. The difference is where the packets
go. A thread of the compiled core reads the capture driver and feeds the
frame core itself; nothing is handed to Python packet by packet, and scapy
is not imported. The owner asks the frame hub for finished records instead.

Passive by construction: the compiled side declares only the capture
library's functions for opening, filtering, reading, counting, listing
adapters and closing. See ``rust/src/driver.rs`` for the list.
"""

from __future__ import annotations

import math
from pathlib import Path
from threading import Lock
from typing import Any, Optional

from ._capture_options import PacketCaptureOptions
from ._capture_runtime import (
    DEFAULT_CAPTURE_BUFFER_BYTES,
    DEFAULT_STARTUP_TIMEOUT_SECONDS,
    CaptureEndpoint,
    CaptureStats,
    _attach_cleanup_owner,
    _is_windows,
)
from ._core import capture_info, load_frame_core

_STOP_TIMEOUT_SECONDS = 2.0
# What may wait for Python before the capture thread stops reading the
# driver. The kernel buffer then absorbs the burst, and what it cannot hold
# the driver counts as dropped: one loss path, the same as today's.
MAX_WAITING_RECORDS = 32768
MAX_WAITING_BYTES = 32 * 1024 * 1024
# An adapter chosen by the default route is looked up again after this long
# without a packet, and as often while it stays quiet.
QUIET_RECHECK_SECONDS = 30.0

# Tests hand in a scripted driver here; None reads Npcap.
_scripted_driver: Any = None


def rust_capture_selected() -> bool:
    """Whether live sessions on the frame hub use the compiled capture."""
    return _scripted_driver is not None or capture_info().name == "rust"


class CaptureDriverError(OSError):
    """The capture driver reported an error and the capture ended."""


class RustCaptureFile:
    """The capture file a compiled capture writes from its own thread.

    It holds the bytes, the driver's timestamps and the link type, in the
    form the Python capture saves. One file outlives a reopened capture.
    """

    def __init__(self, path: Path) -> None:
        self.file = load_frame_core().CaptureFile(path)

    @property
    def stopped_because(self) -> Optional[str]:
        """Why saving ended before the capture, if it did."""
        reason: Optional[str] = self.file.stopped_because
        return reason

    def close(self) -> None:
        self.file.close()


class RustPacketCapture:
    """Single-use owner of one passive capture thread in the compiled core."""

    def __init__(
        self,
        *,
        capture_options: PacketCaptureOptions,
        core: Any,
        capture_buffer_bytes: int = DEFAULT_CAPTURE_BUFFER_BYTES,
        require_capture_buffer: bool = False,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_SECONDS,
        save: Optional[RustCaptureFile] = None,
    ) -> None:
        if not isinstance(capture_options, PacketCaptureOptions):
            raise TypeError("capture_options must be a PacketCaptureOptions")
        if (
            isinstance(capture_buffer_bytes, bool)
            or not isinstance(capture_buffer_bytes, int)
            or capture_buffer_bytes <= 0
        ):
            raise ValueError("capture_buffer_bytes must be a positive integer")
        if not isinstance(require_capture_buffer, bool):
            raise ValueError("require_capture_buffer must be a boolean")
        if (
            isinstance(startup_timeout, bool)
            or not isinstance(startup_timeout, (int, float))
            or not math.isfinite(startup_timeout)
            or startup_timeout <= 0
        ):
            raise ValueError("startup_timeout must be finite and greater than zero")
        self._options = capture_options
        self._core = core
        self._buffer_bytes = capture_buffer_bytes
        self._require_buffer = require_capture_buffer
        self._startup_timeout = float(startup_timeout)
        self._driver = _scripted_driver
        self._save = save
        self._lock = Lock()
        self._state_lock = Lock()
        self._capture: Any = None
        self._start_attempted = False
        self._started = False
        self._stopped = False
        self._endpoint: Optional[CaptureEndpoint] = None
        self._stats = CaptureStats()
        self._error: Optional[BaseException] = None
        self._buffer_error: Optional[BaseException] = None
        self._cleanup_incomplete = False
        self._cleanup_error: Optional[BaseException] = None

    @property
    def endpoint(self) -> Optional[CaptureEndpoint]:
        return self._endpoint

    @property
    def stats(self) -> CaptureStats:
        return self._stats

    @property
    def packets(self) -> int:
        """Packets read from the driver that passed the filter."""
        capture = self._capture
        return int(capture.packets) if capture is not None else 0

    def _read_stats(self) -> CaptureStats:
        raw = self._capture.stats()
        received, dropped, interface_dropped = raw if raw is not None else (None, None, None)
        return CaptureStats(received=received, dropped=dropped, interface_dropped=interface_dropped,
                            capture_buffer_bytes=self._stats.capture_buffer_bytes)

    def snapshot_stats(self) -> CaptureStats:
        """The counters as the capture thread last read them from the driver."""
        with self._lock:
            if not self._started:
                raise RuntimeError("live packet capture was not started")
            if self._stopped:
                return self._stats
            return self._read_stats()

    @property
    def buffer_error(self) -> Optional[BaseException]:
        return self._buffer_error

    @property
    def error(self) -> Optional[BaseException]:
        with self._state_lock:
            if self._error is None and self._capture is not None:
                text = self._capture.error
                if text is not None:
                    self._error = CaptureDriverError(text)
            return self._error

    @property
    def cleanup_incomplete(self) -> bool:
        return self._cleanup_incomplete

    @property
    def cleanup_error(self) -> Optional[BaseException]:
        return self._cleanup_error

    @property
    def running(self) -> bool:
        capture = self._capture
        return self._started and not self._stopped and capture is not None and bool(capture.running)

    @property
    def stopped(self) -> bool:
        return self._stopped

    def _record_error(self, error: BaseException) -> None:
        with self._state_lock:
            if self._error is None:
                self._error = error

    def raise_if_failed(self) -> None:
        error = self.error
        if error is not None:
            raise error

    def start(self) -> None:
        """Open the adapter on the capture thread and wait until it reads."""
        with self._lock:
            if self._start_attempted:
                raise RuntimeError("live packet capture is single-use")
            self._start_attempted = True
            options = self._options
            capture = load_frame_core().LiveCapture(
                self._core,
                ports=options.ports,
                interface=options.interface,
                local_ip=options.local_ip,
                auto_local_ip=options.auto_local_ip,
                use_bpf=options.use_bpf,
                # The kernel buffer to enlarge exists with Npcap only.
                buffer_bytes=self._buffer_bytes if _is_windows() or self._driver is not None else None,
                require_buffer=self._require_buffer,
                max_records=MAX_WAITING_RECORDS,
                max_bytes=MAX_WAITING_BYTES,
                driver=self._driver,
                save=self._save.file if self._save is not None else None,
                recheck_seconds=QUIET_RECHECK_SECONDS,
            )
            self._capture = capture
            try:
                interface, local_ip, bpf_filter, buffer_bytes, buffer_error, _ = capture.start(
                    self._startup_timeout)
            except BaseException as exc:
                self._record_error(exc)
                # The thread closes what it opened; wait for it, bounded.
                if not capture.stop(_STOP_TIMEOUT_SECONDS):
                    self._cleanup_incomplete = True
                    _attach_cleanup_owner(exc, self, context="live packet capture startup")
                else:
                    self._capture = None
                raise
            self._endpoint = CaptureEndpoint(interface=interface, local_ip=local_ip, bpf_filter=bpf_filter)
            if buffer_error is not None:
                self._buffer_error = RuntimeError(buffer_error)
            self._stats = CaptureStats(capture_buffer_bytes=buffer_bytes)
            self._started = True

    def stop(self) -> CaptureStats:
        """End the capture thread, which closes the adapter; bounded."""
        with self._lock:
            if not self._started and not self._cleanup_incomplete:
                raise RuntimeError("live packet capture was not started")
            if self._stopped:
                return self._stats
            capture = self._capture
            finished = bool(capture.stop(_STOP_TIMEOUT_SECONDS))
            if self._started:
                final = self._read_stats()
                if final.received is not None:
                    self._stats = final
            self._cleanup_incomplete = not finished
            self._stopped = finished
            if not finished:
                error = RuntimeError(
                    "live packet capture cleanup is incomplete: the capture thread is still "
                    f"reading after the {_STOP_TIMEOUT_SECONDS:g}-second deadline")
                self._cleanup_error = error
                self._record_error(error)
                raise error
            self._cleanup_error = None
            return self._stats
