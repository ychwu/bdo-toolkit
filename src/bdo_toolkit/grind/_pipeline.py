"""Grind on one private packet hub: item receipts, and XP and Agris when enabled."""
from collections.abc import Callable, Mapping

from .._hub import FrameHub, HubModule
from .._protocol import BDOFrame, FlowKey
from ..agris._module import AgrisStandaloneModule
from ..agris._profile import profile_layout as agris_layout
from ..agris.models import AgrisDetectionError
from ..capture import _ITEM_FLOW_IDLE_SECONDS, CaptureIntegrityError, _EventCollector
from ..filters import EventFilter
from ..profiles import OpcodeProfile, ProfileError
from ..xp._module import XPStandaloneModule
from ..xp._tracker import profile_layout as xp_layout
from ..xp.models import XPTrackingError
from .models import GrindEvent, GrindFeatureError, GrindStatus


class _LossGuard(HubModule):
    """Attached first, so that a gap ends the session before any reader hears of it."""

    name = "grind"

    def opcodes(self) -> frozenset[int]:
        return frozenset()

    def on_gap(self, flow: FlowKey, generation: int) -> None:
        raise CaptureIntegrityError("Grind capture has a TCP gap; all enabled readings are incomplete")


class _Feature(HubModule):
    """A strict reader whose own errors end that reader only.

    Loss is the guard's and the pipeline's; a reader hears of frames and of
    connections that end.
    """

    def __init__(self, name: str, reader: HubModule,
                 run: Callable[[Callable[[], None]], None]) -> None:
        self.name, self._reader, self._run = name, reader, run

    def opcodes(self) -> frozenset[int] | None:
        return self._reader.opcodes()

    def attached(self, hub: FrameHub, flows: Mapping[int, FlowKey]) -> None:
        self._reader.attached(hub, flows)

    def on_frame(self, frame: BDOFrame) -> None:
        self._run(lambda: self._reader.on_frame(frame))

    def on_flow_close(self, flow: FlowKey, generation: int, cause: str) -> None:
        self._run(lambda: self._reader.on_flow_close(flow, generation, cause))


class GrindPipeline:
    def __init__(self, *, profile: OpcodeProfile, track_xp: bool, track_agris: bool,
                 track_gathering: bool, expected_maximum_points: int | None, ports: tuple[int, ...],
                 publish: Callable[[GrindEvent], None], live: bool = True) -> None:
        if not isinstance(profile, OpcodeProfile):
            raise TypeError("profile must be a loaded OpcodeProfile")
        if type(track_xp) is not bool or type(track_agris) is not bool:
            raise TypeError("track_xp and track_agris must be booleans")
        if type(track_gathering) is not bool:
            raise TypeError("track_gathering must be a boolean")
        if track_agris and expected_maximum_points is None:
            raise ValueError("expected_maximum_points is required when track_agris=True")
        if not track_agris and expected_maximum_points is not None:
            raise ValueError("expected_maximum_points requires track_agris=True")
        self._publish = publish
        self._failed: set[str] = set()
        # No reader construction or discovery work for disabled features.
        self._xp = XPStandaloneModule(xp_layout(profile), publish) if track_xp else None
        self._agris = (AgrisStandaloneModule(expected_maximum_points=expected_maximum_points, options=None,
                                             on_balance=publish, layout=agris_layout(profile))
                       if track_agris and expected_maximum_points is not None else None)
        self.xp = self._xp.tracker if self._xp else None
        self.agris = self._agris.tracker if self._agris else None
        receipt_sources = {"Mob Drop"}
        if track_gathering:
            receipt_sources.add("Gathering")
        # A live hub also expires a gap at the capture time of a later packet,
        # so steady traffic cannot hide a loss.
        self._hub = FrameHub(ports, live=live, idle_seconds=_ITEM_FLOW_IDLE_SECONDS if live else None)
        self._hub.attach(_LossGuard())
        # Items hold a chunk's frames until it is complete; attached before
        # the readers so that their events keep their order across chunks.
        self.collector = _EventCollector(
            server_ports=ports, opcode_profile=profile,
            event_filter=EventFilter(event_types={"item_received"}, sources=receipt_sources),
            on_event=publish, _hub=self._hub,
        )
        if not any(spec.label == "INVENTORY_TRANSFER" and spec.source_context_offset is not None
                   for spec in self.collector.event_specs):
            raise ProfileError("GrindSession requires an inventory receipt layout with source context")
        if self._xp is not None:
            self._hub.attach(_Feature("xp", self._xp, self._xp_call))
        if self._agris is not None:
            self._hub.attach(_Feature("agris", self._agris, self._agris_call))
        self.engine = self.collector.engine
        self.core = self._hub.core

    def snapshot(self) -> GrindStatus:
        if self._agris is not None and "agris" not in self._failed:
            # With a profile only Agris frames reach its reader; the status
            # counts every frame, until the reader fails.
            self._agris._count()
        return GrindStatus("degraded" if self._failed else "ready",
                           self.xp.snapshot() if self.xp else None,
                           self.agris.snapshot() if self.agris else None)

    def _xp_call(self, action: Callable[[], None]) -> None:
        if "xp" not in self._failed:
            try:
                action()
            except XPTrackingError as exc:
                self._failed.add("xp")
                self._publish(GrindFeatureError("xp", str(exc)))

    def _agris_call(self, action: Callable[[], None]) -> None:
        if "agris" not in self._failed:
            try:
                action()
            except AgrisDetectionError as exc:
                self._failed.add("agris")
                self._publish(GrindFeatureError("agris", str(exc)))

    @property
    def server_ports(self) -> frozenset[int]:
        return self.engine.server_ports

    @property
    def tcp_gap_resets(self) -> int:
        return self.engine.tcp_gap_resets

    @property
    def evictions(self) -> int:
        return self.engine.flow_state_evictions

    def _check_loss(self) -> None:
        if self.evictions:
            raise CaptureIntegrityError("Grind capture flow limit reached; all enabled readings are incomplete")

    def feed(self, link_type: int, timestamp: float, data: bytes) -> None:
        """One captured packet, undissected."""
        self.engine.feed(link_type, timestamp, data)
        self._check_loss()

    @property
    def hub(self) -> FrameHub:
        return self._hub

    def after_packet(self) -> None:
        """What ``feed`` does after the hub, for a capture that feeds the
        hub itself."""
        self.collector.flush()
        self._check_loss()

    def process_tcp_segment(self, *, source_ip: str, source_port: int, destination_ip: str,
                            destination_port: int, sequence: int, payload: bytes, timestamp: float,
                            syn: bool = False, rst: bool = False, fin: bool = False) -> None:
        self.engine.process_tcp_segment(source_ip=source_ip, source_port=source_port,
            destination_ip=destination_ip, destination_port=destination_port, sequence=sequence,
            payload=payload, timestamp=timestamp, syn=syn, rst=rst, fin=fin)
        self._check_loss()

    def service_gaps(self, now: float) -> int:
        result = self.engine.service_gaps(now)
        self._check_loss()
        return result

    def finish(self) -> None:
        self.engine.finish()
        self._check_loss()
        self.collector.finalize()
