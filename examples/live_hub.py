"""Read XP and item events from one shared capture, and handle its breaks."""
import argparse
from pathlib import Path

from bdo_toolkit import BDOEvent, EventFilter, LiveCaptureOptions, hub
from bdo_toolkit.xp import XPReading


def describe(feature: str, item: object) -> str:
    """One line for a reading or a break notice."""
    if isinstance(item, hub.ModuleInterrupted):
        # Nothing is carried across a break: a total from before it is over.
        return f"[{feature}] interrupted ({item.cause}): {item.reason}"
    if isinstance(item, hub.ModuleResumed):
        changed = ", on a new connection" if item.connection_changed else ""
        return f"[{feature}] resumed{changed}; readings start again from here"
    if isinstance(item, XPReading):
        change = "baseline" if item.delta_xp is None else f"{item.delta_xp:+,}"
        return f"[xp] Lv {item.level} {item.percentage:.3f}% | change {change} | net {item.net_xp:+,}"
    if isinstance(item, BDOEvent):
        return f"[items] {item.event_type} item {item.item_id} x{item.quantity}"
    return f"[{feature}] {item!r}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--interface")
    parser.add_argument("--local-ip")
    parser.add_argument("--seconds", type=float)
    parser.add_argument("--replay", type=Path, help="read this capture file instead of the network")
    args = parser.parse_args()

    receipts = EventFilter(event_types={"item_received"})
    if args.replay is not None:
        # The same features on a saved capture, for trying a consumer without the game.
        for feature, item in hub.replay(args.replay, profile=args.profile,
                                        features={"xp": {}, "items": {"event_filter": receipts}}):
            print(describe(feature, item))
        return

    shared = hub.CaptureHub(profile=args.profile, capture_seconds=args.seconds,
                            live_options=LiveCaptureOptions(interface=args.interface, local_ip=args.local_ip))
    # shared=True: both features are read below through the hub, by one loop,
    # in the order their items arrived. Each keeps its own queue.
    shared.xp(shared=True)
    shared.items(event_filter=receipts, shared=True)
    with shared:
        print("CAPTURE READY. Ctrl+C stops.")
        try:
            for handle, item in shared:
                print(describe(handle.feature, item))
        except KeyboardInterrupt:
            pass
    for handle in shared.handles:
        print(f"{handle.feature} status:", handle.status.state, handle.status.reason or "")
    print("Capture health:", shared.health.to_dict())


if __name__ == "__main__":
    main()
