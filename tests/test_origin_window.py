"""Deposit origin on generated traffic: what is visible when, and for how long.

Each scenario is a short connection built from one storage layout, its
inventory decrement and messages that share a storage message's token. The
expected rows were recorded from the code as it stood before the search
read each message once and before the item module stopped asking for every
message; they pin that neither changed a label, an order or the evidence.
"""

import json

import pytest

from bdo_toolkit.capture import _EventCollector

SERVER = ("10.0.0.1", 8889)
CLIENTS = (("10.0.0.2", 50000), ("10.0.0.3", 50001))
STORAGE, DECREMENT = 0x126D, 0x11AD


PROFILE = {
    "version": 1, "profile_active": True,
    "specs": {
        "SOURCE_STACK_DECREMENT": [{
            "event": "SOURCE_STACK_DECREMENT", "opcode": f"0x{DECREMENT:04X}", "length": 47,
            "quantity_removed_offset": 27}],
        "STORAGE_ITEM_DELTA": [{
            "event": "STORAGE_ITEM_DELTA", "opcode": f"0x{STORAGE:04X}", "length": 257,
            "item_id_offset": 36, "quantity_added_offset": 40, "destination_instance_offset": 71,
            "context_offset": 27, "record_count_offset": 16}],
    },
}


@pytest.fixture(scope="module")
def profile(tmp_path_factory):
    path = tmp_path_factory.mktemp("origin-window") / "opcodes.local"
    path.write_text(json.dumps(PROFILE), encoding="utf-8")
    return path


def token(number):
    """Eight bytes that share no run of bytes with another number's."""
    import hashlib

    return hashlib.sha256(b"origin token %d" % number).digest()[:8]


def storage(item_id, quantity=1, number=0, records=1):
    stride = 222
    message = bytearray(257 + (records - 1) * stride)
    message[0:2] = len(message).to_bytes(2, "little")
    message[3:5] = STORAGE.to_bytes(2, "little")
    message[6] = 3
    message[7:15] = token(number)
    message[16:18] = records.to_bytes(2, "little")
    message[27:31] = (0x0020).to_bytes(4, "little")
    for index in range(records):
        at = 36 + index * stride
        message[at:at + 4] = (item_id + index).to_bytes(4, "little")
        message[at + 4:at + 8] = quantity.to_bytes(4, "little")
        message[at + 12:at + 20] = b"\xff" * 8
        message[at + 35:at + 43] = bytes([index + 1]) * 8
    return bytes(message)


def decrement(quantity):
    message = bytearray(47)
    message[0:2] = len(message).to_bytes(2, "little")
    message[3:5] = DECREMENT.to_bytes(2, "little")
    message[27:31] = quantity.to_bytes(4, "little")
    return bytes(message)


def companion(opcode, number=0, length=64):
    message = bytearray(length)
    message[0:2] = length.to_bytes(2, "little")
    message[3:5] = opcode.to_bytes(2, "little")
    message[5:13] = token(number)
    return bytes(message)


def first(number=0):
    return companion(0x1A51, number)


def second(number=0):
    return companion(0x1552, number, 30)


def third(number=0):
    return companion(0x1773, number, 44)


def filler(count=1, opcode=0x7777):
    message = bytearray(40)
    message[0:2] = (40).to_bytes(2, "little")
    message[3:5] = opcode.to_bytes(2, "little")
    return bytes(message) * count


def play(profile, steps, *, default_filter=False):
    """Run steps through a replay collector.

    A step is ``(payload, timestamp)`` on the first connection,
    ``(payload, timestamp, connection)``, ``("lose", size)`` for bytes that
    never arrive, or ``("reconnect", timestamp)``.
    """
    from bdo_toolkit import EventFilter

    seen = []
    collector = _EventCollector(
        server_ports=(8889,), opcode_profile=profile, origin_observer=seen.append,
        event_filter=EventFilter.activity() if default_filter else None)
    engine = collector.engine
    position = {}

    def address(connection):
        client = CLIENTS[connection]
        return dict(source_ip=SERVER[0], source_port=SERVER[1],
                    destination_ip=client[0], destination_port=client[1])

    def open_connection(connection, timestamp, start):
        position[connection] = start
        engine.process_tcp_segment(**address(connection), sequence=start - 1, payload=b"",
                                   timestamp=timestamp, syn=True)

    events = []
    for step in steps:
        if step[0] == "lose":
            position[0] += step[1]
            continue
        if step[0] == "reconnect":
            open_connection(0, step[1], 700_000)
            continue
        payload, timestamp = step[0], step[1]
        connection = step[2] if len(step) > 2 else 0
        if connection not in position:
            open_connection(connection, timestamp, 1000 * (connection + 1))
        engine.process_tcp_segment(**address(connection), sequence=position[connection],
                                   payload=payload, timestamp=timestamp)
        position[connection] += len(payload)
        events.extend(collector.drain_events())
    engine.finish()
    collector.finalize()
    events.extend(collector.drain_events())
    rows = []
    for event in events:
        evidence = (event.extra or {}).get("deposit_origin_evidence") or {}
        chain = evidence.get("companion_chain") or {}
        rows.append((event.item_id, event.quantity, event.event_type, event.source,
                     chain.get("confirmation"), tuple(chain.get("companion_opcodes", ())),
                     bool(evidence.get("matching_decrement"))))
    return rows, [(one.stream_sequence, one.companion_opcodes) for one in seen]


T = 1000.0


def burst(order):
    deposits = [(storage(7000 + n, n + 1, n), first(n), second(n)) for n in range(12)]
    if order == "each":
        stream = b"".join(b"".join(parts) for parts in deposits)
    elif order == "storage first":
        stream = b"".join(parts[0] for parts in deposits) + b"".join(
            parts[1] + parts[2] for parts in deposits)
    else:
        stream, late = b"", b""
        for n, parts in enumerate(deposits):
            stream += parts[0] + (late if n % 3 == 2 else b"") + filler(n % 2)
            late = (b"" if n % 3 == 2 else late) + parts[1] + parts[2]
        stream += late
    return [(filler(3), T)] + [(stream[at:at + 1460], T + 0.01 + at / 1e6)
                               for at in range(0, len(stream), 1460)] + [(filler(40), T + 1.5)]


def manual_run():
    steps = [(filler(3), T)]
    at = T
    for n, quantity in enumerate((1, 2, 7, 40, 250, 9999)):
        at += 0.1
        steps.append((decrement(quantity) + filler(n % 3) + storage(7100 + n, quantity, n), at))
        if n % 2:
            steps.append((storage(7200 + n, 5, 20 + n) + first(20 + n) + second(20 + n), at + 0.01))
    steps.append((decrement(3) + storage(7300, 3, 30, records=2), at + 0.2))
    steps.append((filler(40), at + 0.3))
    return steps


SCENARIOS = {
    # One token in three later messages: the label depends on how much is
    # visible when the search runs.
    "three companions, visible together":
        lambda: [(filler(3), T), (storage(7001) + first() + second() + third(), T + 0.1)],
    "three companions, third in a later segment":
        lambda: [(filler(3), T), (storage(7001) + first() + second(), T + 0.1), (third(), T + 0.2)],
    "three companions, only the first with the storage message":
        lambda: [(filler(3), T), (storage(7001) + first(), T + 0.1), (second() + third(), T + 0.2)],
    "three companions, each in its own segment":
        lambda: [(filler(3), T), (storage(7001), T + 0.1), (first(), T + 0.2), (second(), T + 0.3),
                 (third(), T + 0.4), (filler(40), T + 0.5)],
    "three companions with a decrement, visible together":
        lambda: [(filler(3), T), (decrement(1) + storage(7001) + first() + second() + third(), T + 0.1)],
    "three companions with a decrement, third in a later segment":
        lambda: [(filler(3), T), (decrement(1) + storage(7001) + first() + second(), T + 0.1),
                 (third(), T + 0.2)],
    "two families, the second repeated by a later deposit":
        lambda: [(filler(3), T), (storage(7001) + first() + second() + third(), T + 0.1),
                 (storage(7002, 1, 1) + first(1) + third(1), T + 0.2), (filler(40), T + 0.3)],
    "twelve worker deposits, each followed by its companions": lambda: burst("each"),
    "twelve worker deposits, storage messages first": lambda: burst("storage first"),
    "twelve worker deposits, companions late and mixed": lambda: burst("mixed"),
    "manual deposits of several stack sizes between worker deposits": manual_run,
    "manual deposit alone":
        lambda: [(filler(3), T), (decrement(40) + storage(7001, 40), T + 0.1)],
    "decrement three messages before the storage message":
        lambda: [(filler(3), T), (decrement(40) + filler(3) + storage(7001, 40), T + 0.1)],
    "two storage messages contest one token":
        lambda: [(filler(3), T), (storage(7001) + storage(7002) + first() + second(), T + 0.1),
                 (filler(40), T + 0.2)],
    "a later storage message repeats an accepted token":
        lambda: [(filler(3), T), (storage(7001) + filler() + first() + second(), T + 0.1),
                 (storage(7002) + filler(40), T + 0.2)],
    "companions at the edge of the window":
        lambda: [(filler(3), T), (storage(7001) + filler(30) + first() + second() + filler(5), T + 0.1)],
    "second companion one message past the window":
        lambda: [(filler(3), T), (storage(7001) + filler(31) + first() + second() + filler(5), T + 0.1)],
    "window closes by count before the second companion":
        lambda: [(filler(3), T), (storage(7001) + first(), T + 0.1), (filler(32), T + 0.2),
                 (second(), T + 0.3)],
    "window closes by time on the same connection":
        lambda: [(filler(3), T), (storage(7001) + first(), T + 0.1), (second(), T + 2.2)],
    "second companion just inside two seconds":
        lambda: [(filler(3), T), (storage(7001) + first(), T + 0.1), (second(), T + 2.05)],
    "window closes by time on another connection":
        lambda: [(filler(3), T), (storage(7001) + first(), T + 0.1), (filler(2), T + 2.5, 1),
                 (second(), T + 2.6), (filler(3), T + 2.7)],
    "another connection inside two seconds does not close it":
        lambda: [(filler(3), T), (storage(7001) + first(), T + 0.1), (filler(2), T + 1.5, 1),
                 (second(), T + 1.6), (filler(3), T + 1.7)],
    "window closes by time with no further traffic":
        lambda: [(filler(3), T), (storage(7001) + first(), T + 0.1)],
    "bytes lost inside the window":
        lambda: [(filler(3), T), (storage(7001) + first(), T + 0.1), ("lose", 900),
                 (second() + filler(12), T + 0.2), (filler(3), T + 3.0)],
    "reconnect inside the window":
        lambda: [(filler(3), T), (storage(7001) + first(), T + 0.1), ("reconnect", T + 0.2),
                 (second() + filler(3), T + 0.3)],
    "decrement, then bytes lost before the storage message":
        lambda: [(filler(3), T), (decrement(40), T + 0.1), ("lose", 900),
                 (filler(6) + storage(7001, 40) + filler(12), T + 0.2), (filler(3), T + 3.0)],
    "deposits on two connections at once":
        lambda: [(filler(3), T), (filler(3), T, 1), (storage(7001), T + 0.1),
                 (storage(7002, 1, 1), T + 0.1, 1), (first(1) + second(1), T + 0.2, 1),
                 (first() + second(), T + 0.2), (filler(3), T + 0.3)],
}

# RECORDED
EXPECTED = {'three companions, visible together': {'events': [(7001, 1, 'storage_record', None, None, (), False)],
                                        'observations': [(1120, (6737, 5458)),
                                                         (1120, (6737, 6003)),
                                                         (1120, (5458, 6003))]},
 'three companions, third in a later segment': {'events': [(7001,
                                                            1,
                                                            'storage_delta',
                                                            'Worker Production',
                                                            'adjacent-structural-chain',
                                                            ('0x1A51', '0x1552'),
                                                            False)],
                                                'observations': [(1120, (6737, 5458))]},
 'three companions, only the first with the storage message': {'events': [(7001,
                                                                           1,
                                                                           'storage_record',
                                                                           None,
                                                                           None,
                                                                           (),
                                                                           False)],
                                                               'observations': [(1120, (6737, 5458)),
                                                                                (1120, (6737, 6003)),
                                                                                (1120, (5458, 6003))]},
 'three companions, each in its own segment': {'events': [(7001,
                                                           1,
                                                           'storage_delta',
                                                           'Worker Production',
                                                           'adjacent-structural-chain',
                                                           ('0x1A51', '0x1552'),
                                                           False)],
                                               'observations': [(1120, (6737, 5458))]},
 'three companions with a decrement, visible together': {'events': [(7001,
                                                                     1,
                                                                     'storage_delta',
                                                                     'Player Inventory',
                                                                     None,
                                                                     (),
                                                                     True)],
                                                         'observations': [(1167, (6737, 5458)),
                                                                          (1167, (6737, 6003)),
                                                                          (1167, (5458, 6003))]},
 'three companions with a decrement, third in a later segment': {'events': [(7001,
                                                                             1,
                                                                             'storage_delta',
                                                                             'Worker Production',
                                                                             'adjacent-structural-chain',
                                                                             ('0x1A51', '0x1552'),
                                                                             True)],
                                                                 'observations': [(1167, (6737, 5458))]},
 'two families, the second repeated by a later deposit': {'events': [(7001,
                                                                      1,
                                                                      'storage_delta',
                                                                      'Worker Production',
                                                                      'repeated-structural-chain',
                                                                      ('0x1A51', '0x1773'),
                                                                      False),
                                                                     (7002,
                                                                      1,
                                                                      'storage_delta',
                                                                      'Worker Production',
                                                                      'repeated-structural-chain',
                                                                      ('0x1A51', '0x1773'),
                                                                      False)],
                                                          'observations': [(1120, (6737, 5458)),
                                                                           (1120, (6737, 6003)),
                                                                           (1120, (5458, 6003)),
                                                                           (1515, (6737, 6003))]},
 'twelve worker deposits, each followed by its companions': {'events': [(7000,
                                                                         1,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7001,
                                                                         2,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7002,
                                                                         3,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7003,
                                                                         4,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7004,
                                                                         5,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7005,
                                                                         6,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7006,
                                                                         7,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7007,
                                                                         8,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7008,
                                                                         9,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7009,
                                                                         10,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7010,
                                                                         11,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False),
                                                                        (7011,
                                                                         12,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False)],
                                                             'observations': [(1120, (6737, 5458)),
                                                                              (1471, (6737, 5458)),
                                                                              (1822, (6737, 5458)),
                                                                              (2173, (6737, 5458)),
                                                                              (2524, (6737, 5458)),
                                                                              (2875, (6737, 5458)),
                                                                              (3226, (6737, 5458)),
                                                                              (3577, (6737, 5458)),
                                                                              (3928, (6737, 5458)),
                                                                              (4279, (6737, 5458)),
                                                                              (4630, (6737, 5458)),
                                                                              (4981, (6737, 5458))]},
 'twelve worker deposits, storage messages first': {'events': [(7000,
                                                                1,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7001,
                                                                2,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7002,
                                                                3,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7003,
                                                                4,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7004,
                                                                5,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7005,
                                                                6,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7006,
                                                                7,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7007,
                                                                8,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7008,
                                                                9,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7009,
                                                                10,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7010,
                                                                11,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False),
                                                               (7011,
                                                                12,
                                                                'storage_delta',
                                                                'Worker Production',
                                                                'unambiguous-bounded-window',
                                                                ('0x1A51', '0x1552'),
                                                                False)],
                                                    'observations': [(1120, (6737, 5458)),
                                                                     (1377, (6737, 5458)),
                                                                     (1634, (6737, 5458)),
                                                                     (1891, (6737, 5458)),
                                                                     (2148, (6737, 5458)),
                                                                     (2405, (6737, 5458)),
                                                                     (2662, (6737, 5458)),
                                                                     (2919, (6737, 5458)),
                                                                     (3176, (6737, 5458)),
                                                                     (3433, (6737, 5458)),
                                                                     (3690, (6737, 5458)),
                                                                     (3947, (6737, 5458))]},
 'twelve worker deposits, companions late and mixed': {'events': [(7000,
                                                                   1,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7001,
                                                                   2,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7002,
                                                                   3,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7003,
                                                                   4,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7004,
                                                                   5,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7005,
                                                                   6,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7006,
                                                                   7,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7007,
                                                                   8,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7008,
                                                                   9,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7009,
                                                                   10,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7010,
                                                                   11,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7011,
                                                                   12,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'repeated-structural-chain',
                                                                   ('0x1A51', '0x1552'),
                                                                   False)],
                                                       'observations': [(1120, (6737, 5458)),
                                                                        (1377, (6737, 5458)),
                                                                        (1674, (6737, 5458)),
                                                                        (2119, (6737, 5458)),
                                                                        (2416, (6737, 5458)),
                                                                        (2673, (6737, 5458)),
                                                                        (3252, (6737, 5458)),
                                                                        (3509, (6737, 5458)),
                                                                        (3806, (6737, 5458)),
                                                                        (4345, (6737, 5458)),
                                                                        (4642, (6737, 5458)),
                                                                        (4899, (6737, 5458))]},
 'manual deposits of several stack sizes between worker deposits': {'events': [(7201,
                                                                                5,
                                                                                'storage_delta',
                                                                                'Worker Production',
                                                                                'adjacent-structural-chain',
                                                                                ('0x1A51', '0x1552'),
                                                                                False),
                                                                               (7203,
                                                                                5,
                                                                                'storage_delta',
                                                                                'Worker Production',
                                                                                'adjacent-structural-chain',
                                                                                ('0x1A51', '0x1552'),
                                                                                False),
                                                                               (7205,
                                                                                5,
                                                                                'storage_delta',
                                                                                'Worker Production',
                                                                                'adjacent-structural-chain',
                                                                                ('0x1A51', '0x1552'),
                                                                                False),
                                                                               (7100,
                                                                                1,
                                                                                'storage_delta',
                                                                                'Player Inventory',
                                                                                None,
                                                                                (),
                                                                                True),
                                                                               (7101,
                                                                                2,
                                                                                'storage_delta',
                                                                                'Player Inventory',
                                                                                None,
                                                                                (),
                                                                                True),
                                                                               (7102,
                                                                                7,
                                                                                'storage_record',
                                                                                None,
                                                                                None,
                                                                                (),
                                                                                False),
                                                                               (7103,
                                                                                40,
                                                                                'storage_delta',
                                                                                'Player Inventory',
                                                                                None,
                                                                                (),
                                                                                True),
                                                                               (7104,
                                                                                250,
                                                                                'storage_delta',
                                                                                'Player Inventory',
                                                                                None,
                                                                                (),
                                                                                True),
                                                                               (7105,
                                                                                9999,
                                                                                'storage_record',
                                                                                None,
                                                                                None,
                                                                                (),
                                                                                False),
                                                                               (7300,
                                                                                3,
                                                                                'storage_record',
                                                                                None,
                                                                                None,
                                                                                (),
                                                                                False),
                                                                               (7301,
                                                                                3,
                                                                                'storage_record',
                                                                                None,
                                                                                None,
                                                                                (),
                                                                                False)],
                                                                    'observations': [(1768, (6737, 5458)),
                                                                                     (2807, (6737, 5458)),
                                                                                     (3886, (6737, 5458))]},
 'manual deposit alone': {'events': [(7001, 40, 'storage_delta', 'Player Inventory', None, (), True)],
                          'observations': []},
 'decrement three messages before the storage message': {'events': [(7001,
                                                                     40,
                                                                     'storage_record',
                                                                     None,
                                                                     None,
                                                                     (),
                                                                     False)],
                                                         'observations': []},
 'two storage messages contest one token': {'events': [(7001, 1, 'storage_record', None, None, (), False),
                                                       (7002, 1, 'storage_record', None, None, (), False)],
                                            'observations': []},
 'a later storage message repeats an accepted token': {'events': [(7001,
                                                                   1,
                                                                   'storage_delta',
                                                                   'Worker Production',
                                                                   'unambiguous-bounded-window',
                                                                   ('0x1A51', '0x1552'),
                                                                   False),
                                                                  (7002,
                                                                   1,
                                                                   'storage_record',
                                                                   None,
                                                                   None,
                                                                   (),
                                                                   False)],
                                                       'observations': [(1120, (6737, 5458))]},
 'companions at the edge of the window': {'events': [(7001,
                                                      1,
                                                      'storage_delta',
                                                      'Worker Production',
                                                      'unambiguous-bounded-window',
                                                      ('0x1A51', '0x1552'),
                                                      False)],
                                          'observations': [(1120, (6737, 5458))]},
 'second companion one message past the window': {'events': [(7001,
                                                              1,
                                                              'storage_record',
                                                              None,
                                                              None,
                                                              (),
                                                              False)],
                                                  'observations': []},
 'window closes by count before the second companion': {'events': [(7001,
                                                                    1,
                                                                    'storage_record',
                                                                    None,
                                                                    None,
                                                                    (),
                                                                    False)],
                                                        'observations': []},
 'window closes by time on the same connection': {'events': [(7001,
                                                              1,
                                                              'storage_record',
                                                              None,
                                                              None,
                                                              (),
                                                              False)],
                                                  'observations': []},
 'second companion just inside two seconds': {'events': [(7001,
                                                          1,
                                                          'storage_delta',
                                                          'Worker Production',
                                                          'adjacent-structural-chain',
                                                          ('0x1A51', '0x1552'),
                                                          False)],
                                              'observations': [(1120, (6737, 5458))]},
 'window closes by time on another connection': {'events': [(7001,
                                                             1,
                                                             'storage_record',
                                                             None,
                                                             None,
                                                             (),
                                                             False)],
                                                 'observations': []},
 'another connection inside two seconds does not close it': {'events': [(7001,
                                                                         1,
                                                                         'storage_delta',
                                                                         'Worker Production',
                                                                         'adjacent-structural-chain',
                                                                         ('0x1A51', '0x1552'),
                                                                         False)],
                                                             'observations': [(1120, (6737, 5458))]},
 'window closes by time with no further traffic': {'events': [(7001,
                                                               1,
                                                               'storage_record',
                                                               None,
                                                               None,
                                                               (),
                                                               False)],
                                                   'observations': []},
 'bytes lost inside the window': {'events': [(7001, 1, 'storage_record', None, None, (), False)],
                                  'observations': []},
 'reconnect inside the window': {'events': [(7001, 1, 'storage_record', None, None, (), False)],
                                 'observations': []},
 'decrement, then bytes lost before the storage message': {'events': [(7001,
                                                                       40,
                                                                       'storage_record',
                                                                       None,
                                                                       None,
                                                                       (),
                                                                       False)],
                                                           'observations': []},
 'deposits on two connections at once': {'events': [(7002,
                                                     1,
                                                     'storage_delta',
                                                     'Worker Production',
                                                     'adjacent-structural-chain',
                                                     ('0x1A51', '0x1552'),
                                                     False),
                                                    (7001,
                                                     1,
                                                     'storage_delta',
                                                     'Worker Production',
                                                     'adjacent-structural-chain',
                                                     ('0x1A51', '0x1552'),
                                                     False)],
                                         'observations': [(2120, (6737, 5458)), (1120, (6737, 5458))]}}
# END RECORDED


@pytest.mark.parametrize("name", SCENARIOS)
def test_generated_origin_scenario(name, profile):
    assert name in EXPECTED, "record this scenario from the reference code"
    rows, observations = play(profile, SCENARIOS[name]())
    assert {"events": rows, "observations": observations} == EXPECTED[name]


@pytest.mark.parametrize("name", SCENARIOS)
def test_the_live_default_filter_sees_the_same_labels(name, profile):
    everything, observations = play(profile, SCENARIOS[name]())
    filtered, filtered_observations = play(profile, SCENARIOS[name](), default_filter=True)
    assert filtered_observations == observations
    assert filtered == [row for row in everything if row[2] == "storage_delta"]


def test_the_scenarios_cover_every_label():
    sources = {row[3] for outcome in EXPECTED.values() for row in outcome["events"]}
    reasons = {row[4] for outcome in EXPECTED.values() for row in outcome["events"]}
    assert sources == {"Worker Production", "Player Inventory", None}
    assert {"adjacent-structural-chain", "unambiguous-bounded-window",
            "repeated-structural-chain"} <= reasons


# What the item module receives ----------------------------------------------


def received_by(profile, steps):
    """Events, and how many messages reached the item module."""
    collector = _EventCollector(server_ports=(8889,), opcode_profile=profile)
    arrived = collector._frame_arrived
    count = [0]

    def counting(frame):
        count[0] += 1
        arrived(frame)

    collector._frame_arrived = counting
    address = dict(source_ip=SERVER[0], source_port=SERVER[1],
                   destination_ip=CLIENTS[0][0], destination_port=CLIENTS[0][1])
    collector.engine.process_tcp_segment(**address, sequence=999, payload=b"", timestamp=T, syn=True)
    position = 1000
    for payload, timestamp in steps:
        collector.engine.process_tcp_segment(**address, sequence=position, payload=payload,
                                             timestamp=timestamp)
        position += len(payload)
    collector.engine.finish()
    collector.finalize()
    return [(event.item_id, event.source) for event in collector.drain_events()], count[0]


def one_per_segment(messages, start=T, step=0.001):
    return [(message, start + step * index) for index, message in enumerate(messages)]


def test_idle_origin_receives_only_the_profile_and_its_windows(profile):
    quiet = [filler() for _ in range(200)]
    worker = [storage(7001), first(), second()]
    events, received = received_by(profile, one_per_segment(quiet + worker + quiet))
    assert events == [(7001, "Worker Production")]
    # The storage message and the 32 messages after it.
    assert received == 33

    events, received = received_by(profile, one_per_segment(quiet + [decrement(5)] + quiet))
    assert events == []
    assert received == 3


def test_an_open_operation_receives_every_message_until_it_closes(profile):
    quiet = [filler() for _ in range(200)]
    events, received = received_by(profile, one_per_segment(quiet + [storage(7001)] + quiet))
    # No proof follows, so the operation stays open for 32 messages.
    assert events == [(7001, None)]
    assert received == 33

    # Proof that arrives late is still found, and nothing more is received
    # once the operation has closed.
    late = [storage(7001), filler(), first(), filler(), second()]
    events, received = received_by(profile, one_per_segment(quiet + late + quiet))
    assert events == [(7001, "Worker Production")]
    assert received == 33


def test_a_connection_that_only_carries_other_traffic_is_not_received(profile):
    collector = _EventCollector(server_ports=(8889,), opcode_profile=profile)
    seen = []
    arrived = collector._frame_arrived
    collector._frame_arrived = lambda frame: (seen.append(frame.context.flow.destination_port),
                                              arrived(frame))[1]
    for connection, client in enumerate(CLIENTS):
        collector.engine.process_tcp_segment(
            source_ip=SERVER[0], source_port=SERVER[1], destination_ip=client[0],
            destination_port=client[1], sequence=999, payload=b"", timestamp=T, syn=True)
    position = [1000, 1000]

    def send(connection, payload, timestamp):
        client = CLIENTS[connection]
        collector.engine.process_tcp_segment(
            source_ip=SERVER[0], source_port=SERVER[1], destination_ip=client[0],
            destination_port=client[1], sequence=position[connection], payload=payload,
            timestamp=timestamp)
        position[connection] += len(payload)

    send(1, filler(5), T)
    send(0, storage(7001), T + 0.1)
    # While the operation is open, the other connection's messages are
    # received: their times can close it.
    send(1, filler(5), T + 0.2)
    send(0, first() + second(), T + 0.3)
    send(1, filler(5), T + 0.4)
    collector.engine.finish()
    collector.finalize()
    assert [(event.item_id, event.source) for event in collector.drain_events()] == [
        (7001, "Worker Production")]
    assert seen.count(CLIENTS[1][1]) == 5


@pytest.mark.parametrize("name", SCENARIOS)
def test_items_on_a_shared_hub_do_not_depend_on_the_other_modules(name, profile):
    from bdo_toolkit._captured_packets import RAW_IP_LINK_TYPE, segment_packet
    from bdo_toolkit._hub import FrameHub, HubModule
    from bdo_toolkit._item_module import SharedItemModule

    class Everything(HubModule):
        name = "everything"

    class Fillers(HubModule):
        name = "fillers"

        def opcodes(self):
            return frozenset({0x7777})

        def windows(self):
            return {0x7777: 40, STORAGE: 50}

    def play_shared(*others):
        hub = FrameHub((8889,), isolate=True)
        seen = []
        items = SharedItemModule(profile, origin_observer=seen.append, queue_size=10**6)
        hub.attach(items)
        for other in others:
            hub.attach(other)
        position = {}

        def segment(connection, sequence, payload, timestamp, syn=False):
            client = CLIENTS[connection]
            hub.feed(RAW_IP_LINK_TYPE, timestamp, segment_packet(
                source_ip=SERVER[0], source_port=SERVER[1], destination_ip=client[0],
                destination_port=client[1], sequence=sequence, payload=payload, syn=syn))
            hub.tick()

        for step in SCENARIOS[name]():
            if step[0] == "lose":
                position[0] += step[1]
                continue
            if step[0] == "reconnect":
                position[0] = 700_000
                segment(0, position[0] - 1, b"", step[1], syn=True)
                continue
            payload, timestamp = step[0], step[1]
            connection = step[2] if len(step) > 2 else 0
            if connection not in position:
                position[connection] = 1000 * (connection + 1)
                segment(connection, position[connection] - 1, b"", timestamp, syn=True)
            segment(connection, position[connection], payload, timestamp)
            position[connection] += len(payload)
        hub.finish()
        out = []
        while (item := items.reader.poll(0)) is not None:
            out.append(repr(item))
        return out, [repr(one) for one in seen]

    alone = play_shared()
    assert alone[0]
    assert play_shared(Everything()) == alone
    assert play_shared(Fillers()) == alone
