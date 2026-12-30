"""SVS v3 state vectors and wire models."""

from collections.abc import Mapping
from dataclasses import dataclass
from struct import error as StructError
from typing import TypeAlias

from ... import encoding as enc

__all__ = [
    'SeqNoEntry', 'StateVectorEntry', 'StateVector', 'StateVectorWrapper',
    'StateVectorMap', 'MissingRange', 'encode_state_vector', 'decode_state_vector',
    'outdated_nodes', 'merge_state_vectors', 'missing_ranges',
]

StateVectorMap: TypeAlias = Mapping[tuple[bytes, int], int]
"""Map ``(encoded_node_name, bootstrap_time)`` pairs to the highest known sequence."""


@dataclass
class SeqNoEntry:
    """A sequence number advertised for one bootstrap epoch.

    :param bootstrap_time: Producer bootstrap epoch as Unix seconds.
    :param seq_no: Highest advertised sequence in that epoch. An advertised
        entry requires both fields and a positive sequence number.
    """

    bootstrap_time: int | None = enc.tlv_field(0xD4, default=None)
    seq_no: int | None = enc.tlv_field(0xD6, default=None)


@dataclass
class StateVectorEntry:
    """The advertised epochs for one producer.

    :param node_name: Producer name, encoded as an NDN Name on the wire.
    :param entries: Sequence entries for the producer's bootstrap epochs.
    """

    node_name: enc.NDNName = enc.tlv_field(enc.Name.TYPE_NAME, default=None)
    entries: list[SeqNoEntry] = enc.tlv_field(0xD2, default_factory=list)


@dataclass
class StateVector:
    """The value of a StateVector TLV.

    :param nodes: State vector entries grouped by producer name.
    """

    nodes: list[StateVectorEntry] = enc.tlv_field(0xCA, default_factory=list)


@dataclass
class StateVectorWrapper:
    """The outer model for encoding and parsing a complete StateVector TLV.

    :param vector: State vector value. Supply a :class:`StateVector` even
        when advertising an empty vector.
    """

    vector: StateVector | None = enc.tlv_field(0xC9, default=None)


@dataclass(frozen=True, slots=True)
class MissingRange:
    """An inclusive range of newly learned sequences for one producer epoch.

    :param node_name: Formal name of the producer.
    :param bootstrap_time: Producer bootstrap epoch as Unix seconds.
    :param first: First sequence number in the range, inclusive.
    :param last: Last sequence number in the range, inclusive.
    """

    node_name: enc.FormalName
    bootstrap_time: int
    first: int
    last: int


def _decode_node_name(node: bytes) -> enc.FormalName:
    """Decode exactly one canonically encoded producer Name."""
    try:
        name, size = enc.Name.decode(node, strict=True)
    except (IndexError, ValueError, StructError) as exc:
        raise enc.DecodeError('Invalid SVS v3 node name') from exc
    if size != len(node):
        raise enc.DecodeError('Invalid SVS v3 node name')
    return name


def encode_state_vector(vector: StateVectorMap) -> bytes:
    """Encode an SVS v3 state vector in canonical node order and ascending bootstrap order.

    :param vector: Highest known sequence for each encoded producer Name
        and bootstrap time. Entries with sequence zero are omitted.
    :return: Complete StateVector TLV, including its type and length.
    :raises ValueError: A bootstrap time or sequence is outside the unsigned
        64-bit range.
    :raises DecodeError: A producer name being advertised has invalid Name encoding.
    """
    nodes: dict[bytes, list[tuple[int, int]]] = {}
    for (node, bootstrap), sequence in vector.items():
        if not 0 <= bootstrap < 2**64 or not 0 <= sequence < 2**64:
            raise ValueError('SVS v3 bootstrap and sequence must be unsigned 64-bit integers')
        if sequence:
            nodes.setdefault(node, []).append((bootstrap, sequence))

    node_entries = [
        StateVectorEntry(_decode_node_name(node), [SeqNoEntry(*pair) for pair in sorted(pairs)])
        for node, pairs in nodes.items()
    ]
    # Canonical components sort by type, length, then value in their wire form.
    node_entries.sort(key=lambda entry: tuple(map(bytes, entry.node_name)))
    return bytes(enc.tlv_encode(StateVectorWrapper(StateVector(node_entries))))


def decode_state_vector(wire: enc.BinaryStr) -> dict[tuple[bytes, int], int]:
    """Decode an SVS v3 state vector.

    :param wire: Complete StateVector TLV, including its type and length.
    :return: Highest advertised sequence for each encoded producer Name and
        bootstrap time. Duplicate pairs are combined by taking the maximum.
    :raises DecodeError: The input is malformed, required fields are missing,
        or an entry advertises sequence zero.
    """
    try:
        model = enc.tlv_parse(StateVectorWrapper, wire, strict=True).vector
    except (IndexError, ValueError, StructError) as exc:
        raise enc.DecodeError('Malformed SVS v3 StateVector') from exc
    if model is None:
        raise enc.DecodeError('Expected a complete SVS v3 StateVector')

    vector: dict[tuple[bytes, int], int] = {}
    for entry in model.nodes:
        if entry.node_name is None:
            raise enc.DecodeError('Expected an SVS v3 node entry with a Name')
        node = enc.Name.to_bytes(entry.node_name)
        for pair in entry.entries:
            if pair.bootstrap_time is None or pair.seq_no is None:
                raise enc.DecodeError('Expected an SVS v3 sequence entry with BootstrapTime and SeqNo')
            if pair.seq_no == 0:
                raise enc.DecodeError('SVS v3 advertised sequence numbers must be positive')
            key = (node, pair.bootstrap_time)
            vector[key] = max(vector.get(key, 0), pair.seq_no)
    return vector


def outdated_nodes(candidate: StateVectorMap, reference: StateVectorMap) -> set[bytes]:
    """Find producer names whose state in one vector trails another vector.

    :param candidate: Vector being checked for stale or missing entries.
    :param reference: Vector containing the sequences to compare against.
    :return: Encoded producer Names for which at least one reference epoch
        has a higher sequence than the candidate. Missing entries count as zero.
    """
    return {node for (node, boot), seq in reference.items() if candidate.get((node, boot), 0) < seq}


def merge_state_vectors(left: StateVectorMap, right: StateVectorMap) -> dict[tuple[bytes, int], int]:
    """Merge sequence knowledge from two vectors.

    :param left: First input vector.
    :param right: Second input vector.
    :return: New dictionary containing the maximum sequence for each producer
        and epoch appearing in either input.
    """
    merged = dict(left)
    for key, sequence in right.items():
        merged[key] = max(merged.get(key, 0), sequence)
    return merged


def missing_ranges(local: StateVectorMap, incoming: StateVectorMap) -> list[MissingRange]:
    """Report inclusive sequence ranges newly learned from an incoming vector.

    :param local: Vector before the incoming update. Missing entries count as zero.
    :param incoming: Vector containing the sequences learned from a peer.
    :return: A range for each producer and epoch that advanced, from its former
        sequence plus one through its newly advertised sequence.
    """
    ranges = []
    for (node, bootstrap), sequence in incoming.items():
        previous = local.get((node, bootstrap), 0)
        if previous < sequence:
            ranges.append(MissingRange(enc.Name.from_bytes(node), bootstrap, previous + 1, sequence))
    return ranges
