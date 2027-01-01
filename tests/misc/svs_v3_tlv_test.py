import pytest

from ndn.encoding import DecodeError, Name


def test_v3_vector_wire_uses_canonical_names_and_bootstrap_order():
    from ndn.app_support.svs_v3 import encode_state_vector, decode_state_vector

    vector = {
        (Name.to_bytes('/zz'), 4): 8,
        (Name.to_bytes('/a/b'), 4): 6,
        (Name.to_bytes('/a'), 9): 5,
        (Name.to_bytes('/a'), 2): 3,
    }
    wire = bytes.fromhex(
        'c939'
        'ca150703080161d206d40102d60103d206d40109d60105'
        'ca100706080161080162d206d40104d60106'
        'ca0e070408027a7ad206d40104d60108'
    )
    assert encode_state_vector(vector) == wire
    assert decode_state_vector(wire) == vector


def test_v3_accepts_unordered_bootstraps_and_empty_nodes():
    from ndn.app_support.svs_v3 import decode_state_vector

    wire = bytes.fromhex('c91eca150703080161d206d40109d60105d206d40102d60103ca050703080162')
    assert decode_state_vector(wire) == {(Name.to_bytes('/a'), 2): 3, (Name.to_bytes('/a'), 9): 5}


@pytest.mark.parametrize('high_first', [True, False])
def test_v3_duplicate_epoch_keeps_highest_sequence_in_either_order(high_first):
    from ndn.app_support.svs_v3 import MissingRange, decode_state_vector, encode_state_vector, missing_ranges

    # /a advertises 2**32 in epoch 2. A second entry repeats epoch 2 at 7 and adds epoch 3.
    high = bytes.fromhex('ca140703080161d20dd40102d6080000000100000000')
    low = bytes.fromhex('ca150703080161d206d40102d60107d206d40103d60101')
    wire = bytes.fromhex('c92d') + (high + low if high_first else low + high)
    vector = decode_state_vector(wire)
    node = Name.to_bytes('/a')
    assert vector == {(node, 2): 2**32, (node, 3): 1}
    assert encode_state_vector(vector) == bytes.fromhex(
        'c91eca1c0703080161d20dd40102d6080000000100000000d206d40103d60101'
    )
    local = {(node, 2): 2**32 - 1, (node, 3): 1}
    assert missing_ranges(local, vector) == [MissingRange(Name.from_str('/a'), 2, 2**32, 2**32)]


def test_v3_rejects_truncated_components_and_invalid_integer_width():
    from ndn.app_support.svs_v3 import decode_state_vector

    for wire in ('c907ca050703080261', 'c912ca100703080161d209d403000000d6020001', 'c90000'):
        with pytest.raises(DecodeError):
            decode_state_vector(bytes.fromhex(wire))


@pytest.mark.parametrize('wire', [
    'fd00c900',  # StateVector type encoded in more bytes than necessary.
    'c902cc00',  # Unexpected even type inside the vector.
    'c90fca0d0703080261d206d40102d60103',  # NameComponent overruns its enclosing Name.
    'c90fca0d0703080161d206d60103d40102',  # SeqNo precedes BootstrapTime.
])
def test_v3_rejects_noncanonical_headers_and_unexpected_fields(wire):
    from ndn.app_support.svs_v3 import decode_state_vector

    with pytest.raises(DecodeError):
        decode_state_vector(bytes.fromhex(wire))


def test_v3_accepts_valid_nonminimal_integer_width():
    from ndn.app_support.svs_v3 import decode_state_vector

    wire = bytes.fromhex('c910ca0e0703080161d207d4020002d60103')
    assert decode_state_vector(wire) == {(Name.to_bytes('/a'), 2): 3}


def test_v3_zero_sequence_cannot_be_advertised_as_a_pair():
    from ndn.app_support.svs_v3 import decode_state_vector, encode_state_vector

    assert encode_state_vector({(Name.to_bytes('/a'), 2): 0}) == b'\xc9\x00'
    wire = bytes.fromhex('c917ca150703080161d206d40102d60100d206d40109d60105')
    with pytest.raises(DecodeError, match='positive'):
        decode_state_vector(wire)


def test_v3_comparison_and_merge_keep_independent_bootstraps():
    from ndn.app_support.svs_v3 import MissingRange, merge_state_vectors, missing_ranges, outdated_nodes

    a, b = Name.to_bytes('/a'), Name.to_bytes('/b')
    local = {(a, 10): 6, (a, 20): 2}
    incoming = {(a, 10): 4, (a, 20): 4, (b, 30): 1}
    assert outdated_nodes(incoming, local) == {a}
    assert outdated_nodes({}, local) == {a}
    assert merge_state_vectors(local, incoming) == {(a, 10): 6, (a, 20): 4, (b, 30): 1}
    assert missing_ranges(local, incoming) == [
        MissingRange(Name.from_str('/a'), 20, 3, 4),
        MissingRange(Name.from_str('/b'), 30, 1, 1),
    ]
