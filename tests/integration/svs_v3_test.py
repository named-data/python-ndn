import asyncio

import pytest

from ndn import app, encoding as enc, security, types
from ndn.transport.dummy_face import DummyFace

PREFIX = '/group/v=3'
NOW = 1_700_000_000
SIGNER = security.DigestSha256Signer()


async def verify_digest(name, signature, context):
    if signature.signature_info.signature_type != enc.SignatureType.DIGEST_SHA256:
        return types.ValidResult.FAIL
    return await security.sha256_digest_checker(name, signature, context)


async def make_peer(node='/local', validator=verify_digest, restored=None, retire_bootstrap=None):
    from ndn.app_support.svs_v3 import SvsV3Inst

    wall = [NOW]
    monotonic = [100.0]
    updates = []
    face = DummyFace(None)
    ndn = app.NDNApp(face=face)
    await face.open()
    peer = SvsV3Inst(
        '/group', node, updates.extend, SIGNER, validator, bootstrap_state=restored,
        retire_bootstrap=retire_bootstrap,
        wall_clock=lambda: wall[0], monotonic_clock=lambda: monotonic[0],
    )
    peer.start(ndn)
    return peer, ndn, face, updates, wall, monotonic


def sync_packet(vector, data_name=PREFIX, signer=SIGNER, corrupt_sig=False, outer_name=PREFIX):
    from ndn.app_support.svs_v3 import encode_state_vector

    data = bytes(enc.make_data(data_name, enc.MetaInfo(), encode_state_vector(vector), signer))
    if corrupt_sig:
        data = data[:-1] + bytes([data[-1] ^ 1])
    return bytes(enc.make_interest(outer_name, enc.InterestParam(lifetime=1000), data))


async def drain():
    for _ in range(3):
        await asyncio.sleep(0)


async def deliver(face, packet):
    await face.input_packet(packet)
    await drain()


def test_v3_publication_sends_signed_data_in_parameterized_interest():
    async def run():
        from ndn.app_support.svs_v3 import BootstrapState, decode_state_vector

        peer, _, face, _, wall, _ = await make_peer()
        stored = []
        try:
            assert peer.state_vector == {}
            wall[0] += 1

            def store(name, state):
                assert face.output_buf == b''
                stored.append((enc.Name.to_str(name), state))

            assert enc.Name.to_str(peer.publish(store)) == f'/local/group/t={NOW + 1}/seq=1'
            assert stored == [(f'/local/group/t={NOW + 1}/seq=1', BootstrapState(NOW + 1, 1))]
            name, params, data_wire, sig = enc.parse_interest(face.output_buf)
            assert enc.Name.to_str(name[:-1]) == PREFIX
            assert params.lifetime == 1000
            assert sig.signature_info is None
            assert await security.params_sha256_checker(name, sig)
            data_name, _, payload, data_sig = enc.parse_data(data_wire)
            assert enc.Name.to_str(data_name) == PREFIX
            assert await verify_digest(data_name, data_sig, {}) == types.ValidResult.PASS
            assert decode_state_vector(payload) == {(enc.Name.to_bytes('/local'), NOW + 1): 1}
        finally:
            peer.stop()
    asyncio.run(run())


def test_v3_rejects_bad_names_signatures_digest_and_entire_future_vector():
    async def run():
        peer, _, face, updates, _, _ = await make_peer()
        node = enc.Name.to_bytes('/remote')
        good = {(node, NOW + 86400): 1}
        try:
            valid_packet = sync_packet(good)
            invalid = (
                sync_packet(good, data_name='/wrong'),
                sync_packet(good, outer_name=PREFIX + '/extra'),
                sync_packet(good, signer=None),
                sync_packet(good, corrupt_sig=True),
                valid_packet[:-1] + bytes([valid_packet[-1] ^ 1]),
                sync_packet({**good, (node, NOW + 86401): 3}),
                enc.make_interest(PREFIX, enc.InterestParam(), b'\x06\x01\x07'),
                enc.make_interest(PREFIX, enc.InterestParam()),
            )
            for packet in invalid:
                await deliver(face, packet)
                assert peer.state_vector == {}
                assert updates == []
            await deliver(face, valid_packet)
            assert peer.state_vector == good
            assert [(enc.Name.to_str(u.node_name), u.bootstrap_time, u.first, u.last) for u in updates] == [
                ('/remote', NOW + 86400, 1, 1),
            ]
        finally:
            peer.stop()
    asyncio.run(run())


def test_v3_delayed_validation_uses_current_state_and_ignores_previous_run():
    async def run():
        release = asyncio.Event()
        entered = asyncio.Event()

        async def delayed(name, sig, context):
            _, _, vector, _ = enc.parse_data(context['raw_packet'])
            if bytes(vector).endswith(b'\xd6\x01\x01'):
                entered.set()
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    # Simulate a validator completing despite the earlier run being stopped.
                    await release.wait()
            return await verify_digest(name, sig, context)

        peer, ndn, face, updates, _, _ = await make_peer(validator=delayed)
        remote = enc.Name.to_bytes('/remote')
        try:
            await deliver(face, sync_packet({(remote, NOW): 1}))
            assert entered.is_set()
            await deliver(face, sync_packet({(remote, NOW): 2}))
            release.set()
            await drain()
            assert [(u.first, u.last) for u in updates] == [(1, 2)]
            assert peer.state_vector == {(remote, NOW): 2}

            release.clear()
            entered.clear()
            await deliver(face, sync_packet({(remote, NOW - 1): 1}))
            assert entered.is_set()
            peer.stop()
            peer.start(ndn)
            release.set()
            await drain()
            assert peer.state_vector == {(remote, NOW): 2}
        finally:
            peer.stop()
    asyncio.run(run())


def test_v3_recent_outdated_vector_is_dropped_in_full():
    async def run():
        peer, _, face, updates, _, monotonic = await make_peer()
        a, b = (enc.Name.to_bytes(name) for name in ('/a', '/b'))
        try:
            await deliver(face, sync_packet({(a, NOW): 2}))
            await deliver(face, sync_packet({(a, NOW): 1, (b, NOW): 4}))
            assert peer.state_vector == {(a, NOW): 2}
            assert len(updates) == 1

            monotonic[0] += 1
            await deliver(face, sync_packet({(a, NOW): 1, (b, NOW): 4}))
            assert peer.state_vector == {(a, NOW): 2, (b, NOW): 4}
            assert [(enc.Name.to_str(u.node_name), u.first, u.last) for u in updates] == [
                ('/a', 1, 2), ('/b', 1, 4),
            ]
            face.output_buf = b''
            peer._on_timer()
            assert face.output_buf
        finally:
            peer.stop()
    asyncio.run(run())


def test_v3_suppression_replies_for_missing_node_and_cancels_when_peer_repairs():
    async def run():
        peer, _, face, _, _, monotonic = await make_peer()
        a, b = (enc.Name.to_bytes(name) for name in ('/a', '/b'))
        try:
            await deliver(face, sync_packet({(a, NOW): 2, (b, NOW): 3}))
            face.output_buf = b''
            monotonic[0] += 1

            # Two individually incomplete packets collectively cover the local vector.
            await deliver(face, sync_packet({(b, NOW): 3}))
            await deliver(face, sync_packet({(a, NOW): 2}))
            peer._on_timer()
            assert face.output_buf == b''

            # This time nobody repairs the vector during suppression.
            await deliver(face, sync_packet({(b, NOW): 3}))
            peer._on_timer()
            assert face.output_buf
        finally:
            peer.stop()
    asyncio.run(run())


def test_v3_publication_during_suppression_sends_immediately_and_resets_timer():
    async def run():
        peer, _, face, _, wall, monotonic = await make_peer()
        try:
            remote = enc.Name.to_bytes('/remote')
            await deliver(face, sync_packet({(remote, NOW): 1}))
            monotonic[0] += 1
            await deliver(face, sync_packet({}))
            face.output_buf = b''
            wall[0] += 1
            peer.publish(lambda *_: None)
            assert face.output_buf
            face.output_buf = b''
            peer._on_timer()
            assert face.output_buf
        finally:
            peer.stop()
    asyncio.run(run())


def test_v3_restart_restores_sequence_or_uses_new_bootstrap_after_state_loss():
    async def run():
        from ndn.app_support.svs_v3 import BootstrapState

        saved = BootstrapState(NOW, 7)
        peer, _, _, _, _, _ = await make_peer(restored=saved)
        try:
            assert peer.state_vector == {(enc.Name.to_bytes('/local'), NOW): 7}
            assert enc.Name.to_str(peer.publish(lambda *_: None)) == f'/local/group/t={NOW}/seq=8'
        finally:
            peer.stop()

        fresh, _, _, _, wall, _ = await make_peer()
        try:
            with pytest.raises(RuntimeError, match='wall clock'):
                fresh.publish(lambda *_: pytest.fail('reused the same epoch'))
            wall[0] += 1
            assert enc.Name.to_str(fresh.publish(lambda *_: None)) == f'/local/group/t={NOW + 1}/seq=1'
        finally:
            fresh.stop()
    asyncio.run(run())


def test_v3_active_epoch_conflict_blocks_publishing_until_rebootstrap():
    async def run():
        from ndn.app_support.svs_v3 import BootstrapState

        peer, _, face, updates, wall, _ = await make_peer(restored=BootstrapState(NOW, 4))
        local = enc.Name.to_bytes('/local')
        try:
            await deliver(face, sync_packet({(local, NOW - 1): 15}))
            # Historical entries do not interfere with the active epoch.
            assert enc.Name.to_str(peer.publish(lambda *_: None)) == f'/local/group/t={NOW}/seq=5'

            await deliver(face, sync_packet({(local, NOW - 1): 15, (local, NOW): 8}))
            with pytest.raises(RuntimeError, match='requires rebootstrap'):
                peer.publish(lambda *_: pytest.fail('conflicted epoch was used'))
            assert [(u.bootstrap_time, u.first, u.last) for u in updates] == [(NOW - 1, 1, 15), (NOW, 6, 8)]

            peer.rebootstrap()
            wall[0] += 1
            peer.publish(lambda *_: None)
            assert peer.state_vector == {(local, NOW - 1): 15, (local, NOW): 8, (local, NOW + 1): 1}
        finally:
            peer.stop()
    asyncio.run(run())


def test_v3_store_failure_never_announces_an_unconfirmed_sequence():
    async def run():
        from ndn.app_support.svs_v3 import BootstrapState

        peer, _, face, _, _, _ = await make_peer(restored=BootstrapState(NOW, 2))

        def failed_store(name, state):
            raise OSError('uncertain commit')

        try:
            with pytest.raises(OSError, match='uncertain commit'):
                peer.publish(failed_store)
            assert face.output_buf == b''
            assert peer.bootstrap_state == BootstrapState(NOW, 2)
            with pytest.raises(RuntimeError, match='requires rebootstrap'):
                peer.publish(lambda *_: pytest.fail('potentially committed sequence was reused'))
        finally:
            peer.stop()
    asyncio.run(run())


def test_v3_conflict_retires_durable_epoch_before_a_restart():
    async def run():
        from ndn.app_support.svs_v3 import BootstrapState

        checkpoint = BootstrapState(NOW, 4)

        def retire(state):
            nonlocal checkpoint
            assert checkpoint == state
            checkpoint = None

        peer, _, face, _, _, _ = await make_peer(restored=checkpoint, retire_bootstrap=retire)
        try:
            await deliver(face, sync_packet({(enc.Name.to_bytes('/local'), NOW): 8}))
            assert checkpoint is None
        finally:
            peer.stop()

        # Stop before storing the first publication in a replacement epoch.
        restarted, _, _, _, wall, _ = await make_peer(restored=checkpoint)
        try:
            wall[0] += 1
            assert enc.Name.to_str(restarted.publish(lambda *_: None)) == f'/local/group/t={NOW + 1}/seq=1'
        finally:
            restarted.stop()
    asyncio.run(run())


def test_v3_rebootstrap_retires_an_uncertain_first_checkpoint():
    async def run():
        from ndn.app_support.svs_v3 import BootstrapState

        checkpoint = None

        def store(_, state):
            nonlocal checkpoint
            checkpoint = state
            raise OSError('commit completed before storage raised')

        def retire(state):
            nonlocal checkpoint
            if checkpoint is not None and checkpoint.bootstrap_time == state.bootstrap_time:
                checkpoint = None

        peer, _, _, _, wall, _ = await make_peer(retire_bootstrap=retire)
        try:
            wall[0] += 1
            with pytest.raises(OSError):
                peer.publish(store)
            assert checkpoint == BootstrapState(NOW + 1, 1)
            assert peer.bootstrap_state is None
            peer.rebootstrap()
            assert checkpoint is None
        finally:
            peer.stop()

    asyncio.run(run())


def test_v3_refuses_async_storage_before_announcing():
    async def run():
        from ndn.app_support.svs_v3 import BootstrapState

        peer, _, face, _, _, _ = await make_peer(restored=BootstrapState(NOW, 2))

        async def store(_name, _state):
            pytest.fail('async storage must not run')

        try:
            with pytest.raises(TypeError, match='synchronous'):
                peer.publish(store)
            assert face.output_buf == b''
            assert peer.bootstrap_state == BootstrapState(NOW, 2)
        finally:
            peer.stop()
    asyncio.run(run())


def test_two_v3_peers_recover_from_dropped_announcement_and_fetch_publication():
    async def run():
        from ndn.app_support.svs_v3 import publication_name

        sender, sender_app, sender_face, _, wall, _ = await make_peer('/sender')
        receiver, receiver_app, receiver_face, updates, _, _ = await make_peer('/receiver')
        packets = {}

        def serve(name, _parameters, reply, _context):
            reply(packets[enc.Name.to_bytes(name)])

        def store(name, _):
            packets[enc.Name.to_bytes(name)] = enc.make_data(name, enc.MetaInfo(), b'publication', SIGNER)

        sender_app.attach_handler('/sender/group', serve)
        try:
            await drain()
            sender_face.output_buf = receiver_face.output_buf = b''
            wall[0] += 1
            published = sender.publish(store)
            assert sender_face.output_buf
            sender_face.output_buf = b''  # The first announcement is lost.
            assert updates == []

            sender._on_timer()
            await deliver(receiver_face, sender_face.output_buf)
            assert len(updates) == 1
            missing = updates[0]
            assert missing.first == missing.last == 1
            wanted = publication_name(missing.node_name, '/group', missing.bootstrap_time, missing.first)
            assert wanted == published
            response = receiver_app.express(wanted, verify_digest)
            sender_face.output_buf = b''
            await deliver(sender_face, receiver_face.output_buf)
            await deliver(receiver_face, sender_face.output_buf)
            _, content, _ = await response
            assert bytes(content) == b'publication'
        finally:
            sender.stop()
            receiver.stop()
    asyncio.run(run())
