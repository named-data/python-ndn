"""Run in two terminals against the same multicast-capable forwarder.

    python examples/app/svs_v3/sync_example.py /alice --database alice.db
    python examples/app/svs_v3/sync_example.py /bob --database bob.db

Configure multicast forwarding for /example/svs/v=3 if the forwarder does
not already use it. Use a distinct database per process and keep it across
restarts. This demo uses digest signatures for packet integrity.
"""

import argparse
import asyncio
import logging
import sqlite3
from contextlib import closing

from ndn import app, encoding as enc, security, types
from ndn.app_support.svs_v3 import BootstrapState, SvsV3Inst, publication_name

GROUP = enc.Name.from_str('/example/svs')
SIGNER = security.DigestSha256Signer()


async def validate_digest(name, signature, context):
    if not signature.signature_info or signature.signature_info.signature_type != enc.SignatureType.DIGEST_SHA256:
        return types.ValidResult.FAIL
    return await security.sha256_digest_checker(name, signature, context)


async def main(node, database):
    ndn = app.NDNApp()
    node = enc.Name.normalize(node)
    producer_prefix = node + GROUP
    identity = (enc.Name.to_bytes(node), enc.Name.to_bytes(GROUP))
    updated = asyncio.Event()
    targets = {}
    cursors = {}

    def on_missing(ranges):
        for missing in ranges:
            key = (enc.Name.to_bytes(missing.node_name), missing.bootstrap_time)
            targets[key] = max(targets.get(key, 0), missing.last)
        updated.set()

    with closing(sqlite3.connect(database)) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS bootstrap (
                node BLOB, sync_group BLOB, boot TEXT, seq TEXT, PRIMARY KEY (node, sync_group)
            );
            CREATE TABLE IF NOT EXISTS publication (name BLOB PRIMARY KEY, packet BLOB NOT NULL);
        """)
        row = db.execute('SELECT boot, seq FROM bootstrap WHERE node = ? AND sync_group = ?', identity).fetchone()
        restored = BootstrapState(*map(int, row)) if row else None

        def retire(state):
            with db:
                db.execute('DELETE FROM bootstrap WHERE node = ? AND sync_group = ? AND boot = ?',
                           (*identity, str(state.bootstrap_time)))

        peer = SvsV3Inst(GROUP, node, on_missing, SIGNER, validate_digest,
                         bootstrap_state=restored, retire_bootstrap=retire)

        def serve(name, _params, reply, _context):
            stored = db.execute('SELECT packet FROM publication WHERE name = ?', (enc.Name.to_bytes(name),)).fetchone()
            if stored:
                reply(stored[0])

        def store(name, state):
            payload = enc.Name.to_str(name).encode()
            packet = enc.make_data(name, enc.MetaInfo(freshness_period=5000), payload, SIGNER)
            # Commit publication and high water mark together before the announcement.
            with db:
                db.execute('INSERT INTO publication VALUES (?, ?)', (enc.Name.to_bytes(name), bytes(packet)))
                db.execute("""
                    INSERT INTO bootstrap VALUES (?, ?, ?, ?)
                    ON CONFLICT(node, sync_group) DO UPDATE SET boot = excluded.boot, seq = excluded.seq
                """, (*identity, str(state.bootstrap_time), str(state.last_sequence)))

        async def produce():
            if restored is None:
                await asyncio.sleep(1)
            while True:
                logging.info('Published %s', enc.Name.to_str(peer.publish(store)))
                await asyncio.sleep(4)

        async def fetch():
            while True:
                await updated.wait()
                updated.clear()
                for (node_wire, bootstrap), target in list(targets.items()):
                    key = (node_wire, bootstrap)
                    for seq in range(cursors.get(key, 0) + 1, target + 1):
                        name = publication_name(node_wire, GROUP, bootstrap, seq)
                        try:
                            _, content, _ = await ndn.express(name, validate_digest, lifetime=1000)
                        except types.InterestCanceled:
                            return
                        except (types.InterestNack, types.InterestTimeout, types.ValidationFailure):
                            logging.warning('Will retry %s', enc.Name.to_str(name))
                            break
                        logging.info('Fetched %s: %r', enc.Name.to_str(name), bytes(content or b''))
                        cursors[key] = seq
                    if cursors.get(key, 0) >= targets[key]:
                        del targets[key]
                if targets:
                    # Keep pending pairs even if no new Sync Interest arrives.
                    await asyncio.sleep(1)
                    updated.set()

        workers = []

        def stop_on_worker_failure(worker):
            if not worker.cancelled() and worker.exception() is not None:
                ndn.shutdown()

        async def start():
            ndn.attach_handler(producer_prefix, serve)
            peer.start(ndn)
            for prefix in (peer.sync_prefix, producer_prefix):
                if not await ndn.register(prefix):
                    raise RuntimeError(f'Could not register {enc.Name.to_str(prefix)}')
            for worker_fn in (produce, fetch):
                worker = asyncio.create_task(worker_fn())
                worker.add_done_callback(stop_on_worker_failure)
                workers.append(worker)

        try:
            await ndn.main_loop(start())
        finally:
            peer.stop()
            for worker in workers:
                worker.cancel()
            results = await asyncio.gather(*workers, return_exceptions=True)
        for result in results:
            if isinstance(result, Exception):
                raise result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('node', help='Unique NDN producer name')
    parser.add_argument('--database', required=True, help='SQLite database for publications and bootstrap state')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(message)s')
    try:
        asyncio.run(main(args.node, args.database))
    except KeyboardInterrupt:
        pass
