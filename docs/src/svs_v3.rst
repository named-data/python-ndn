State Vector Sync v3
====================

.. automodule:: ndn.app_support.svs_v3

:class:`SvsV3Inst` synchronizes publication sequence numbers among peers in a
group. Each peer advertises the highest sequence it knows for each producer
name and bootstrap epoch. When an advertisement advances that high-water
mark, the peer reports the newly learned sequence range to the application.
The application retrieves and validates the corresponding Data, serves its
own publications, and manages durable storage.

This implementation uses :class:`ndn.app.NDNApp` and the versioned Sync prefix
``<group-prefix>/v=3``. Peers in the same group use the same group prefix and
distinct producer names. SVS v3 is wire-incompatible with SVS v1.

Joining a group
---------------

#. Construct an :class:`SvsV3Inst` with the group prefix, producer name,
   synchronous missing-data callback, Data signer, and validator. The
   validator must return :attr:`ndn.types.ValidResult.PASS` for the signed
   inner Data of an accepted Sync Interest. Use a validator that authorizes
   publishers for your group.
#. After the application's face is connected, call
   :meth:`SvsV3Inst.start` from the running asyncio loop. This attaches the
   Sync handler and schedules the initial announcement. Register
   :attr:`SvsV3Inst.sync_prefix` with
   :meth:`ndn.app.NDNApp.register` and check its result. Configure forwarding
   so Sync Interests reach the other peers.
#. Attach a separate application handler and register a route to serve your
   publications. Call :meth:`SvsV3Inst.stop` during shutdown to cancel Sync
   activity and detach its handler. The application manages forwarder
   registrations.

The missing-data callback receives a list of :class:`MissingRange` objects.
Each range has a ``node_name``, a ``bootstrap_time``, and inclusive ``first``
and ``last`` sequence numbers. Queue retrieval work or schedule an asyncio
task before returning from the callback. Use :func:`publication_name` to
construct the corresponding Interest names. Keep track of failed fetches
and retry them as needed, since accepting a Sync vector advances the
peer's sequence knowledge before any publications are fetched.

Publishing and restarting
-------------------------

Call :meth:`SvsV3Inst.publish` with a synchronous
``store(name, bootstrap_state)`` callback. The peer allocates the next
sequence and supplies the publication name and updated :class:`BootstrapState`.
The callback must atomically persist the publication and that state before
returning. After a successful store, the peer updates its state vector and
announces the publication. The default publication name is
``<node-name>/<group-prefix>/t=<bootstrap-time>/seq=<sequence>``.

On restart, load the saved :class:`BootstrapState` and pass it as
``bootstrap_state`` to continue the same epoch. A fresh publisher must wait
until the wall clock advances past the Unix second in which it was
constructed. After state loss and a clock rollback, wait until the clock also
passes the previously used epoch or use a new producer name.

When restoring durable state, provide a synchronous, idempotent
``retire_bootstrap(state)`` callback that invalidates any saved checkpoint
for ``state.bootstrap_time`` and preserves published Data. The peer calls
it on an active-epoch sequence conflict and when :meth:`SvsV3Inst.rebootstrap`
retires an epoch. If storage raises, publication stays blocked until an
explicit rebootstrap or a restart with verified durable state. During
rebootstrap, the retirement callback also receives an epoch that storage may
have committed before raising.

Running the example
-------------------

Run these commands from the repository root in separate terminals connected
to the same multicast-capable forwarder. Configure multicast forwarding for
``/example/svs/v=3`` if needed.

.. code-block:: console

   python examples/app/svs_v3/sync_example.py /alice --database alice.db
   python examples/app/svs_v3/sync_example.py /bob --database bob.db

Each process publishes Data, learns missing sequences through Sync, and fetches
the other producer's publications. The SQLite files preserve publications and
bootstrap state across restarts. The example's digest signatures provide
packet integrity. Applications that need publisher authentication must use
signatures and a validator that verify publisher identity and authorization.

Wire format and clocks
----------------------

A Sync Interest carries a signed Data packet in its ApplicationParameters.
The Data name matches the versioned Sync prefix, and its Content holds an
encoded :class:`StateVectorWrapper`. Periodic announcements let peers catch
up after a missed packet. When a peer sees an older vector, it can delay its
reply briefly so announcements from other peers can satisfy the same need.

The wall clock supplies Unix timestamps for new bootstrap epochs and bounds
the bootstrap timestamps accepted from peers. The monotonic clock measures
elapsed time for suppression independently of wall-clock adjustments. Both
clocks can be injected through the constructor for tests.

API reference
-------------

.. autoclass:: SvsV3Inst
   :members:

.. autoclass:: BootstrapState

.. autoclass:: MissingRange

.. autofunction:: publication_name

State vector models and helpers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The TLV dataclasses can be used directly with :func:`ndn.encoding.tlv_model.tlv_encode`
and :func:`ndn.encoding.tlv_model.tlv_parse`. The state vector helpers use
:data:`~ndn.app_support.svs_v3.tlv.StateVectorMap`.

.. autodata:: ndn.app_support.svs_v3.tlv.StateVectorMap
   :no-value:

.. autoclass:: StateVectorWrapper

.. autoclass:: StateVector

.. autoclass:: StateVectorEntry

.. autoclass:: SeqNoEntry

.. autofunction:: encode_state_vector

.. autofunction:: decode_state_vector

.. autofunction:: outdated_nodes

.. autofunction:: merge_state_vectors

.. autofunction:: missing_ranges
