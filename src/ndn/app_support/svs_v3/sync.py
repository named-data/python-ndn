"""Opt-in State Vector Sync v3 for :class:`ndn.app.NDNApp`."""

import asyncio
import inspect
import logging
import math
import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from struct import error as StructError

from ... import app, encoding as enc, types
from .tlv import decode_state_vector, encode_state_vector, merge_state_vectors, missing_ranges, outdated_nodes
from .tlv import MissingRange, StateVectorMap

__all__ = ['BootstrapState', 'SvsV3Inst', 'publication_name']

_LOG = logging.getLogger(__name__)

_DEFAULT_PERIODIC_INTERVAL = 30.0
_DEFAULT_SUPPRESSION_PERIOD = 0.2
_PERIODIC_JITTER_FRACTION = 0.10
_SUPPRESSION_DECAY_FACTOR = 10


def _require_synchronous(result: object) -> None:
    """Reject awaitable persistence results and close unused coroutine objects."""
    if inspect.isawaitable(result):
        if inspect.iscoroutine(result):
            result.close()
        raise TypeError('SVS v3 persistence callbacks must be synchronous')


@dataclass(frozen=True)
class BootstrapState:
    """A producer's durable publication checkpoint.

    Persist the checkpoint atomically with the publication it names.

    :param bootstrap_time: Publication epoch as Unix seconds.
    :param last_sequence: Highest sequence durably stored in this epoch.
        Zero indicates that the epoch has no publications.
    :raises ValueError: Either value is outside the unsigned 64-bit integer range.
    """

    bootstrap_time: int
    last_sequence: int

    def __post_init__(self):
        if not all(isinstance(value, int) and 0 <= value < 2**64
                   for value in (self.bootstrap_time, self.last_sequence)):
            raise ValueError('Bootstrap time and sequence must be unsigned 64-bit integers')


def publication_name(node_name: enc.NonStrictName, group_prefix: enc.NonStrictName,
                     bootstrap_time: int, sequence: int) -> enc.FormalName:
    """Build the default SVS v3 name for one publication.

    :param node_name: Name of the producer that owns the publication.
    :param group_prefix: Group prefix supplied to the peer constructor.
    :param bootstrap_time: Publication epoch as Unix seconds.
    :param sequence: Publication sequence number within that epoch.
    :return: Formal name formed from the producer name, group prefix,
        timestamp component, and sequence-number component.
    """
    return enc.Name.normalize(node_name) + enc.Name.normalize(group_prefix) + [
        enc.Component.from_timestamp(bootstrap_time),
        enc.Component.from_sequence_num(sequence),
    ]


class SvsV3Inst:
    """Synchronize publication sequence ranges on a single asyncio event loop.

    Call :meth:`start` to attach a handler, then register :attr:`sync_prefix` with the
    forwarder using ``await ndn_app.register(inst.sync_prefix)``. Publication
    routes, retrieval, and durable storage belong to the application.

    Use one publisher per producer name and group. Applications managing
    checkpoint retirement themselves must avoid restoring a conflicted
    checkpoint.

    :param group_prefix: Shared group name. The peer appends the SVS v3 version
        component to form its Sync prefix.
    :param node_name: Unique producer name within the group.
    :param on_missing_data: Synchronous callback that receives a list of
        inclusive :class:`MissingRange` objects. Schedule any asynchronous
        retrieval before returning from the callback.
    :param signer: Signer for the inner Data packet that carries the vector.
    :param validator: Asynchronous validator for incoming inner Data. Return
        :attr:`ndn.types.ValidResult.PASS` to authorize its state vector.
    :param bootstrap_state: Previously persisted local publication checkpoint.
        Omit it to allocate a new epoch on the first successful publication.
    :param retire_bootstrap: Synchronous, idempotent callback that invalidates
        any saved checkpoint for the supplied epoch while preserving published
        Data. Provide it when restoring durable state. It runs on a local
        sequence conflict or an explicit rebootstrap, and may receive a
        checkpoint whose storage outcome is uncertain.
    :param periodic_interval: Base period in seconds for steady-state
        announcements. Each period is jittered around this value.
    :param suppression_period: Suppression window in seconds. It bounds the
        randomized reply delay and defines how recently updated names are
        recognized while the peer is in steady state.
    :param wall_clock: Callable returning Unix seconds for bootstrap timestamps
        and validation of remote epochs. Defaults to :func:`time.time`.
    :param monotonic_clock: Callable returning monotonic seconds for the age of
        vector updates. Defaults to :func:`time.monotonic`.
    :raises ValueError: The signer or validator is missing, or a timer
        interval is nonpositive or nonfinite.
    """

    def __init__(self, group_prefix: enc.NonStrictName, node_name: enc.NonStrictName,
                 on_missing_data: Callable[[list[MissingRange]], None],
                 signer: enc.Signer, validator: app.Validator, *,
                 bootstrap_state: BootstrapState | None = None,
                 retire_bootstrap: Callable[[BootstrapState], None] | None = None,
                 periodic_interval: float = _DEFAULT_PERIODIC_INTERVAL,
                 suppression_period: float = _DEFAULT_SUPPRESSION_PERIOD,
                 wall_clock: Callable[[], float] = time.time,
                 monotonic_clock: Callable[[], float] = time.monotonic):
        if signer is None or validator is None:
            raise ValueError('SVS v3 requires a Data signer and validator')
        if not all(math.isfinite(period) and period > 0 for period in (periodic_interval, suppression_period)):
            raise ValueError('SVS v3 timer intervals must be positive and finite')

        self._group = [bytes(component) for component in enc.Name.normalize(group_prefix)]
        self._prefix = self._group + [bytes(enc.Component.from_version(3))]
        self._node = enc.Name.to_bytes(node_name)
        self._on_missing_data = on_missing_data
        self._signer = signer
        self._validator = validator
        self._periodic_interval = periodic_interval
        self._suppression_period = suppression_period
        # Bootstrap timestamps use Unix seconds so peers can compare them with their own wall clocks.
        # The wall clock also bounds how far into the future a peer's bootstrap can be.
        self._wall_clock = wall_clock
        # Suppression measures elapsed time since a local state change, independent of wall-clock adjustments.
        self._monotonic_clock = monotonic_clock
        self._bootstrap = bootstrap_state
        self._uncertain_bootstrap: BootstrapState | None = None
        self._retire_bootstrap = retire_bootstrap
        self._bootstrap_floor = int(wall_clock())
        self._publisher_blocked = False
        self._storing = False
        self._state: dict[tuple[bytes, int], int] = {}
        if bootstrap_state and bootstrap_state.last_sequence:
            self._state[self._node, bootstrap_state.bootstrap_time] = bootstrap_state.last_sequence

        self._modified: dict[bytes, float] = {}
        self._aggregate: StateVectorMap | None = None
        self._app: app.NDNApp | None = None
        self._generation: object | None = None
        self._timer: asyncio.TimerHandle | None = None
        self._validations: set[asyncio.Task] = set()

    @property
    def sync_prefix(self) -> enc.FormalName:
        """The versioned prefix that the application registers with the forwarder."""
        return self._prefix.copy()

    @property
    def state_vector(self) -> dict[tuple[bytes, int], int]:
        """A copy mapping each encoded node name and bootstrap time to its highest known sequence."""
        return self._state.copy()

    @property
    def bootstrap_state(self) -> BootstrapState | None:
        """The current local publication checkpoint, or ``None`` if no epoch is set."""
        return self._bootstrap

    def publish(self, store: Callable[[enc.FormalName, BootstrapState], None]) -> enc.FormalName:
        """Allocate a sequence, durably store it with the publication, and announce it.

        If storage raises, its outcome may be uncertain, so publishing requires
        an explicit :meth:`rebootstrap` or a restart with verified durable state.

        With no restored state, wait until the wall clock moves past the
        constructor's Unix second. This avoids reusing an epoch if a previous
        process published in the same second. If the clock regressed across a
        state loss, use a new producer name or wait until it passes the previous
        bootstrap time.

        :param store: Synchronous callback called with the formal publication
            name and the new :class:`BootstrapState`. Atomically persist the
            publication and checkpoint before returning.
        :return: Formal name of the stored publication.
        :raises RuntimeError: A store is already running, the publisher is
            blocked, or the wall clock has yet to advance past the epoch floor.
        :raises TypeError: The storage callback returns an awaitable.
        :raises ValueError: The next sequence or bootstrap timestamp is
            outside the unsigned 64-bit integer range.
        """
        if self._storing:
            raise RuntimeError('SVS v3 publication is already being stored')
        if self._publisher_blocked:
            raise RuntimeError('SVS v3 publisher requires rebootstrap before publishing')
        if self._bootstrap is None:
            now = int(self._wall_clock())
            if now <= self._bootstrap_floor:
                raise RuntimeError('Wait until the wall clock advances past the previous bootstrap epoch')
            state = BootstrapState(now, 1)
        else:
            state = BootstrapState(self._bootstrap.bootstrap_time, self._bootstrap.last_sequence + 1)

        name = publication_name(self._node, self._group, state.bootstrap_time, state.last_sequence)
        self._storing = True
        try:
            _require_synchronous(store(name.copy(), state))
        except BaseException:
            self._publisher_blocked = True
            self._uncertain_bootstrap = state
            self._bootstrap_floor = max(self._bootstrap_floor, state.bootstrap_time)
            raise
        finally:
            self._storing = False
        self._bootstrap = state
        self._state[self._node, state.bootstrap_time] = state.last_sequence
        self._modified[self._node] = self._monotonic_clock()
        self._enter_steady()
        self._announce()
        return name

    def rebootstrap(self) -> None:
        """Retire the current publication epoch and keep its entries in the vector.

        When configured, the retirement callback must succeed before the local
        checkpoint is cleared. This also applies when a storage attempt may
        have saved a checkpoint before raising. The next publication allocates
        a new epoch after the wall clock advances past the updated epoch floor.

        :raises RuntimeError: A publication is currently being stored.
        :raises TypeError: The retirement callback returns an awaitable.
        """
        if self._storing:
            raise RuntimeError('Cannot rebootstrap while storing a publication')
        retired = self._uncertain_bootstrap or self._bootstrap
        if retired is not None:
            self._publisher_blocked = True
            if self._retire_bootstrap is not None:
                _require_synchronous(self._retire_bootstrap(retired))
            self._bootstrap_floor = max(self._bootstrap_floor, retired.bootstrap_time)
        self._bootstrap_floor = max(self._bootstrap_floor, int(self._wall_clock()))
        self._bootstrap = None
        self._uncertain_bootstrap = None
        self._publisher_blocked = False

    def start(self, ndn_app: app.NDNApp) -> None:
        """Attach the versioned handler and schedule the initial Sync Interest.

        Call this from the running asyncio loop and register :attr:`sync_prefix`
        with the forwarder.

        :param ndn_app: Application that sends Sync Interests and dispatches
            incoming Interests.
        :raises RuntimeError: This instance is already running or there is no
            running asyncio loop.
        """
        if self._app is not None:
            raise RuntimeError('SVS v3 is already running')
        loop = asyncio.get_running_loop()
        generation = object()

        def on_interest(name, parameters, _reply, context):
            if generation is not self._generation or parameters is None:
                return
            if (len(name) != len(self._prefix) + 1 or name[:-1] != self._prefix
                    or enc.Component.get_type(name[-1]) != enc.Component.TYPE_PARAMETERS_SHA256):
                return
            task = loop.create_task(self._receive(parameters, context, generation))
            self._validations.add(task)
            task.add_done_callback(self._validations.discard)

        # NDNApp validates the parameters digest before passing the unsigned outer Interest here.
        ndn_app.attach_handler(self._prefix, on_interest, app.pass_all)
        self._app = ndn_app
        self._generation = generation
        self._schedule(0)

    def stop(self) -> None:
        """Cancel the timer and pending validations, then detach the Sync handler.

        The application manages forwarder registration. The local vector and
        publication checkpoint are retained for a later :meth:`start`. Calling
        this method on a stopped peer has no effect.
        """
        if self._app is None:
            return
        ndn_app = self._app
        self._app = None
        self._generation = None
        self._aggregate = None
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        for task in self._validations:
            task.cancel()
        ndn_app.detach_handler(self._prefix)

    async def _receive(self, parameters: enc.BinaryStr, context: app.PktContext, generation: object) -> None:
        """Decode and authorize a Sync vector for the current run before reconciling it."""
        try:
            name, meta_info, content, sig = enc.parse_data(parameters)
            if (name != self._prefix or content is None or sig.signature_info is None
                    or sig.signature_info.signature_type is None or not sig.signature_value_buf):
                return
            incoming = decode_state_vector(content)
        except (enc.DecodeError, IndexError, TypeError, ValueError, StructError):
            return

        data_context = {**context, 'raw_packet': parameters, 'meta_info': meta_info, 'sig_ptrs': sig}
        try:
            valid = await self._validator(name, sig, data_context)
        except Exception:
            _LOG.exception('SVS v3 inner Data validation failed')
            return
        if valid != types.ValidResult.PASS or self._generation is not generation:
            return
        future_limit = int(self._wall_clock()) + 86400
        if any(bootstrap > future_limit for _, bootstrap in incoming):
            return
        self._reconcile(incoming)

    def _reconcile(self, incoming: StateVectorMap) -> None:
        """Merge an accepted vector, update suppression, and report new ranges."""
        now = self._monotonic_clock()
        behind = outdated_nodes(incoming, self._state)
        if self._aggregate is None and behind and all(
            now - self._modified.get(node, -math.inf) <= self._suppression_period for node in behind
        ):
            return

        advances = missing_ranges(self._state, incoming)
        conflicted = None
        for (node, bootstrap), sequence in incoming.items():
            if node != self._node:
                continue
            self._bootstrap_floor = max(self._bootstrap_floor, bootstrap)
            if (self._bootstrap is not None and bootstrap == self._bootstrap.bootstrap_time
                    and sequence > max(self._bootstrap.last_sequence, self._state.get((node, bootstrap), 0))):
                self._publisher_blocked = True
                conflicted = self._bootstrap
        self._state = merge_state_vectors(self._state, incoming)
        for update in advances:
            self._modified[enc.Name.to_bytes(update.node_name)] = now

        if self._aggregate is not None:
            self._aggregate = merge_state_vectors(self._aggregate, incoming)
        elif behind:
            self._aggregate = incoming
            sample = random.random()
            # timeout = -c * [exp(f * (v/c - 1)) - 1]
            timeout = -self._suppression_period * math.expm1(_SUPPRESSION_DECAY_FACTOR * (sample - 1))
            self._schedule(timeout)
        else:
            self._enter_steady()

        if conflicted is not None and self._retire_bootstrap is not None:
            try:
                _require_synchronous(self._retire_bootstrap(conflicted))
            except Exception:
                _LOG.exception('SVS v3 could not retire conflicted bootstrap state')
        if advances:
            self._on_missing_data(advances)

    def _schedule(self, delay: float) -> None:
        """Replace the current timer with one that fires after ``delay`` seconds."""
        if self._timer is not None:
            self._timer.cancel()
        self._timer = asyncio.get_running_loop().call_later(delay, self._on_timer)

    def _enter_steady(self) -> None:
        """Clear the suppression aggregate and resume periodic announcements."""
        self._aggregate = None
        if self._app is not None:
            jittered_factor = random.uniform(1 - _PERIODIC_JITTER_FRACTION, 1 + _PERIODIC_JITTER_FRACTION)
            self._schedule(self._periodic_interval * jittered_factor)

    def _on_timer(self) -> None:
        """Announce periodically or reply if the suppression aggregate is still behind."""
        if self._app is None:
            return
        announce = self._aggregate is None or outdated_nodes(self._aggregate, self._state)
        self._enter_steady()
        if announce:
            self._announce()

    def _announce(self) -> None:
        """Send an unsigned Sync Interest carrying the signed state vector Data."""
        if self._app is None:
            return
        data = enc.make_data(self._prefix, enc.MetaInfo(), encode_state_vector(self._state), self._signer)
        try:
            # With no_response=True, express() sends immediately and returns None.
            # Its coroutine return annotation applies to requests that expect Data.
            self._app.express(self._prefix, app.pass_all, app_param=data, signer=None,
                              lifetime=1000, no_response=True)
        except types.NetworkError:
            _LOG.debug('SVS v3 announcement deferred until the next timer expiry')
