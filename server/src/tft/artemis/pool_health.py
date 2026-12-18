# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

"""
Per-pool health tracking, in the shape of a circuit breaker.

Talking to a pool infrastructure may fail - the infrastructure may be slow, unreachable or completely down.
Bounded timeouts limit how much a single failed call costs, but Artemis would still pay that price for every
guest request routed to the broken pool. The circuit breaker adds a pool-level memory of such failures:

* when a pool reports too many failures within a given window, the breaker trips, and the pool is not routed
  to new guest requests until it recovers;
* when enough time passes, the breaker lets a single guest request - a *probe* - through, while all other
  requests keep being routed elsewhere;
* when the probe succeeds, i.e. the pool manages to provision the guest request, the breaker closes,
  and the pool is routable again. When the probe fails, the breaker opens again, this time with a longer
  cooldown.

The breaker state lives in the cache, next to the pool metrics, and is maintained from the provisioning tasks:
every pool failure reported by a driver, and every recoverable failure of the provisioning itself, is recorded,
and the probe reports its successful provisioning. The routing policy
:py:func:`tft.artemis.routing_policies.policy_pool_health` then keeps guest requests away from pools with
an open breaker, and the routing task claims the probe once it dispatches a guest request to a half-open pool.
"""

import dataclasses
import enum
import functools
import time
import uuid
from collections.abc import Callable
from typing import Optional, ParamSpec, TypeVar, cast

import gluetool.log
import redis
import sqlalchemy.orm.session
from gluetool.result import Error, Ok, Result

from . import Failure
from .context import with_context
from .knobs import Knob

P = ParamSpec('P')
T = TypeVar('T')

KNOB_POOL_HEALTH_THRESHOLD: Knob[int] = Knob(
    'route.pool.health.threshold',
    """
    How many pool failures within the failure window trip the pool health circuit breaker. Once tripped,
    the pool is not routed to new guest requests until it recovers. Set to zero or less to disable
    the circuit breaker.
    """,
    per_entity=True,
    envvar='ARTEMIS_POOL_HEALTH_THRESHOLD',
    cast_from_str=int,
    default=3,
)

KNOB_POOL_HEALTH_WINDOW: Knob[int] = Knob(
    'route.pool.health.window',
    """
    How long, in seconds, do pool failures count towards tripping the pool health circuit breaker.
    """,
    per_entity=True,
    envvar='ARTEMIS_POOL_HEALTH_WINDOW',
    cast_from_str=int,
    default=300,
)

KNOB_POOL_HEALTH_COOLDOWN: Knob[int] = Knob(
    'route.pool.health.cooldown',
    """
    How long, in seconds, does the pool health circuit breaker stay open before letting a probe guest request
    through. Every failed probe doubles the cooldown, up to `route.pool.health.cooldown-max`.
    """,
    per_entity=True,
    envvar='ARTEMIS_POOL_HEALTH_COOLDOWN',
    cast_from_str=int,
    default=300,
)

KNOB_POOL_HEALTH_COOLDOWN_MAX: Knob[int] = Knob(
    'route.pool.health.cooldown-max',
    """
    The maximum cooldown, in seconds, of the pool health circuit breaker, no matter how many probes failed.
    """,
    per_entity=True,
    envvar='ARTEMIS_POOL_HEALTH_COOLDOWN_MAX',
    cast_from_str=int,
    default=3600,
)

KNOB_POOL_HEALTH_PROBE_TIMEOUT: Knob[int] = Knob(
    'route.pool.health.probe-timeout',
    """
    How long, in seconds, to wait for the outcome of a probe guest request before allowing another one.
    This is a safety net - the probe lock is released as soon as the probe succeeds or fails.
    Set to zero or less to not limit the number of probes at all.
    """,
    per_entity=True,
    envvar='ARTEMIS_POOL_HEALTH_PROBE_TIMEOUT',
    cast_from_str=int,
    default=600,
)


class PoolHealthState(enum.Enum):
    """
    State of the pool health circuit breaker.
    """

    #: The pool is healthy, and routable.
    CLOSED = 'closed'

    #: The pool failed too many times, and is not routable.
    OPEN = 'open'

    #: The pool may have recovered, and a single probe guest request is allowed to find out.
    HALF_OPEN = 'half-open'


@dataclasses.dataclass(frozen=True)
class _Config:
    """
    Values of the pool health knobs for a single pool.
    """

    threshold: int
    window: int
    cooldown: int
    cooldown_max: int
    probe_timeout: int

    @property
    def enabled(self) -> bool:
        # Zero or negative threshold disables the breaker.
        return self.threshold > 0

    @property
    def probe_lock_enabled(self) -> bool:
        # Zero or negative timeout disables the probe lock, allowing any number of concurrent probes.
        return self.probe_timeout > 0

    @property
    def state_ttl(self) -> int:
        # A breaker nobody probes forgets its state after this time, and the pool becomes routable again.
        return max(self.cooldown_max + max(self.probe_timeout, 0) + self.window, 1)


@dataclasses.dataclass(frozen=True)
class _StoredState:
    """
    The breaker state as stored in the cache, before deriving the half-open state from the cooldown.
    """

    state: PoolHealthState
    opened_at: Optional[float] = None
    cooldown: Optional[int] = None

    @classmethod
    def load(cls, cache: redis.Redis, poolname: str) -> '_StoredState':
        raw = cast(dict[bytes, bytes], cache.hgetall(_key_state(poolname)))

        if not raw:
            return cls(state=PoolHealthState.CLOSED)

        # A breaker with a broken state must not make the pool unroutable: rather fail open.
        try:
            state = PoolHealthState(raw[b'state'].decode())

            if state is PoolHealthState.CLOSED:
                return cls(state=state)

            return cls(state=state, opened_at=float(raw[b'opened-at']), cooldown=int(raw[b'cooldown']))

        except (KeyError, ValueError):
            return cls(state=PoolHealthState.CLOSED)

    def effective(self, now: float) -> PoolHealthState:
        if self.state is not PoolHealthState.OPEN or self.opened_at is None or self.cooldown is None:
            return self.state

        if now - self.opened_at >= self.cooldown:
            return PoolHealthState.HALF_OPEN

        return PoolHealthState.OPEN


def _load_config(session: sqlalchemy.orm.session.Session, poolname: str) -> Result[_Config, Failure]:
    values: dict[str, int] = {}

    for field, knob in (
        ('threshold', KNOB_POOL_HEALTH_THRESHOLD),
        ('window', KNOB_POOL_HEALTH_WINDOW),
        ('cooldown', KNOB_POOL_HEALTH_COOLDOWN),
        ('cooldown_max', KNOB_POOL_HEALTH_COOLDOWN_MAX),
        ('probe_timeout', KNOB_POOL_HEALTH_PROBE_TIMEOUT),
    ):
        r_value = knob.get_value(session=session, entityname=poolname)

        if r_value.is_error:
            return Error(Failure.from_failure('failed to load pool health knob', r_value.unwrap_error()))

        values[field] = r_value.unwrap()

    values['cooldown'] = min(values['cooldown'], values['cooldown_max'])

    return Ok(_Config(**values))


def _key_failures(poolname: str) -> str:
    return f'health.pool.{poolname}:failures'


def _key_state(poolname: str) -> str:
    return f'health.pool.{poolname}:state'


def _key_probe(poolname: str) -> str:
    return f'health.pool.{poolname}:probe'


def _decode(value: Optional[bytes]) -> Optional[str]:
    return value.decode() if isinstance(value, bytes) else value


def _fail_open(fn: Callable[P, Result[T, Failure]]) -> Callable[P, Result[T, Failure]]:
    """
    Turn any exception raised by the breaker, e.g. a cache connection error, into an error result.

    The breaker must never break routing or the task reporting a pool failure or success, and its callers already
    handle error results by failing open.
    """

    @functools.wraps(fn)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> Result[T, Failure]:
        try:
            return fn(*args, **kwargs)

        except Exception as exc:
            return Error(Failure.from_exc('pool health circuit breaker crashed', exc))

    return wrapper


class PoolHealth:
    """
    The pool health circuit breaker state, stored in the cache.

    Since the breaker state is derived from, and maintained by, many concurrent workers, it is stored
    in the cache rather than in the database, and is not replicated into the database or metrics beyond
    log messages and routing reports.
    """

    @staticmethod
    def _trip(
        logger: gluetool.log.ContextAdapter,
        cache: redis.Redis,
        config: _Config,
        poolname: str,
        cooldown: int,
        now: float,
        reason: str,
    ) -> None:
        key_state = _key_state(poolname)

        pipeline = cache.pipeline(transaction=True)
        pipeline.hset(
            key_state,
            mapping={
                'state': PoolHealthState.OPEN.value,
                'opened-at': now,
                'cooldown': cooldown,
            },
        )
        pipeline.expire(key_state, config.state_ttl)
        # A new trip invalidates any probe that may be in flight.
        pipeline.delete(_key_probe(poolname))
        pipeline.execute()

        logger.warning(f'pool health circuit breaker tripped: {reason}, cooldown {cooldown} seconds')

    @staticmethod
    @_fail_open
    @with_context
    def record_failure(
        poolname: str,
        guestname: str,
        *,
        cause: Optional[str] = None,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        cache: redis.Redis,
    ) -> Result[PoolHealthState, Failure]:
        """
        Record a pool failure, and trip the breaker when there are too many of them within the failure window,
        or when the failing guest request was the probe.

        :param poolname: name of the pool that failed.
        :param guestname: name of the guest request whose provisioning failed.
        :param cause: optional description of the failure, for debugging.
        :returns: either a valid result, the state of the breaker, or an error with a :py:class:`Failure`
            describing the problem.
        """

        r_config = _load_config(session, poolname)

        if r_config.is_error:
            return Error(r_config.unwrap_error())

        config = r_config.unwrap()

        if not config.enabled:
            return Ok(PoolHealthState.CLOSED)

        now = time.time()

        key_failures = _key_failures(poolname)

        stored = _StoredState.load(cache, poolname)
        state = stored.effective(now)
        probe = _decode(cast(Optional[bytes], cache.get(_key_probe(poolname))))

        # Record the failure, drop the failures older than the failure window, and keep the failure log
        # around for only a bit longer than the failures may matter.
        pipeline = cache.pipeline(transaction=True)
        pipeline.zadd(key_failures, {f'{now:.6f}:{cause or "unknown"}:{uuid.uuid4().hex[:8]}': now})
        pipeline.zremrangebyscore(key_failures, '-inf', now - config.window)
        pipeline.expire(key_failures, max(config.window * 2, 1))
        pipeline.zcard(key_failures)
        failure_count = cast(int, pipeline.execute()[-1])

        # Failures while the breaker is open come from guest requests routed to the pool before it tripped.
        # They do not extend the cooldown.
        if state is PoolHealthState.OPEN:
            return Ok(PoolHealthState.OPEN)

        previous_cooldown = stored.cooldown if stored.cooldown is not None else config.cooldown
        backed_off_cooldown = min(previous_cooldown * 2, config.cooldown_max)

        # A failed probe re-opens the breaker no matter how many failures are in the window.
        if state is PoolHealthState.HALF_OPEN and (not config.probe_lock_enabled or probe == guestname):
            PoolHealth._trip(logger, cache, config, poolname, backed_off_cooldown, now, 'probe failed')

            return Ok(PoolHealthState.OPEN)

        if failure_count < config.threshold:
            return Ok(state)

        PoolHealth._trip(
            logger,
            cache,
            config,
            poolname,
            backed_off_cooldown if state is PoolHealthState.HALF_OPEN else config.cooldown,
            now,
            f'{failure_count} failures in the last {config.window} seconds',
        )

        return Ok(PoolHealthState.OPEN)

    @staticmethod
    @_fail_open
    @with_context
    def record_success(
        poolname: str,
        guestname: str,
        *,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        cache: redis.Redis,
    ) -> Result[PoolHealthState, Failure]:
        """
        Record a successfully provisioned guest request. When the guest request was the probe, the breaker closes.

        Successes of other guest requests do not change the breaker: they were routed to the pool before it tripped,
        and do not prove the pool recovered. Neither do they clear the failure log of a closed breaker, failures
        leave the failure window on their own.

        :param poolname: name of the pool that succeeded.
        :param guestname: name of the guest request that was provisioned.
        :returns: either a valid result, the state of the breaker, or an error with a :py:class:`Failure`
            describing the problem.
        """

        r_config = _load_config(session, poolname)

        if r_config.is_error:
            return Error(r_config.unwrap_error())

        config = r_config.unwrap()

        if not config.enabled:
            return Ok(PoolHealthState.CLOSED)

        state = _StoredState.load(cache, poolname).effective(time.time())

        if state is not PoolHealthState.HALF_OPEN:
            return Ok(state)

        if config.probe_lock_enabled:
            probe = _decode(cast(Optional[bytes], cache.get(_key_probe(poolname))))

            if probe != guestname:
                return Ok(state)

        cache.delete(
            _key_failures(poolname),
            _key_state(poolname),
            _key_probe(poolname),
        )

        logger.info('pool health circuit breaker closed, pool is routable again')

        return Ok(PoolHealthState.CLOSED)

    @staticmethod
    @_fail_open
    @with_context
    def get_state(
        poolname: str,
        *,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        cache: redis.Redis,
    ) -> Result[PoolHealthState, Failure]:
        """
        Resolve the current state of the breaker.

        :param poolname: name of the pool.
        :returns: either a valid result, the state of the breaker, or an error with a :py:class:`Failure`
            describing the problem.
        """

        r_threshold = KNOB_POOL_HEALTH_THRESHOLD.get_value(session=session, entityname=poolname)

        if r_threshold.is_error:
            return Error(r_threshold.unwrap_error())

        # Zero or negative threshold disables the breaker.
        if r_threshold.unwrap() <= 0:
            return Ok(PoolHealthState.CLOSED)

        return Ok(_StoredState.load(cache, poolname).effective(time.time()))

    @staticmethod
    @_fail_open
    @with_context
    def get_probe(
        poolname: str,
        *,
        logger: gluetool.log.ContextAdapter,
        cache: redis.Redis,
    ) -> Result[Optional[str], Failure]:
        """
        Find out which guest request, if any, is probing the pool.

        :param poolname: name of the pool.
        :returns: either a valid result, the name of the probing guest request or ``None``, or an error with
            a :py:class:`Failure` describing the problem.
        """

        return Ok(_decode(cast(Optional[bytes], cache.get(_key_probe(poolname)))))

    @staticmethod
    @_fail_open
    @with_context
    def claim_probe(
        poolname: str,
        guestname: str,
        *,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        cache: redis.Redis,
    ) -> Result[bool, Failure]:
        """
        Claim the right to probe a half-open pool with the given guest request, once the request is being dispatched
        to the pool.

        Only one probe may be in flight at a time: while its outcome is unknown, other guest requests
        are not routed to the pool. The lock is released when the probe succeeds or fails, or when it runs out
        of time.

        :param poolname: name of the pool to probe.
        :param guestname: name of the guest request dispatched to the pool.
        :returns: either a valid result, ``True`` when the guest request may be dispatched to the pool - the pool
            is not half-open, or the guest request is the probe - or an error with a :py:class:`Failure`
            describing the problem.
        """

        r_config = _load_config(session, poolname)

        if r_config.is_error:
            return Error(r_config.unwrap_error())

        config = r_config.unwrap()

        if not config.enabled or not config.probe_lock_enabled:
            return Ok(True)

        if _StoredState.load(cache, poolname).effective(time.time()) is not PoolHealthState.HALF_OPEN:
            return Ok(True)

        key_probe = _key_probe(poolname)

        if cache.set(key_probe, guestname, nx=True, ex=config.probe_timeout):
            logger.info('probing pool health circuit breaker')

            return Ok(True)

        # A rescheduled probe may claim its probe again.
        return Ok(_decode(cast(Optional[bytes], cache.get(key_probe))) == guestname)


def record_pool_failure(logger: gluetool.log.ContextAdapter, poolname: str, guestname: str, cause: str) -> None:
    """
    Record a pool failure for the pool health circuit breaker.

    The tracking itself must never break the task reporting the failure, therefore issues with the tracking
    are only logged.

    :param logger: logger to use for logging.
    :param poolname: name of the pool that failed.
    :param guestname: name of the guest request whose provisioning failed.
    :param cause: description of the failure.
    """

    r_state = PoolHealth.record_failure(poolname, guestname, cause=cause)

    if r_state.is_error:
        r_state.unwrap_error().log(logger.warning, label='failed to record pool failure for the health breaker')


def record_pool_success(logger: gluetool.log.ContextAdapter, poolname: str, guestname: str) -> None:
    """
    Record a successfully provisioned guest request for the pool health circuit breaker.

    The tracking itself must never break the task reporting the success, therefore issues with the tracking
    are only logged.

    :param logger: logger to use for logging.
    :param poolname: name of the pool that succeeded.
    :param guestname: name of the guest request that was provisioned.
    """

    r_state = PoolHealth.record_success(poolname, guestname)

    if r_state.is_error:
        r_state.unwrap_error().log(logger.warning, label='failed to record pool success for the health breaker')
