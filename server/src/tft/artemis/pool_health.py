# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

"""
Per-pool health tracking, in the shape of a circuit breaker.

When a pool reports too many failures within a window, the breaker *opens*, and the pool is not routed to new guest
requests. Once the cooldown passes, the breaker becomes *half-open*: a single guest request - the *probe* - may be
routed to the pool. When the probe finishes provisioning, the breaker *closes*; when the probe fails, the breaker
opens again with a doubled cooldown.

The state lives in the cache, in plain keys whose expiration drives the transitions:

* ``health.pool.<poolname>.failures`` - failures within the current window, expires after the window.
* ``health.pool.<poolname>.open`` - exists while the breaker is open, expires after the cooldown.
* ``health.pool.<poolname>.tripped`` - the last cooldown, exists while the breaker is open or half-open. When it
  expires without any probe taking place, the breaker closes.
* ``health.pool.<poolname>.probe`` - name of the probing guest request, expires after the probe timeout.

The breaker never stands in the way when it cannot work: any error is logged, and the pool is considered healthy.
"""

import enum
import functools
from collections.abc import Callable
from typing import Concatenate, Optional, ParamSpec, TypeVar, cast

import gluetool.log
import redis
import sqlalchemy.orm.session

from . import Failure, context
from .knobs import Knob

P = ParamSpec('P')
T = TypeVar('T')


KNOB_POOL_HEALTH_THRESHOLD: Knob[int] = Knob(
    'route.pool.health.threshold',
    """
    How many pool failures within the failure window open the pool health circuit breaker. Set to zero or less
    to disable the circuit breaker.
    """,
    per_entity=True,
    envvar='ARTEMIS_ROUTE_POOL_HEALTH_THRESHOLD',
    cast_from_str=int,
    default=3,
)

KNOB_POOL_HEALTH_WINDOW: Knob[int] = Knob(
    'route.pool.health.window',
    'How long, in seconds, do pool failures count towards opening the pool health circuit breaker.',
    per_entity=True,
    envvar='ARTEMIS_ROUTE_POOL_HEALTH_WINDOW',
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
    envvar='ARTEMIS_ROUTE_POOL_HEALTH_COOLDOWN',
    cast_from_str=int,
    default=300,
)

KNOB_POOL_HEALTH_COOLDOWN_MAX: Knob[int] = Knob(
    'route.pool.health.cooldown-max',
    'The maximum cooldown, in seconds, of the pool health circuit breaker.',
    per_entity=True,
    envvar='ARTEMIS_ROUTE_POOL_HEALTH_COOLDOWN_MAX',
    cast_from_str=int,
    default=3600,
)

KNOB_POOL_HEALTH_PROBE_TIMEOUT: Knob[int] = Knob(
    'route.pool.health.probe-timeout',
    """
    How long, in seconds, to wait for the probe guest request to finish provisioning before letting another guest
    request probe the pool.
    """,
    per_entity=True,
    envvar='ARTEMIS_ROUTE_POOL_HEALTH_PROBE_TIMEOUT',
    cast_from_str=int,
    default=1800,
)


class PoolHealthState(enum.Enum):
    CLOSED = 'closed'
    OPEN = 'open'
    HALF_OPEN = 'half-open'


_States = dict[str, tuple[PoolHealthState, Optional[str]]]


class _KnobError(Exception):
    def __init__(self, failure: Failure) -> None:
        super().__init__(failure.message)

        self.failure = failure


def _knob(knob: Knob[int], session: sqlalchemy.orm.session.Session, poolname: str) -> int:
    r_value = knob.get_value(session=session, entityname=poolname)

    if r_value.is_error:
        raise _KnobError(r_value.unwrap_error())

    return r_value.unwrap()


def _keys(poolname: str) -> tuple[str, str, str, str]:
    """
    :returns: names of ``failures``, ``open``, ``tripped`` and ``probe`` keys of the given pool.
    """

    failures, open_, tripped, probe = (
        f'health.pool.{poolname}.{name}' for name in ('failures', 'open', 'tripped', 'probe')
    )

    return failures, open_, tripped, probe


def _cache() -> redis.Redis:
    return context.CACHE.get()


def _decode(value: Optional[bytes | str]) -> Optional[str]:
    return value.decode() if isinstance(value, bytes) else value


_LoggingFn = Callable[Concatenate[gluetool.log.ContextAdapter, P], T]


def _safe(default: T) -> Callable[[_LoggingFn[P, T]], _LoggingFn[P, T]]:
    """
    Never let the circuit breaker break the caller: log any error, and return the given default value instead.
    """

    def decorator(fn: _LoggingFn[P, T]) -> _LoggingFn[P, T]:
        @functools.wraps(fn)
        def wrapper(logger: gluetool.log.ContextAdapter, *args: P.args, **kwargs: P.kwargs) -> T:
            try:
                return fn(logger, *args, **kwargs)

            except _KnobError as exc:
                failure = exc.failure

            except Exception as exc:
                failure = Failure.from_exc('pool health circuit breaker crashed', exc)

            failure.handle(logger, label='pool health circuit breaker failed')

            return default

        return cast(_LoggingFn[P, T], wrapper)

    return decorator


@_safe(default=_States())
def get_states(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, poolnames: list[str]
) -> _States:
    """
    Resolve breaker states of given pools.

    :returns: mapping between pool names and tuples of breaker state and name of the probing guest request.
        Pools with a disabled breaker are omitted.
    """

    poolnames = [poolname for poolname in poolnames if _knob(KNOB_POOL_HEALTH_THRESHOLD, session, poolname) > 0]

    if not poolnames:
        return {}

    values = _cache().mget([key for poolname in poolnames for key in _keys(poolname)[1:]])
    states = _States()

    for i, poolname in enumerate(poolnames):
        open_, tripped, probe = values[i * 3 : i * 3 + 3]

        if open_ is not None:
            state = PoolHealthState.OPEN

        elif tripped is not None:
            state = PoolHealthState.HALF_OPEN

        else:
            state = PoolHealthState.CLOSED

        states[poolname] = (state, _decode(probe))

    return states


@_safe(default=None)
def record_failure(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    poolname: str,
    guestname: str,
    cause: str,
) -> None:
    """
    Record a pool failure, and open the breaker when the failure comes from the probe, or when there are too many
    failures within the window. Failures recorded while the breaker is already open are ignored.
    """

    threshold = _knob(KNOB_POOL_HEALTH_THRESHOLD, session, poolname)

    if threshold <= 0:
        return

    window = _knob(KNOB_POOL_HEALTH_WINDOW, session, poolname)
    key_failures, key_open, _, key_probe = _keys(poolname)

    pipeline = _cache().pipeline()
    pipeline.get(key_probe)
    pipeline.exists(key_open)
    pipeline.set(key_failures, 0, nx=True, ex=max(window, 1))
    pipeline.incr(key_failures)
    probe, is_open, _, failures = pipeline.execute()

    if is_open:
        return

    if _decode(probe) == guestname:
        _trip(logger, session, poolname, f'probe failed: {cause}')

    elif failures >= threshold:
        _trip(logger, session, poolname, f'{failures} failures in {window} seconds, the last one: {cause}')


def _trip(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, poolname: str, reason: str
) -> None:
    key_failures, key_open, key_tripped, key_probe = _keys(poolname)
    cache = _cache()

    previous = _decode(cache.get(key_tripped))
    cooldown = int(previous) * 2 if previous is not None else _knob(KNOB_POOL_HEALTH_COOLDOWN, session, poolname)
    cooldown = max(min(cooldown, _knob(KNOB_POOL_HEALTH_COOLDOWN_MAX, session, poolname)), 1)

    # Only one of concurrent workers gets to open the breaker.
    if not cache.set(key_open, cooldown, nx=True, ex=cooldown):
        return

    tripped_ttl = (
        cooldown
        + _knob(KNOB_POOL_HEALTH_PROBE_TIMEOUT, session, poolname)
        + _knob(KNOB_POOL_HEALTH_WINDOW, session, poolname)
    )

    pipeline = cache.pipeline()
    pipeline.set(key_tripped, cooldown, ex=max(tripped_ttl, 1))
    pipeline.delete(key_failures, key_probe)
    pipeline.execute()

    logger.warning(f'pool health circuit breaker opened for {cooldown} seconds: {reason}')


@_safe(default=None)
def record_success(logger: gluetool.log.ContextAdapter, poolname: str, guestname: str) -> None:
    """
    Record a guest request finishing its provisioning. When it was the probe, the breaker closes.
    """

    cache = _cache()
    keys = _keys(poolname)

    if _decode(cache.get(keys[3])) != guestname:
        return

    cache.delete(*keys)

    logger.info('pool health circuit breaker closed')


@_safe(default=True)
def claim_probe(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, poolname: str, guestname: str
) -> bool:
    """
    Make sure the guest request may be dispatched to the given pool. When the breaker is half-open, the guest request
    must become the probe - or be the probe already.

    :returns: ``True`` when the guest request may proceed with the pool, ``False`` otherwise.
    """

    if _knob(KNOB_POOL_HEALTH_THRESHOLD, session, poolname) <= 0:
        return True

    _, key_open, key_tripped, key_probe = _keys(poolname)
    cache = _cache()

    open_, tripped = cache.mget([key_open, key_tripped])

    if open_ is not None:
        return False

    if tripped is None:
        return True

    probe_timeout = _knob(KNOB_POOL_HEALTH_PROBE_TIMEOUT, session, poolname)

    if cache.set(key_probe, guestname, nx=True, ex=max(probe_timeout, 1)):
        logger.info('probing pool health circuit breaker')

        return True

    return _decode(cache.get(key_probe)) == guestname
