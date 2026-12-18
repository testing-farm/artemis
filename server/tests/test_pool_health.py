# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

from typing import Optional

import _pytest.monkeypatch
import gluetool.log
import pytest
import redis
import sqlalchemy.orm.session

from tft.artemis import pool_health
from tft.artemis.pool_health import PoolHealthState

from . import MockPatcher

POOL = 'dummy-pool'

KEY_FAILURES, KEY_OPEN, KEY_TRIPPED, KEY_PROBE = (
    f'health.pool.{POOL}.{name}' for name in ('failures', 'open', 'tripped', 'probe')
)


@pytest.fixture(autouse=True)
def _setup(schema_actual: None, cache: redis.Redis) -> None:
    pass


def _state(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session
) -> tuple[PoolHealthState, Optional[str]]:
    return pool_health.get_states(logger, session, [POOL])[POOL]


def _fail(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, count: int, guestname: str = 'guest'
) -> None:
    for _ in range(count):
        pool_health.record_failure(logger, session, POOL, guestname, 'test')


def _open(logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, cache: redis.Redis) -> None:
    """
    Open the breaker, and let its cooldown pass, making it half-open.
    """

    _fail(logger, session, 3)
    cache.delete(KEY_OPEN)


def test_trip(logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, cache: redis.Redis) -> None:
    _fail(logger, session, 2)

    assert _state(logger, session) == (PoolHealthState.CLOSED, None)

    _fail(logger, session, 1)

    assert _state(logger, session) == (PoolHealthState.OPEN, None)
    assert 290 < cache.ttl(KEY_OPEN) <= 300
    assert cache.get(KEY_FAILURES) is None

    # Failures while open do not extend the cooldown.
    _fail(logger, session, 10)

    assert cache.get(KEY_TRIPPED) == b'300'
    assert pool_health.claim_probe(logger, session, POOL, 'guest') is False


def test_probe(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, cache: redis.Redis
) -> None:
    _open(logger, session, cache)

    assert _state(logger, session) == (PoolHealthState.HALF_OPEN, None)

    assert pool_health.claim_probe(logger, session, POOL, 'guest1') is True
    assert pool_health.claim_probe(logger, session, POOL, 'guest2') is False
    assert pool_health.claim_probe(logger, session, POOL, 'guest1') is True
    assert _state(logger, session) == (PoolHealthState.HALF_OPEN, 'guest1')

    # Only the probe can close the breaker.
    pool_health.record_success(logger, POOL, 'guest2')

    assert _state(logger, session) == (PoolHealthState.HALF_OPEN, 'guest1')

    pool_health.record_success(logger, POOL, 'guest1')

    assert _state(logger, session) == (PoolHealthState.CLOSED, None)
    assert not cache.exists(KEY_FAILURES, KEY_OPEN, KEY_TRIPPED, KEY_PROBE)


def test_probe_failure(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    cache: redis.Redis,
    monkeypatch: _pytest.monkeypatch.MonkeyPatch,
) -> None:
    monkeypatch.setenv('ARTEMIS_ROUTE_POOL_HEALTH_COOLDOWN_MAX', '1000')

    _open(logger, session, cache)

    for expected_cooldown in (b'600', b'1000', b'1000'):
        assert pool_health.claim_probe(logger, session, POOL, 'probe') is True

        # A single failure of the probe re-opens the breaker, no matter the threshold.
        _fail(logger, session, 1, guestname='probe')

        assert _state(logger, session) == (PoolHealthState.OPEN, None)
        assert cache.get(KEY_TRIPPED) == expected_cooldown

        cache.delete(KEY_OPEN)


def test_success_keeps_failures(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, cache: redis.Redis
) -> None:
    _fail(logger, session, 2)

    # Other guest requests doing fine do not hide failures of the pool.
    pool_health.record_success(logger, POOL, 'guest')

    _fail(logger, session, 1)

    assert _state(logger, session)[0] is PoolHealthState.OPEN


def test_disabled(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    cache: redis.Redis,
    monkeypatch: _pytest.monkeypatch.MonkeyPatch,
) -> None:
    monkeypatch.setenv('ARTEMIS_ROUTE_POOL_HEALTH_THRESHOLD_dummy_pool', '0')

    _fail(logger, session, 10)

    assert pool_health.get_states(logger, session, [POOL]) == {}
    assert pool_health.claim_probe(logger, session, POOL, 'guest') is True
    assert not cache.exists(KEY_FAILURES, KEY_OPEN)


def test_concurrent_trip(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, cache: redis.Redis
) -> None:
    _open(logger, session, cache)

    # Another worker opened the breaker in the meantime: its cooldown must not be overwritten.
    cache.set(KEY_OPEN, 42)
    pool_health._trip(logger, session, POOL, 'test')

    assert cache.get(KEY_OPEN) == b'42'
    assert cache.get(KEY_TRIPPED) == b'300'


def test_fail_open(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, mockpatch: MockPatcher
) -> None:
    mock_cache = mockpatch(pool_health, '_cache').return_value
    mock_cache.mget.side_effect = mock_cache.get.side_effect = mock_cache.pipeline.side_effect = redis.ConnectionError(
        'dummy error'
    )

    assert pool_health.get_states(logger, session, [POOL]) == {}
    assert pool_health.claim_probe(logger, session, POOL, 'guest') is True

    pool_health.record_failure(logger, session, POOL, 'guest', 'test')
    pool_health.record_success(logger, POOL, 'guest')
