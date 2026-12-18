# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import contextvars
import time

import _pytest.monkeypatch
import gluetool.log
import pytest
import redis
import sqlalchemy.orm.session
from gluetool.result import Error, Ok

import tft.artemis
import tft.artemis.context
import tft.artemis.pool_health
from tft.artemis.pool_health import PoolHealth, PoolHealthState

from . import MockPatcher

POOLNAME = 'dummy-pool'

KEY_FAILURES = f'health.pool.{POOLNAME}:failures'
KEY_STATE = f'health.pool.{POOLNAME}:state'
KEY_PROBE = f'health.pool.{POOLNAME}:probe'


@pytest.fixture(name='context')
def fixture_context(
    redis: None,
    session: sqlalchemy.orm.session.Session,
    schema_actual: None,
    monkeypatch: _pytest.monkeypatch.MonkeyPatch,
) -> None:
    mock_contextvar = contextvars.ContextVar('SESSION', default=session)  # noqa: B039

    monkeypatch.setattr(tft.artemis.context, 'SESSION', mock_contextvar)
    monkeypatch.setitem(
        tft.artemis.context.CONTEXT_PROVIDERS, ('session', sqlalchemy.orm.session.Session), mock_contextvar
    )


def _cache() -> redis.Redis:
    return tft.artemis.context.CACHE.get()


def _trip() -> None:
    for i in range(3):
        PoolHealth.record_failure(POOLNAME, f'guest-{i}', cause='test')

    assert PoolHealth.get_state(POOLNAME).unwrap() is PoolHealthState.OPEN


def _elapse_cooldown(monkeypatch: _pytest.monkeypatch.MonkeyPatch) -> None:
    """
    Simulate the real probe timeline: the cooldown has elapsed, and the failures that tripped the breaker
    have left the failure window.
    """

    _cache().hset(KEY_STATE, 'opened-at', time.time() - 10000)
    monkeypatch.setenv('ARTEMIS_POOL_HEALTH_WINDOW_dummy_pool', '0')

    assert PoolHealth.get_state(POOLNAME).unwrap() is PoolHealthState.HALF_OPEN


def test_pool_health_below_threshold(context: None) -> None:
    for i in range(2):
        r_state = PoolHealth.record_failure(POOLNAME, f'guest-{i}', cause='test')

        assert r_state.is_ok
        assert r_state.unwrap() is PoolHealthState.CLOSED

    r_state = PoolHealth.get_state(POOLNAME)

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.CLOSED


def test_pool_health_trips(context: None) -> None:
    for i in range(2):
        r_state = PoolHealth.record_failure(POOLNAME, f'guest-{i}', cause='test')

        assert r_state.is_ok
        assert r_state.unwrap() is PoolHealthState.CLOSED

    r_state = PoolHealth.record_failure(POOLNAME, 'guest-2', cause='test')

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.OPEN

    r_state = PoolHealth.get_state(POOLNAME)

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.OPEN


def test_pool_health_failures_do_not_collide(context: None, monkeypatch: _pytest.monkeypatch.MonkeyPatch) -> None:
    # Failures recorded at the very same moment, with the same cause, must all count.
    monkeypatch.setattr(time, 'time', lambda: 1000000.0)

    for _ in range(3):
        PoolHealth.record_failure(POOLNAME, 'guest', cause='test')

    assert _cache().zcard(KEY_FAILURES) == 3


def test_pool_health_failures_while_open_do_not_back_off(context: None) -> None:
    _trip()

    assert _cache().hget(KEY_STATE, 'cooldown') == b'300'

    for i in range(10):
        r_state = PoolHealth.record_failure(POOLNAME, f'late-guest-{i}', cause='test')

        assert r_state.is_ok
        assert r_state.unwrap() is PoolHealthState.OPEN

    assert _cache().hget(KEY_STATE, 'cooldown') == b'300'


def test_pool_health_initial_cooldown_clamped(context: None, monkeypatch: _pytest.monkeypatch.MonkeyPatch) -> None:
    monkeypatch.setenv('ARTEMIS_POOL_HEALTH_COOLDOWN_dummy_pool', '7200')

    _trip()

    assert _cache().hget(KEY_STATE, 'cooldown') == b'3600'


def test_pool_health_recovery(context: None, monkeypatch: _pytest.monkeypatch.MonkeyPatch) -> None:
    _trip()
    _elapse_cooldown(monkeypatch)

    r_probe = PoolHealth.claim_probe(POOLNAME, 'probe-guest')

    assert r_probe.is_ok
    assert r_probe.unwrap() is True

    r_holder = PoolHealth.get_probe(POOLNAME)

    assert r_holder.is_ok
    assert r_holder.unwrap() == 'probe-guest'

    # While the probe is in flight, no other probe is allowed...
    r_probe = PoolHealth.claim_probe(POOLNAME, 'another-guest')

    assert r_probe.is_ok
    assert r_probe.unwrap() is False

    # ... but the probe itself may claim it again, e.g. when rescheduled.
    r_probe = PoolHealth.claim_probe(POOLNAME, 'probe-guest')

    assert r_probe.is_ok
    assert r_probe.unwrap() is True

    # A success of a guest request other than the probe does not close the breaker.
    r_state = PoolHealth.record_success(POOLNAME, 'another-guest')

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.HALF_OPEN

    # A successful probe closes the breaker.
    r_state = PoolHealth.record_success(POOLNAME, 'probe-guest')

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.CLOSED

    r_state = PoolHealth.get_state(POOLNAME)

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.CLOSED

    assert _cache().exists(KEY_FAILURES, KEY_STATE, KEY_PROBE) == 0


def test_pool_health_probe_failure_backs_off(context: None, monkeypatch: _pytest.monkeypatch.MonkeyPatch) -> None:
    _trip()

    assert _cache().hget(KEY_STATE, 'cooldown') == b'300'

    _elapse_cooldown(monkeypatch)

    assert PoolHealth.claim_probe(POOLNAME, 'probe-guest').unwrap() is True

    # A failed probe re-opens the breaker, doubles the cooldown, and releases the probe lock - even though
    # the failure window holds just the probe's own failure.
    r_state = PoolHealth.record_failure(POOLNAME, 'probe-guest', cause='test')

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.OPEN

    assert _cache().hget(KEY_STATE, 'cooldown') == b'600'
    assert _cache().exists(KEY_PROBE) == 0

    # The back-off is capped.
    for _ in range(5):
        _elapse_cooldown(monkeypatch)

        assert PoolHealth.claim_probe(POOLNAME, 'probe-guest').unwrap() is True

        PoolHealth.record_failure(POOLNAME, 'probe-guest', cause='test')

    assert _cache().hget(KEY_STATE, 'cooldown') == b'3600'


def test_pool_health_non_probe_failure_while_half_open(
    context: None, monkeypatch: _pytest.monkeypatch.MonkeyPatch
) -> None:
    _trip()
    _elapse_cooldown(monkeypatch)

    assert PoolHealth.claim_probe(POOLNAME, 'probe-guest').unwrap() is True

    # A single failure of a guest request routed to the pool before it tripped does not re-open the breaker.
    r_state = PoolHealth.record_failure(POOLNAME, 'late-guest', cause='test')

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.HALF_OPEN
    assert _cache().get(KEY_PROBE) == b'probe-guest'


def test_pool_health_success_while_closed_keeps_failures(context: None) -> None:
    for i in range(2):
        PoolHealth.record_failure(POOLNAME, f'guest-{i}', cause='test')

    # Other guest requests provisioned successfully do not hide a partial outage.
    r_state = PoolHealth.record_success(POOLNAME, 'healthy-guest')

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.CLOSED

    r_state = PoolHealth.record_failure(POOLNAME, 'guest-2', cause='test')

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.OPEN


def test_pool_health_failure_window(context: None, monkeypatch: _pytest.monkeypatch.MonkeyPatch) -> None:
    # Failures that are older than the window do not count towards the threshold.
    monkeypatch.setenv('ARTEMIS_POOL_HEALTH_WINDOW_dummy_pool', '0')

    for i in range(10):
        r_state = PoolHealth.record_failure(POOLNAME, f'guest-{i}', cause='test')

        assert r_state.is_ok
        assert r_state.unwrap() is PoolHealthState.CLOSED

    r_state = PoolHealth.get_state(POOLNAME)

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.CLOSED


def test_pool_health_disabled(context: None, monkeypatch: _pytest.monkeypatch.MonkeyPatch) -> None:
    monkeypatch.setenv('ARTEMIS_POOL_HEALTH_THRESHOLD_dummy_pool', '0')

    for i in range(10):
        r_state = PoolHealth.record_failure(POOLNAME, f'guest-{i}', cause='test')

        assert r_state.is_ok

    r_state = PoolHealth.get_state(POOLNAME)

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.CLOSED


def test_pool_health_probe_lock_disabled(context: None, monkeypatch: _pytest.monkeypatch.MonkeyPatch) -> None:
    _trip()
    _elapse_cooldown(monkeypatch)

    monkeypatch.setenv('ARTEMIS_POOL_HEALTH_PROBE_TIMEOUT_dummy_pool', '0')

    for guestname in ('guest-a', 'guest-b'):
        r_probe = PoolHealth.claim_probe(POOLNAME, guestname)

        assert r_probe.is_ok
        assert r_probe.unwrap() is True

    # Without the lock, any request is a probe, and any success closes the breaker.
    r_state = PoolHealth.record_success(POOLNAME, 'guest-b')

    assert r_state.is_ok
    assert r_state.unwrap() is PoolHealthState.CLOSED


def test_pool_health_claim_probe_when_not_half_open(context: None) -> None:
    # Closed pool: nothing to probe, dispatch may proceed.
    r_probe = PoolHealth.claim_probe(POOLNAME, 'dummy-guest')

    assert r_probe.is_ok
    assert r_probe.unwrap() is True
    assert _cache().exists(KEY_PROBE) == 0


def test_pool_health_cache_errors(context: None, mockpatch: MockPatcher) -> None:
    mockpatch(redis.Redis, 'hgetall').side_effect = redis.ConnectionError('dummy connection error')

    # Cache issues turn into error results rather than exceptions.
    r_state = PoolHealth.get_state(POOLNAME)

    assert r_state.is_error

    assert PoolHealth.record_failure(POOLNAME, 'dummy-guest', cause='test').is_error
    assert PoolHealth.record_success(POOLNAME, 'dummy-guest').is_error
    assert PoolHealth.claim_probe(POOLNAME, 'dummy-guest').is_error


def test_record_pool_helpers_ignore_tracking_errors(
    logger: gluetool.log.ContextAdapter, mockpatch: MockPatcher
) -> None:
    mock_record_failure = mockpatch(tft.artemis.pool_health.PoolHealth, 'record_failure')
    mock_record_failure.return_value = Error(tft.artemis.Failure('dummy failure'))

    mock_record_success = mockpatch(tft.artemis.pool_health.PoolHealth, 'record_success')
    mock_record_success.return_value = Error(tft.artemis.Failure('dummy failure'))

    # Issues with the tracking itself must not break the task reporting the failure or the success.
    tft.artemis.pool_health.record_pool_failure(logger, POOLNAME, 'dummy-guest', 'test')
    tft.artemis.pool_health.record_pool_success(logger, POOLNAME, 'dummy-guest')

    mock_record_failure.return_value = Ok(PoolHealthState.OPEN)
    mock_record_success.return_value = Ok(PoolHealthState.CLOSED)

    tft.artemis.pool_health.record_pool_failure(logger, POOLNAME, 'dummy-guest', 'test')
    tft.artemis.pool_health.record_pool_success(logger, POOLNAME, 'dummy-guest')

    mock_record_failure.assert_called_with(POOLNAME, 'dummy-guest', cause='test')
    mock_record_success.assert_called_with(POOLNAME, 'dummy-guest')
