# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

from typing import Any
from unittest.mock import MagicMock

import gluetool.log
import pytest
import sqlalchemy.orm.session
from gluetool.result import Error, Ok

import tft.artemis
import tft.artemis.db
import tft.artemis.tasks.route_guest_request
from tft.artemis.pool_health import PoolHealth
from tft.artemis.routing_policies import PolicyRuling
from tft.artemis.tasks.route_guest_request import Workspace

from .. import MockPatcher


def cast_mock(obj: Any) -> MagicMock:
    assert isinstance(obj, MagicMock)

    return obj


@pytest.fixture(name='route_workspace')
def fixture_route_workspace(
    logger: gluetool.log.ContextAdapter,
    db: tft.artemis.db.DB,
    session: sqlalchemy.orm.session.Session,
    mockpatch: MockPatcher,
) -> Workspace:
    workspace = Workspace(logger, session, db, guestname='dummy-guest', task='route-guest-request')

    pool = MagicMock(name='dummy-pool', poolname='dummy-pool')

    def _load_guest_request(*args: Any, **kwargs: Any) -> None:
        workspace.gr = MagicMock(name='dummy-guest-request', guestname='dummy-guest', poolname='dummy-pool')

    def _load_pools(*args: Any, **kwargs: Any) -> None:
        workspace.pools = [pool]

    mockpatch(workspace, 'load_guest_request').side_effect = _load_guest_request
    mockpatch(workspace, 'load_pools').side_effect = _load_pools
    mockpatch(workspace, 'run_hook').return_value = Ok(PolicyRuling.from_pools([pool]))
    mockpatch(workspace, 'update_guest_state_and_request_task')
    mockpatch(workspace, '_reschedule')

    return workspace


def test_route_dispatches_probe(route_workspace: Workspace, mockpatch: MockPatcher) -> None:
    mock_claim_probe = mockpatch(PoolHealth, 'claim_probe')
    mock_claim_probe.return_value = Ok(True)

    route_workspace.run()

    mock_claim_probe.assert_called_once_with('dummy-pool', 'dummy-guest')
    cast_mock(route_workspace.update_guest_state_and_request_task).assert_called_once()
    cast_mock(route_workspace._reschedule).assert_not_called()


def test_route_reschedules_when_probe_busy(route_workspace: Workspace, mockpatch: MockPatcher) -> None:
    mockpatch(PoolHealth, 'claim_probe').return_value = Ok(False)

    route_workspace.run()

    cast_mock(route_workspace.update_guest_state_and_request_task).assert_not_called()
    cast_mock(route_workspace._reschedule).assert_called_once()


def test_route_dispatches_when_breaker_broken(route_workspace: Workspace, mockpatch: MockPatcher) -> None:
    mockpatch(PoolHealth, 'claim_probe').return_value = Error(tft.artemis.Failure('dummy failure'))

    route_workspace.run()

    cast_mock(route_workspace.update_guest_state_and_request_task).assert_called_once()
    cast_mock(route_workspace._reschedule).assert_not_called()
