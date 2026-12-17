# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

from unittest.mock import MagicMock

import gluetool.log
import keystoneauth1.session

import tft.artemis.drivers.openstack
import tft.artemis.knobs

from ... import MockPatcher


def test_login_session_timeout(
    logger: gluetool.log.ContextAdapter,
    openstack_pool: tft.artemis.drivers.openstack.OpenStackDriver,
    mockpatch: MockPatcher,
) -> None:
    mock_session_class = mockpatch(keystoneauth1.session, 'Session')
    mock_session_class.return_value = MagicMock()

    r_session = openstack_pool.login_session(logger)

    assert r_session.is_ok

    assert mock_session_class.call_args.kwargs['timeout'] == tft.artemis.knobs.KNOB_HTTP_TIMEOUT.value
