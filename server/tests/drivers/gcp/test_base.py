# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

from unittest.mock import MagicMock

import gluetool.log
import pytest
from google.cloud import compute_v1

import tft.artemis.drivers.gcp
import tft.artemis.knobs

from ... import MockPatcher


@pytest.fixture(name='gcp_pool', scope='function')
def fixture_gcp_pool(logger: gluetool.log.ContextAdapter) -> tft.artemis.drivers.gcp.GCPDriver:
    return tft.artemis.drivers.gcp.GCPDriver(
        logger,
        'dummy-gcp-pool',
        {
            'project': 'dummy-project',
            'zone': 'dummy-zone',
            'service-account-info': {
                'type': 'service_account',
                'project_id': 'dummy-project',
            },
        },
    )


def test_list_instances_timeout(
    logger: gluetool.log.ContextAdapter,
    gcp_pool: tft.artemis.drivers.gcp.GCPDriver,
    mockpatch: MockPatcher,
) -> None:
    mock_client_class = mockpatch(compute_v1.InstancesClient, 'from_service_account_info')
    mock_client_class.return_value = MagicMock()
    mock_client_class.return_value.list.return_value = []

    r_instances = gcp_pool.list_instances(logger)

    assert r_instances.is_ok

    assert mock_client_class.return_value.list.call_args.kwargs['timeout'] == (
        tft.artemis.knobs.KNOB_HTTP_TIMEOUT.value
    )
