# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

"""
Routing script, for picking suitable pools for a given guest request. It is called by Artemis every time it needs to
decide which pool to ask for the actual provisioning.

This script is supposed to be tailored according to the deployment needs: add, remove or change order of policies,
but you probably won't need to touch :py:func:`hook_ROUTE` - it's pretty generic, and simply runs what's in
:py:data:`POLICIES`. Change that list rather than the code, since the decisions should happen in policies.
"""

from typing import Any

import gluetool.log
import sqlalchemy

import tft.artemis.drivers.aws
import tft.artemis.drivers.azure
import tft.artemis.drivers.gcp
import tft.artemis.drivers.ibmcloud.power
import tft.artemis.drivers.ibmcloud.vpc
import tft.artemis.drivers.openstack
from tft.artemis.db import GuestRequest, Transaction
from tft.artemis.drivers import PoolDriver
from tft.artemis.routing_policies import (
    PolicyReturnType,
    create_preferrence_filter_by_driver_class,
    policy_can_acquire,
    policy_enough_resources,
    policy_match_pool_name,
    policy_most_free_addresses,
    policy_one_attempt_forgiving,
    policy_one_shot_only,
    policy_pool_enabled,
    policy_pool_health,
    policy_prefer_spot_instances,
    policy_supports_architecture,
    policy_supports_guest_logs,
    policy_timeout_reached,
    policy_use_only_when_addressed,
    policy_use_spot_instances,
    run_routing_policies,
)

#: If there are OpenStack pools still in the mix, then prefer these pools over the rest. If there are no OpenStack
#: pools allowed anymore, return the original list: *prefer*, not *use only*.
policy_prefer_openstack = create_preferrence_filter_by_driver_class(
    'prefer-openstack', tft.artemis.drivers.openstack.OpenStackDriver
)


#: If there are AWS pools still in the mix, then prefer these pools over the rest. If there are no AWS
#: pools allowed anymore, return the original list: *prefer*, not *use only*.
policy_prefer_aws = create_preferrence_filter_by_driver_class('prefer-aws', tft.artemis.drivers.aws.AWSDriver)


#: If there are cloud-backed pools still in the mix, then prefer these pools over more expensive pools (like Beaker).
#: If there are no cloud-backed pools available anymore, return the original list: *prefer*, not *use only*.
policy_prefer_clouds = create_preferrence_filter_by_driver_class(
    'prefer-clouds',
    tft.artemis.drivers.aws.AWSDriver,
    tft.artemis.drivers.azure.AzureDriver,
    tft.artemis.drivers.gcp.GCPDriver,
    tft.artemis.drivers.ibmcloud.power.IBMCloudPowerDriver,
    tft.artemis.drivers.ibmcloud.vpc.IBMCloudVPCDriver,
    tft.artemis.drivers.openstack.OpenStackDriver,
)


POLICIES = [
    policy_timeout_reached,
    policy_one_shot_only,
    policy_pool_enabled,
    policy_use_only_when_addressed,
    policy_match_pool_name,
    # Keep the pool health policy before `policy_can_acquire`: there is no point in asking a broken pool
    # whether it can acquire a guest request. Keep it after the addressing policies, so that a guest request
    # explicitly addressing a half-open pool may serve as its probe.
    policy_pool_health,
    policy_can_acquire,
    policy_supports_architecture,
    policy_supports_guest_logs,
    policy_use_spot_instances,
    policy_one_attempt_forgiving,
    policy_enough_resources,
    policy_prefer_clouds,
    policy_prefer_openstack,
    # or:
    # policy_prefer_aws,
    policy_prefer_spot_instances,
    policy_most_free_addresses,
    # or:
    # policy_least_crowded
]


def hook_ROUTE(  # noqa: N802
    *,
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    transaction: Transaction,
    guest_request: GuestRequest,
    pools: list[PoolDriver[Any, Any]],
) -> PolicyReturnType:
    return run_routing_policies(logger, session, transaction, guest_request, pools, POLICIES)
