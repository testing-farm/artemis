# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

from typing import Any, Never, Optional, TypeAlias, override

import gluetool.log
import gluetool.utils
import sqlalchemy.orm.session
from gluetool.result import Error, Ok, Result
from returns.result import Result as _Result, Success as _Ok

from .. import Failure
from ..db import GuestRequest, Transaction
from . import (
    BaseConfigImageFilter,
    CommonErrorCauses,
    ConsoleUrlData,
    Instance,
    PoolData,
    PoolDriver,
    PoolImageInfo,
    PoolImageSSHInfo,
    ProvisioningProgress,
    ProvisioningState,
    ReleasePoolResourcesState,
    SerializedPoolResourcesIDs,
    create_error_cause_extractor,
)

LocalhostErrorCauses = CommonErrorCauses

error_cause_extractor = create_error_cause_extractor(LocalhostErrorCauses)

BackendImage: TypeAlias = Any
BackendInstance: TypeAlias = Any


class LocalhostDriver(
    PoolDriver[
        LocalhostErrorCauses,
        Instance,
        BackendInstance,
        # Spot instances not supported.
        Never,
        PoolImageInfo,
        BackendImage,
        BaseConfigImageFilter,
    ]
):
    """
    A dummy driver always "provisioning" a localhost for the given guest.
    """

    drivername = 'localhost'

    error_cause_extractor = staticmethod(error_cause_extractor)

    @override
    def _query_backend_images(
        self, logger: gluetool.log.ContextAdapter, filters: Optional[BaseConfigImageFilter] = None
    ) -> _Result[list[BackendImage], Failure]:
        return _Ok([])

    @override
    def fetch_pool_image_info(self) -> Result[list[PoolImageInfo], Failure]:
        return Ok([])

    @override
    def _do_construct_instance_from_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instance: BackendInstance,
    ) -> _Result[Instance, Failure]:
        # `Instance`-based workflow is not implemented by the driver
        raise NotImplementedError

    @override
    def _do_query_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[BackendInstance, Failure]:
        # `Instance`-based workflow is not implemented by the driver
        raise NotImplementedError

    @override
    def _do_query_backend_reserved_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstance], Failure]:
        # `Instance`-based workflow is not implemented by the driver
        raise NotImplementedError

    @override
    def _do_query_backend_reserved_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[BackendInstance], Failure]:
        # `Instance`-based workflow is not yet implemented by the driver
        raise NotImplementedError

    @override
    def acquire_guest(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        transaction: Transaction,
        guest_request: GuestRequest,
    ) -> Result[ProvisioningProgress, Failure]:
        self.log_acquisition_attempt(logger, transaction, guest_request)

        return Ok(
            ProvisioningProgress(
                state=ProvisioningState.COMPLETE, pool_data=PoolData(), address='127.0.0.1', ssh_info=PoolImageSSHInfo()
            )
        )

    @override
    def update_guest(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> Result[ProvisioningProgress, Failure]:
        return Ok(
            ProvisioningProgress(
                state=ProvisioningState.COMPLETE, pool_data=PoolData(), address='127.0.0.1', ssh_info=PoolImageSSHInfo()
            )
        )

    @override
    def release_guest(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        transaction: Transaction,
        guest_request: GuestRequest,
    ) -> Result[None, Failure]:
        """
        Release resources allocated for the guest back to the pool infrastructure.
        """

        return Ok(None)

    @override
    def release_pool_resources(
        self, logger: gluetool.log.ContextAdapter, raw_resources_ids: SerializedPoolResourcesIDs
    ) -> Result[ReleasePoolResourcesState, Failure]:
        return Ok(ReleasePoolResourcesState.RELEASED)

    @override
    def trigger_reboot(self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest) -> Result[None, Failure]:
        return Error(Failure('guest reboot not supported'))

    # The following are necessary implementations of abstract methods the driver does not have use for. They are
    # required, but we will remove them in the future.
    @override
    def acquire_console_url(
        self, logger: gluetool.log.ContextAdapter, guest: GuestRequest
    ) -> Result[ConsoleUrlData, Failure]:
        return Error(Failure('unsupported driver method', poolname=self.poolname, method='acquire_console_url'))


PoolDriver._drivers_registry['localhost'] = LocalhostDriver
