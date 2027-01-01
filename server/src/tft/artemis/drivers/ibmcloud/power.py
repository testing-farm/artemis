# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import dataclasses
import datetime
import enum
import functools
import re
from collections.abc import Iterator, Sequence
from typing import Any, Optional, TypeAlias, TypedDict, cast, override

import gluetool.log
import sqlalchemy.orm.session
from gluetool.result import Error, Ok, Result
from returns.pipeline import is_successful
from returns.result import Failure as _Error, Result as _Result, Success as _Ok
from tmt.hardware import UNITS

from tft.artemis.drivers import (
    UNKNOWN_FLAVOR_NAME,
    CLISessionPermanentDir,
    PoolDriver,
    PoolImageCompatible,
    PoolImageInfo,
    create_tempfile,
)
from tft.artemis.drivers.ibmcloud import (
    IBMCloudDriver,
    IBMCloudFlavor,
    IBMCloudInstance,
    IBMCloudPoolData,
    IBMCloudPoolResourcesIDs,
    IBMCloudSession,
    InstanceCreationOutcome,
    InstanceCreationRequest,
)

from ... import Failure, JSONType
from ...db import GuestLog, GuestLogContentType, GuestLogState, GuestRequest, Transaction
from ...environment import Flavor, FlavorBoot
from ...knobs import Knob
from ...metrics import PoolMetrics, PoolNetworkResources, PoolResourcesMetrics, PoolResourcesUsage, ResourceType
from .. import (
    BaseConfigImageFilter,
    GuestLogUpdateProgress,
    PoolCapabilities,
    PoolImageSSHInfo,
    ProvisioningProgress,
    ProvisioningState,
    ReleasePoolResourcesState,
    SerializedPoolResourcesIDs,
    create_error_cause_extractor,
    guest_log_updater,
)
from .._image_flavor_filtering import (
    FilterReturnType,
    FilterRuling,
    image_flavor_filter,
)

KNOB_ENVIRONMENT_TO_IMAGE_MAPPING_FILEPATH: Knob[str] = Knob(
    'ibmcloud-power.mapping.environment-to-image.pattern-map.filepath',
    'Path to a pattern map file with environment to image mapping.',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_IBMCLOUD_POWER_ENVIRONMENT_TO_IMAGE_MAPPING_FILEPATH',
    cast_from_str=str,
    default='artemis-image-map-ibmcloud-power.yaml',
)

KNOB_ENVIRONMENT_TO_IMAGE_MAPPING_NEEDLE: Knob[str] = Knob(
    'ibmcloud-power.mapping.environment-to-image.pattern-map.needle',
    'A pattern for needle to match in environment to image mapping file.',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_IBMCLOUD_POWER_ENVIRONMENT_TO_IMAGE_MAPPING_NEEDLE',
    cast_from_str=str,
    default='{{ os.compose }}',
)

KNOB_CONSOLE_URL_EXPIRES: Knob[int] = Knob(
    'ibmcloud-power.console.url.expires',
    'How long, in seconds, it takes for a console url to be qualified as expired.',
    has_db=False,
    envvar='ARTEMIS_IBMCLOUD_POWER_CONSOLE_URL_EXPIRES',
    cast_from_str=int,
    default=300,
)

#: A type of instance description as provided by the output of the CLI ``pi instance get`` command.
BackendInstance: TypeAlias = dict[str, Any]


@dataclasses.dataclass
class IBMCloudPowerInstance(IBMCloudInstance):
    @override
    @functools.cached_property
    def is_pending(self) -> bool:
        return self.status == 'building'

    @override
    @functools.cached_property
    def is_ready(self) -> bool:
        return self.status == 'active'

    @override
    @functools.cached_property
    def is_error(self) -> bool:
        return self.status == 'error'


class BackendImage(TypedDict):
    name: str
    href: str
    imageID: str
    specifications: dict[str, Any]
    creationDate: str


class IBMCloudPowerErrorCauses(enum.Enum):
    # From CommonErrorCauses
    NONE = 'none'
    RESOURCE_METRICS_REFRESH_FAILED = 'resource-metrics-refresh-failed'
    FLAVOR_INFO_REFRESH_FAILED = 'flavor-info-refresh-failed'
    IMAGE_INFO_REFRESH_FAILED = 'image-info-refresh-failed'
    CLI_SESSION_FLOCK_FAILED = 'cli-session-flock-failed'

    # IBM Cloud Power specific
    MISSING_INSTANCE = 'missing-instance'
    INSTANCE_NOT_READY = 'instance-not-ready'
    UNEXPECTED_INSTANCE_STATE = 'unexpected-instance-state'


error_cause_extractor = create_error_cause_extractor(
    IBMCloudPowerErrorCauses,
    patterns={
        IBMCloudPowerErrorCauses.MISSING_INSTANCE: re.compile(r'pvm-instance does not exist'),
        IBMCloudPowerErrorCauses.INSTANCE_NOT_READY: re.compile(
            r'server is still initializing, wait a few minutes and try again'
        ),
    },
)


class IBMCloudPowerSession(IBMCloudSession):
    @override
    def _login(self, logger: gluetool.log.ContextAdapter) -> Result[None, Failure]:
        # Login can be reused from parent class as is but need to additionally set the target workspace

        login_result = super()._login(logger)
        if login_result.is_error:
            return login_result

        r_set_target_workspace = self._run_cmd(
            logger,
            ['pi', 'workspace', 'target', self.pool.pool_config['workspace-crn']],
            json_format=False,
            commandname='ibmcloud.workspace-target',
        )
        if r_set_target_workspace.is_error:
            return Error(Failure.from_failure('failed to set target workspace', r_set_target_workspace.unwrap_error()))

        return Ok(None)


@dataclasses.dataclass(repr=False)
class IBMCloudPowerPoolImageInfo(PoolImageInfo):
    # A super long identifier like
    # /pcloud/v1/cloud-instances/f60e5369884840cd85c1490f4fb506eb/images/b44fe39f-3ec4-4baa-ada5-cbd56acaec1d
    href: str


@image_flavor_filter
def filter_flavors_required_fields_defined(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pool: 'IBMCloudPowerDriver',
    guest_request: GuestRequest,
    image: PoolImageInfo,
    flavors: Sequence[IBMCloudFlavor],
) -> FilterReturnType[IBMCloudFlavor]:
    return Ok(
        FilterRuling.from_flavors(
            image,
            flavors,
            matcher=lambda flavor: flavor.cpu.processors is not None and flavor.cpu.threads_per_core is not None,
        )
    )


class IBMCloudPowerDriver(
    IBMCloudDriver[
        IBMCloudPowerErrorCauses,
        IBMCloudPowerPoolImageInfo,
        BackendImage,
        BaseConfigImageFilter,
        IBMCloudPowerInstance,
        BackendInstance,
        None,
    ]
):
    drivername = 'ibmcloud-power'

    image_info_class = IBMCloudPowerPoolImageInfo
    pool_data_class = IBMCloudPoolData

    error_cause_extractor = staticmethod(error_cause_extractor)

    _image_map_hook_name = 'IBMCLOUD_POWER_ENVIRONMENT_TO_IMAGE'

    _flavor_filter_hook_name = 'IBMCLOUD_POWER_FLAVOR_FILTERS'

    def __init__(
        self,
        logger: gluetool.log.ContextAdapter,
        poolname: str,
        pool_config: dict[str, Any],
    ) -> None:
        super().__init__(logger, poolname, pool_config)

    @override
    def _query_backend_flavors(self, logger: gluetool.log.ContextAdapter) -> _Result[list[None], Failure]:
        return _Ok([])

    def adjust_capabilities(self, capabilities: PoolCapabilities) -> _Result[PoolCapabilities, Failure]:
        capabilities.supports_hostnames = False
        capabilities.supports_confidential_computing = False
        capabilities.supports_native_post_install_script = True
        capabilities.supported_guest_logs = [
            ('console:interactive', GuestLogContentType.URL),
        ]

        return _Ok(capabilities)

    @override
    def _query_backend_images(
        self, logger: gluetool.log.ContextAdapter, filters: Optional[BaseConfigImageFilter] = None
    ) -> _Result[list[BackendImage], Failure]:
        with IBMCloudPowerSession(logger, self) as session:
            r_images_list = session.run(logger, ['pi', 'image', 'list', '--json'], commandname='ibmcloud.pi-image-list')

            if r_images_list.is_error:
                return _Error(Failure.from_failure('failed to fetch image information', r_images_list.unwrap_error()))

            images_list = cast(dict[str, Any], r_images_list.unwrap())

            if 'images' not in images_list:
                return _Error(Failure('Unexpected cli return, items key is missing', data=images_list))

            return _Ok(cast(list[BackendImage], images_list['images']))

    @override
    def fetch_pool_image_info(self) -> Result[list[IBMCloudPowerPoolImageInfo], Failure]:
        def _constructor(
            logger: gluetool.log.ContextAdapter, raw_image: BackendImage
        ) -> Iterator[Result[IBMCloudPowerPoolImageInfo, Failure]]:
            arch = raw_image['specifications']['architecture']

            # NOTE(ivasilev) ppc64 needs special treatment, as IBM had this brilliant idea to put both
            # ppc64 and ppc64le as `ppc64` and differentiate upon the value of `endianness` field..
            if arch == 'ppc64':
                arch = 'ppc64le' if raw_image['specifications']['endianness'] == 'little-endian' else 'ppc64'

            r_created_at = self.timestamp_to_datetime(raw_image['creationDate'])

            if not is_successful(r_created_at):
                yield Error(
                    Failure.from_failure(
                        'Could not parse image create timestamp', r_created_at.failure(), image=raw_image['imageID']
                    )
                )

                return

            yield Ok(
                IBMCloudPowerPoolImageInfo(
                    href=raw_image['href'],
                    id=raw_image['imageID'],
                    name=raw_image['name'],
                    arch=arch,
                    boot=FlavorBoot(),
                    ssh=PoolImageSSHInfo(),
                    supports_kickstart=False,
                    compatible=PoolImageCompatible(),
                    created_at=r_created_at.unwrap(),
                )
            )

        return self._construct_pool_image_infos(self.logger, self._query_backend_images, _constructor)

    def fetch_pool_resources_metrics(
        self, logger: gluetool.log.ContextAdapter
    ) -> Result[PoolResourcesMetrics, Failure]:
        r_resources = super().fetch_pool_resources_metrics(logger)

        if r_resources.is_error:
            return Error(r_resources.unwrap_error())

        resources = r_resources.unwrap()

        subnet_id = self.pool_config['subnet-id']

        with IBMCloudPowerSession(logger, self) as session:
            # Resource usage - instances and flavors
            def _fetch_instances(logger: gluetool.log.ContextAdapter) -> Result[list[BackendInstance], Failure]:
                r_backend_instances = self._query_backend_instances_sessionless(logger, session=session)

                if not is_successful(r_backend_instances):
                    return Error(r_backend_instances.failure())

                backend_instances: list[BackendInstance] = []

                for backend_instance in r_backend_instances.unwrap():
                    # To get network details need to additionally get instance details
                    r_backend_instance = self._query_backend_instance_sessionless(
                        logger, backend_instance['id'], session=session
                    )

                    if not is_successful(r_backend_instance):
                        return Error(r_backend_instance.failure())

                    backend_instance = r_backend_instance.unwrap()

                    # Error instances carry no network information, so they would be dropped by the
                    # pool-network filter below. Let's account for them here and skip any further processing, they
                    # should not be counted towards used resources anyway.
                    if backend_instance.get('status', '').lower() == 'error':
                        resources.usage.inc_instances(backend_instance.get('status'))
                        continue

                    # Filter out instances not on pool network.
                    if subnet_id not in backend_instance['networkIDs']:
                        continue

                    backend_instances.append(backend_instance)

                return Ok(backend_instances)

            r_instances_with_flavors = self.get_instances_with_flavor_tags_names(logger, 'pvm-instance')

            if r_instances_with_flavors.is_error:
                return Error(r_instances_with_flavors.unwrap_error())

            instances_with_flavors = r_instances_with_flavors.unwrap()

            def _update_instance_usage(
                logger: gluetool.log.ContextAdapter,
                usage: PoolResourcesUsage,
                raw_instance: dict[str, Any],
                flavor: Optional[Flavor],
            ) -> Result[None, Failure]:
                assert usage.cores is not None  # narrow type
                assert usage.memory is not None  # narrow type

                usage.inc_instances(raw_instance.get('status'))

                usage.cores += int(raw_instance.get('virtualCores', {}).get('assigned', 0))
                # Instance memory is in GB
                usage.memory += UNITS.Quantity(raw_instance['memory'], UNITS.gigabytes).to('bytes').magnitude

                # Record actual flavor used. A tagged instance whose flavor is no longer in the cache
                # (e.g. the flavor was dropped from configuration) still has its real name in the
                # mapping, so prefer that over the UNKNOWN_FLAVOR_NAME sentinel.
                usage.record_flavor(
                    flavor.name
                    if flavor
                    else instances_with_flavors.get(raw_instance['serverName'], UNKNOWN_FLAVOR_NAME)
                )

                return Ok(None)

            r_instances_usage = self.do_fetch_pool_resources_metrics_flavor_usage(
                logger,
                resources.usage,
                _fetch_instances,
                lambda raw_instance: instances_with_flavors.get(raw_instance['serverName'], UNKNOWN_FLAVOR_NAME),
                _update_instance_usage,
            )

            if r_instances_usage.is_error:
                return Error(r_instances_usage.unwrap_error())

            # Get pool network metrics
            r_show_network = session.run(
                logger, ['pi', 'subnet', 'get', subnet_id, '--json'], commandname='ibmcloud.power.show-network'
            )
            if r_show_network.is_error:
                return Error(Failure.from_failure('Could not get network metrics', r_show_network.unwrap_error()))

            network = cast(dict[str, Any], r_show_network.unwrap())

            resources.limits.networks[subnet_id] = PoolNetworkResources(addresses=network['ipAddressMetrics']['total'])
            resources.usage.networks[subnet_id] = PoolNetworkResources(addresses=network['ipAddressMetrics']['used'])

        return Ok(resources)

    @override
    def _create_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        instance_name: str,
        instance_request: InstanceCreationRequest,
    ) -> _Result[InstanceCreationOutcome[IBMCloudPowerInstance], Failure]:
        # Here will be setting defaults for memory, just in case.
        memory = instance_request.flavor.memory.to('GiB').magnitude if instance_request.flavor.memory else 4
        # Unusable flavors missing processors/threads_per_core should be already filtered out
        assert instance_request.flavor.cpu.processors
        assert instance_request.flavor.cpu.threads_per_core

        # System type is stored in the flavor's system model name.
        # If not specified in flavor, then ibmcloud will apply its own defaults.
        system_type = instance_request.flavor.system.model_name or None

        processors = max(instance_request.flavor.cpu.processors / instance_request.flavor.cpu.threads_per_core, 1)

        with IBMCloudPowerSession(logger, self) as cli_session:
            create_cmd_args = [
                'pi',
                'instance',
                'create',
                instance_name,
                '--subnets',
                self.pool_config['subnet-id'],
                '--image',
                instance_request.image.id,
                '--key-name',
                self.pool_config['master-key-name'],
                '--processors',
                str(processors),
                '--memory',
                str(memory),
                '--json',
            ]

            if system_type:
                create_cmd_args += ['--sys-type', system_type]

            if instance_request.post_install_script:
                with create_tempfile(file_contents=instance_request.post_install_script) as user_data_file:
                    create_cmd_args += ['--user-data', f'@{user_data_file}']

                    r_instance_create = cli_session.run(logger, create_cmd_args, commandname='ibmcloud.instance-create')

            else:
                r_instance_create = cli_session.run(logger, create_cmd_args, commandname='ibmcloud.instance-create')

        if r_instance_create.is_error:
            return _Error(Failure.from_failure('Instance creation failed', r_instance_create.unwrap_error()))

        instance = cast(list[dict[str, Any]], r_instance_create.unwrap())[0]
        r_created_at = self.timestamp_to_datetime(instance['creationDate'])
        if not is_successful(r_created_at):
            return _Error(
                Failure.from_failure(
                    'Could not parse instance create timestamp',
                    r_created_at.failure(),
                    instance_id=instance['pvmInstanceID'],
                )
            )

        return _Ok(
            InstanceCreationOutcome(
                resource=IBMCloudPowerInstance(
                    id=instance['pvmInstanceID'],
                    name=instance['serverName'],
                    status=instance['status'],
                    created_at=r_created_at.unwrap(),
                ),
                flavor=instance_request.flavor,
                image=instance_request.image,
            )
        )

    @override
    def update_guest(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> Result[ProvisioningProgress, Failure]:
        """
        Called for unifinished guest. What ``acquire_guest`` started, this method can complete. By returning a guest
        with an address set, driver signals the provisioning is now complete. Returning a guest instance without an
        address would schedule yet another call to this method in the future.
        """

        instance_id = guest_request.pool_data.mine(self, IBMCloudPoolData).instance_id
        if not instance_id:
            return Error(Failure('Need an instance id to fetch any information about a guest'))

        r_instance = self._query_backend_reserved_instance(logger, instance_id, include_tags=True)

        if not is_successful(r_instance):
            return Error(Failure.from_failure('no such instance', r_instance.failure()))

        instance_details = r_instance.unwrap()

        if not instance_details:
            return Error(Failure('Server show commmand output is empty'))

        pool_data = guest_request.pool_data.mine(self, IBMCloudPoolData)

        status = instance_details['status'].lower()
        instance_name = instance_details['serverName']
        logger.info(f'current instance status {pool_data.instance_id}:{status}')

        r_flavor_tag = self._instance_flavor_tag
        if not is_successful(r_flavor_tag):
            return Error(r_flavor_tag.failure())

        r_tags = self.get_guest_tags(
            logger,
            session,
            guest_request,
            extra_tags={r_flavor_tag.unwrap(): pool_data.flavor_name} if pool_data.flavor_name else {},
        )
        if r_tags.is_error:
            return Error(r_tags.unwrap_error())
        tags = r_tags.unwrap()

        # Let's try to tag the instance
        if not instance_details['tags']:
            # Here comes the actual tagging attempt
            r_tag_instance = self.tag_resource(logger=logger, resource_name=instance_name, tags=tags)

            if r_tag_instance.is_error:
                return Error(Failure.from_failure('Tagging instance failed', r_tag_instance.unwrap_error()))

        # Tag the boot volume
        volume_ids = instance_details.get('volumeIDs', [])
        if not volume_ids:
            # Maybe it is just early provisioning stages and volume is not there yet? Let's give it another try.
            return Ok(ProvisioningProgress(state=ProvisioningState.PENDING, pool_data=pool_data))

        volume_id = volume_ids[0]
        # Another call that may fail...
        with IBMCloudPowerSession(logger, self) as cli_session:
            r_volume_details = cli_session.run(
                logger, ['pi', 'volume', 'get', volume_id, '--json'], commandname='ibmcloud.pi.volume-show'
            )
            if r_volume_details.is_error:
                return Error(
                    Failure.from_failure('failed to fetch volume information', r_volume_details.unwrap_error())
                )
            volume_details = cast(dict[str, Any], r_volume_details.unwrap())
            r_tag_volume = self.tag_resource_sessionless(
                logger=logger, session=cli_session, resource_name=volume_details['name'], tags=tags
            )
            if r_tag_volume.is_error:
                return Error(
                    Failure.from_failure(
                        'Tagging instance boot volume failed', r_tag_volume.unwrap_error(), instance_id=instance_id
                    )
                )

        if status == 'build':
            return Ok(ProvisioningProgress(state=ProvisioningState.PENDING, pool_data=pool_data))

        if status == 'active':
            # Will be taking ip of the network interface for the pool config network
            ip_address = next(
                (
                    addr['ipAddress']
                    for addr in instance_details['addresses']
                    if addr['networkID'] == self.pool_config['subnet-id']
                ),
                None,
            )

            if not ip_address:
                return Error(Failure('VM has reached active state but no ip address can be retrieved'))

            return Ok(ProvisioningProgress(state=ProvisioningState.COMPLETE, pool_data=pool_data, address=ip_address))

        PoolMetrics.inc_error(self.poolname, IBMCloudPowerErrorCauses.UNEXPECTED_INSTANCE_STATE)

        return Ok(
            ProvisioningProgress(
                state=ProvisioningState.CANCEL,
                pool_data=pool_data,
                pool_failures=[Failure(f'instance ended up in an unexpected state "{status}"')],
            )
        )

    @override
    def _do_construct_instance_from_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instance: BackendInstance,
    ) -> _Result[IBMCloudPowerInstance, Failure]:
        return _Result.do(
            IBMCloudPowerInstance(
                id=backend_instance['id'],
                name=backend_instance['name'],
                created_at=created_at,
                status=backend_instance['status'],
            )
            for created_at in self.timestamp_to_datetime(backend_instance['creationDate'])
        )

    # Note: the output of this method matches what `pi instance get` returns. In general, `instance get` and
    # `instance list` differ in the output structure significantly, this method may not fit all use cases it
    # fits in other drivers. Be careful when using it.

    # Issues the actual `pi instance get` call but does not create an ibmcloud cli session.
    # To be used with an already secured cli session directory.
    def _do_query_backend_instance_sessionless(
        self,
        logger: gluetool.log.ContextAdapter,
        instance_id: str,
        *,
        session: CLISessionPermanentDir,
        include_tags: bool = False,
    ) -> _Result[BackendInstance, Failure]:
        r_backend_instance = session.run(
            logger, ['pi', 'instance', 'get', instance_id, '--json'], commandname='ibmcloud.pi.vm-show'
        )

        if r_backend_instance.is_error:
            return _Error(
                Failure.from_failure('failed to fetch instance information', r_backend_instance.unwrap_error())
            )

        backend_instance = cast(BackendInstance, r_backend_instance.unwrap())

        if include_tags:
            # Now send another request to resource api to retrieve tags information
            r_resource_tags = self.get_resource_tags(logger, f'resource_id:{instance_id}')

            if r_resource_tags.is_error:
                return _Error(
                    Failure.from_failure('failed to fetch resource tags information', r_resource_tags.unwrap_error())
                )

            backend_instance['tags'] = r_resource_tags.unwrap()

        return _Ok(backend_instance)

    def _query_backend_instance_sessionless(
        self,
        logger: gluetool.log.ContextAdapter,
        instance_id: str,
        *,
        session: CLISessionPermanentDir,
        include_tags: bool = False,
    ) -> _Result[BackendInstance, Failure]:
        try:
            return self._do_query_backend_instance_sessionless(
                logger, instance_id=instance_id, session=session, include_tags=include_tags
            )

        except Exception as exc:
            return _Error(Failure.from_exc('could not query backend instance infos', exc))

    @override
    def _do_query_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[BackendInstance, Failure]:
        with IBMCloudPowerSession(logger, self) as session:
            return self._do_query_backend_instance_sessionless(
                logger, instance_id, session=session, include_tags=include_tags
            )

    def _do_query_backend_instances_sessionless(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        session: CLISessionPermanentDir,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstance], Failure]:
        r_backend_instances = session.run(
            logger, ['pi', 'instance', 'list', '--json'], commandname='ibmcloud.instance-list'
        )

        if r_backend_instances.is_error:
            return _Error(Failure.from_failure('failed to list instances', r_backend_instances.unwrap_error()))

        return _Ok(cast(list[BackendInstance], cast(dict[str, Any], r_backend_instances.unwrap())['pvmInstances']))

    def _query_backend_instances_sessionless(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        session: CLISessionPermanentDir,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstance], Failure]:
        try:
            return self._do_query_backend_instances_sessionless(logger, session=session, include_tags=include_tags)

        except Exception as exc:
            return _Error(Failure.from_exc('could not query backend instance infos', exc))

    @override
    def _do_query_backend_reserved_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstance], Failure]:
        with IBMCloudPowerSession(logger, self) as session:
            return self._do_query_backend_instances_sessionless(logger, session=session, include_tags=include_tags)

    @override
    def _do_query_backend_reserved_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[BackendInstance], Failure]:
        return _Result.do(
            [instance for instance in instances if instance['name'].startswith(expected_name)]
            for instances in self._query_backend_reserved_instances(logger)
            for expected_name in self._render_instance_name(session, guest_request)
        ).alt(
            lambda failure: Failure.from_failure(
                'failed to list reserved instances for a guest request',
                failure,
                guestname=guest_request.guestname,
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

        pool_data = guest_request.pool_data.mine_or_none(self, IBMCloudPoolData)

        if not pool_data:
            return Ok(None)

        # Will be focusing only on the instance from pool data, no possible leftovers cleanup is performed.
        self.dispatch_resource_cleanup(
            logger,
            transaction,
            IBMCloudPoolResourcesIDs(instance_id=pool_data.instance_id),
            guest_request=guest_request,
        )

        return Ok(None)

    @override
    def release_pool_resources(
        self, logger: gluetool.log.ContextAdapter, raw_resource_ids: SerializedPoolResourcesIDs
    ) -> Result[ReleasePoolResourcesState, Failure]:
        resource_ids = IBMCloudPoolResourcesIDs.unserialize_from_json(raw_resource_ids)

        if resource_ids.instance_id is not None:
            with IBMCloudPowerSession(logger, self) as session:
                self.inc_costs(logger, ResourceType.VIRTUAL_MACHINE, resource_ids.ctime)

                r_delete_instance = session.run(
                    logger,
                    ['pi', 'instance', 'delete', resource_ids.instance_id],
                    json_format=False,
                    commandname='ibmcloud.pi.instance-delete',
                )
                if r_delete_instance.is_error:
                    failure = r_delete_instance.unwrap_error()

                    if failure.command_output:
                        cause = self.error_cause_extractor(output=failure.command_output)

                        if cause == IBMCloudPowerErrorCauses.MISSING_INSTANCE:
                            failure.recoverable = False
                            PoolMetrics.inc_error(self.poolname, cause)

                    return Error(failure)

        return Ok(ReleasePoolResourcesState.RELEASED)

    @override
    def trigger_reboot(self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest) -> Result[None, Failure]:
        pool_data = guest_request.pool_data.mine(self, IBMCloudPoolData)

        assert pool_data.instance_id is not None

        with IBMCloudPowerSession(logger, self) as session:
            r_output = session.run(
                logger,
                ['pi', 'instance', 'action', '-o', 'hard-reboot', pool_data.instance_id],
                commandname='ibmcloud.pi.vm-reboot',
            )

        if r_output.is_error:
            return Error(Failure.from_failure('failed to trigger instance reboot', r_output.unwrap_error()))

        return Ok(None)

    @override
    def fetch_pool_flavor_info(self) -> Result[list[IBMCloudFlavor], Failure]:
        return Ok([])

    def _do_fetch_console(
        self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest
    ) -> Result[Optional[JSONType], Failure]:
        # NOTE(ivasilev) Code duplication, nearly identical to openstack driver, another candidate for technical debt
        # epic
        pool_data = guest_request.pool_data.mine(self, IBMCloudPoolData)

        if not pool_data.instance_id:
            return Error(Failure('cannot fetch console without instance ID'))

        with IBMCloudPowerSession(logger, self) as session:
            r_output = session.run(
                logger,
                ['pi', 'instance', 'console', 'get', pool_data.instance_id, '--json'],
                commandname='ibmcloud.pi.get-console-url',
                json_format=True,
            )
        if r_output.is_error:
            failure = r_output.unwrap_error()
            # Detect "instance not ready".
            if (
                failure.command_output
                and self.error_cause_extractor(output=failure.command_output)
                == IBMCloudPowerErrorCauses.INSTANCE_NOT_READY
            ):
                return Ok(None)

        return r_output

    @guest_log_updater('ibmcloud-power', 'console:interactive', GuestLogContentType.URL)  # type: ignore[arg-type]
    def _update_guest_log_console_url(
        self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest, guest_log: GuestLog
    ) -> Result[GuestLogUpdateProgress, Failure]:
        """
        Update console.interactive/url guest log.
        """

        r_output = self._do_fetch_console(logger, guest_request)

        if r_output.is_error:
            return Error(r_output.unwrap_error())

        output = r_output.unwrap()

        if output is None:
            return Ok(GuestLogUpdateProgress(state=GuestLogState.IN_PROGRESS))

        return Ok(
            GuestLogUpdateProgress(
                state=GuestLogState.COMPLETE,
                url=cast(dict[str, str], output)['consoleURL'],
                expires=datetime.datetime.utcnow() + datetime.timedelta(seconds=KNOB_CONSOLE_URL_EXPIRES.value),
            )
        )


PoolDriver._drivers_registry['ibmcloud-power'] = IBMCloudPowerDriver
