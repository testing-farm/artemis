# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import dataclasses
import enum
import functools
import json
import re
from collections.abc import Iterator
from typing import Any, Optional, TypeAlias, TypedDict, cast, override

import gluetool.log
import sqlalchemy.orm.session
from gluetool.result import Error, Ok, Result
from returns.pipeline import is_successful
from returns.result import Failure as _Error, Result as _Result, Success as _Ok
from tmt.hardware import UNITS

from tft.artemis.drivers import (
    UNKNOWN_FLAVOR_NAME,
    PoolDriver,
    PoolImageCompatible,
    PoolImageInfo,
    create_error_cause_extractor,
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

from ... import Failure
from ...db import GuestRequest, Transaction
from ...environment import (
    Flavor,
    FlavorBoot,
    FlavorCpu,
    FlavorDisk,
    FlavorDisks,
    FlavorNetwork,
    FlavorNetworks,
    FlavorVirtualization,
    SizeType,
)
from ...knobs import Knob
from ...metrics import PoolMetrics, PoolNetworkResources, PoolResourcesMetrics, PoolResourcesUsage, ResourceType
from .. import (
    PoolImageSSHInfo,
    ProvisioningProgress,
    ProvisioningState,
    ReleasePoolResourcesState,
    SerializedPoolResourcesIDs,
)

KNOB_ENVIRONMENT_TO_IMAGE_MAPPING_FILEPATH: Knob[str] = Knob(
    'ibmcloud.mapping.environment-to-image.pattern-map.filepath',
    'Path to a pattern map file with environment to image mapping.',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_IBMCLOUD_VPC_ENVIRONMENT_TO_IMAGE_MAPPING_FILEPATH',
    cast_from_str=str,
    default='artemis-image-map-ibmcloud-vpc.yaml',
)

KNOB_ENVIRONMENT_TO_IMAGE_MAPPING_NEEDLE: Knob[str] = Knob(
    'ibmcloud.mapping.environment-to-image.pattern-map.needle',
    'A pattern for needle to match in environment to image mapping file.',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_IBMCLOUD_VPC_ENVIRONMENT_TO_IMAGE_MAPPING_NEEDLE',
    cast_from_str=str,
    default='{{ os.compose }}',
)

IBMCLOUD_RESOURCE_TYPE: dict[str, ResourceType] = {
    'instance': ResourceType.VIRTUAL_MACHINE,
    'subnet': ResourceType.VIRTUAL_NETWORK,
    'volume': ResourceType.DISK,
    'floating-ip': ResourceType.STATIC_IP,
    'security-group': ResourceType.SECURITY_GROUP,
}


#: A type of instance description as provided by the output of the CLI ``is instance`` command.
BackendInstance: TypeAlias = dict[str, Any]


@dataclasses.dataclass
class IBMCloudVPCInstance(IBMCloudInstance):
    @override
    @functools.cached_property
    def is_pending(self) -> bool:
        return self.status == 'starting'

    @override
    @functools.cached_property
    def is_ready(self) -> bool:
        return self.status == 'running'

    @override
    @functools.cached_property
    def is_error(self) -> bool:
        return self.status == 'failed'


class IBMCloudVPCErrorCauses(enum.Enum):
    # From CommonErrorCauses
    NONE = 'none'
    RESOURCE_METRICS_REFRESH_FAILED = 'resource-metrics-refresh-failed'
    FLAVOR_INFO_REFRESH_FAILED = 'flavor-info-refresh-failed'
    IMAGE_INFO_REFRESH_FAILED = 'image-info-refresh-failed'
    CLI_SESSION_FLOCK_FAILED = 'cli-session-flock-failed'

    # IBM Cloud VPC specific
    UNEXPECTED_INSTANCE_STATE = 'unexpected-instance-state'
    MISSING_INSTANCE = 'missing-instance'


error_cause_extractor = create_error_cause_extractor(
    IBMCloudVPCErrorCauses,
    patterns={
        IBMCloudVPCErrorCauses.MISSING_INSTANCE: re.compile(r'Instance not found'),
    },
)


class BackendImage(TypedDict):
    name: str
    crn: str
    id: str
    visibility: str
    user_data_format: str
    status: str
    operating_system: dict[str, Any]
    created_at: str


ConfigImageFilter = TypedDict(
    'ConfigImageFilter',
    {
        # From BaseConfigImageFilter
        'name-regex': str,
        # Additional filters
        'arch-regex': str,
        'owner-type': str,
        'status': str,
        'user-data-format': str,
        'visibility': str,
    },
    total=False,
)


#: A type of IBM Cloud VPC instance profile description as provided by the output of ``is instance-profiles`` command.
BackendFlavor = dict[str, Any]


@dataclasses.dataclass(repr=False)
class IBMCloudVPCPoolImageInfo(PoolImageInfo):
    # A super long identifier like
    # crn:v1:bluemix:public:is:us-east:a/4207b73c20f249499b08ed2136bb1818::image:IMAGE_ID
    crn: str
    # TODO: all three fields below SHOULD be enums
    # One of available, obsolete, deprecated
    status: str
    # public or private
    visibility: str
    # One of ipxe, esxi_kickstart, cloud_init
    user_data_format: str


class IBMCloudVPCDriver(
    IBMCloudDriver[
        IBMCloudVPCErrorCauses,
        IBMCloudVPCPoolImageInfo,
        BackendImage,
        ConfigImageFilter,
        IBMCloudVPCInstance,
        BackendInstance,
        BackendFlavor,
    ]
):
    drivername = 'ibmcloud-vpc'

    image_info_class = IBMCloudVPCPoolImageInfo
    flavor_info_class = IBMCloudFlavor
    pool_data_class = IBMCloudPoolData

    error_cause_extractor = staticmethod(error_cause_extractor)

    _image_map_hook_name = 'IBMCLOUD_VPC_ENVIRONMENT_TO_IMAGE'

    _flavor_filter_hook_name = 'IBMCLOUD_VPC_FLAVOR_FILTERS'

    def __init__(
        self,
        logger: gluetool.log.ContextAdapter,
        poolname: str,
        pool_config: dict[str, Any],
    ) -> None:
        super().__init__(logger, poolname, pool_config)

    @override
    def _query_backend_flavors(self, logger: gluetool.log.ContextAdapter) -> _Result[list[BackendFlavor], Failure]:
        with IBMCloudSession(logger, self) as session:
            r_flavors_list = session.run(
                logger,
                ['is', 'instance-profiles', '--output', 'json'],
                commandname='ibmcloud.is-instance-profiles',
            )

            if r_flavors_list.is_error:
                return _Error(
                    Failure.from_failure('failed to fetch flavors information', r_flavors_list.unwrap_error())
                )

        return _Ok(cast(list[dict[str, Any]], r_flavors_list.unwrap()))

    @override
    def fetch_pool_flavor_info(self) -> Result[list[IBMCloudFlavor], Failure]:
        # See https://cloud.ibm.com/docs/vpc?topic=vpc-vs-profiles&interface=cli for more info

        def _attr_value(attr: dict[str, Any], default: int = 0) -> int:
            # An instance-profile numeric attribute reports its value depending on "type", and the
            # available keys changed between vpc-infrastructure plugin versions:
            #   "value"    -> plugin <= 14.1.0 (API version 2025-07-11), "fixed" attributes: {"value": N}
            #   "default"  -> plugin >= 17.0.0 (API version 2026-09-09), "enum"/"range"/"dependent"
            #                 attributes dropped "value" in favour of {"default": N, "values": [...]}
            #   "values"   -> plugin >= 17.0.0, first allowed value, fallback when "default" is absent
            # Prefer an explicit value, fall back to the profile default, then the first allowed value.
            if 'value' in attr:
                return int(attr['value'])
            if 'default' in attr:
                return int(attr['default'])
            values = attr.get('values') or []
            return int(values[0]) if values else default

        def _constructor(
            logger: gluetool.log.ContextAdapter, raw_flavor: dict[str, Any]
        ) -> Iterator[Result[IBMCloudFlavor, Failure]]:
            raw_disks = cast(list[Any], raw_flavor.get('disks', []))

            if not raw_disks:
                # Yep, surprizingly enough ibmcloud has flavors with no disks, like bx2-2x8
                disks: list[FlavorDisk] = []

            else:
                # diskspace is reported in GB
                disks = [FlavorDisk(size=UNITS.Quantity(_attr_value(raw_disks[0]['size']), UNITS.gigabytes))]

                if len(raw_disks) > 1:
                    disks.append(FlavorDisk(is_expansion=True, max_additional_items=len(raw_disks) - 1))

            networks = [FlavorNetwork(type='eth')]
            nic_limit = int(raw_flavor['max_nics'])

            if nic_limit > 1:
                networks.append(FlavorNetwork(type='eth', is_expansion=True, max_additional_items=nic_limit - 1))

            # Now that is awkward - looks like technically there can be multiple arch versions in a flavor, but
            # currently all flavors have exactly one arch if defined. Artemis Flavor.arch was designed to
            # contain one arch only, so let's begin by taking the first value in the os_architecture.values list.
            # We should not be taking the default value as the cli has (surprize!) amd64 default set for some
            # s390x-specific flavors like bz2e-1x4
            arch = raw_flavor['os_architecture'].get('values', [None])[0]

            yield Ok(
                IBMCloudFlavor(
                    name=raw_flavor['name'],
                    id=raw_flavor['name'],
                    cpu=FlavorCpu(processors=_attr_value(raw_flavor['vcpu_count'])),
                    memory=UNITS.Quantity(_attr_value(raw_flavor['memory']), UNITS.gibibytes),
                    disk=FlavorDisks(disks),
                    network=FlavorNetworks(networks),
                    virtualization=FlavorVirtualization(),
                    arch=arch,
                    numa_count=_attr_value(raw_flavor['numa_count']),
                )
            )

        return self._construct_pool_flavor_infos(
            self.logger, self._query_backend_flavors, lambda raw_flavor: cast(str, raw_flavor['name']), _constructor
        )

    @override
    def _query_backend_images(
        self, logger: gluetool.log.ContextAdapter, filters: Optional[ConfigImageFilter] = None
    ) -> _Result[list[BackendImage], Failure]:
        filters = filters or {}

        resource_group = self.pool_config.get('resource-group', 'Default')

        list_images_cmd = ['is', 'images', '--output', 'json', '--resource-group-name', resource_group]

        if 'visibility' in filters:
            list_images_cmd.extend(['--visibility', filters['visibility']])

        if 'owner-type' in filters:
            list_images_cmd.extend(['--owner-type', filters['owner-type']])

        if 'status' in filters:
            list_images_cmd.extend(['--status', filters['status']])

        if 'user-data-format' in filters:
            list_images_cmd.extend(['--user-data-format', filters['user-data-format']])

        with IBMCloudSession(logger, self) as session:
            r_images_list = session.run(logger, list_images_cmd, commandname='ibmcloud.vm-image-list')

            if r_images_list.is_error:
                return _Error(Failure.from_failure('failed to fetch image information', r_images_list.unwrap_error()))

            return _Ok(cast(list[BackendImage], r_images_list.unwrap()))

    @override
    def fetch_pool_image_info(self) -> Result[list[IBMCloudVPCPoolImageInfo], Failure]:
        def _constructor(
            logger: gluetool.log.ContextAdapter, raw_image: BackendImage
        ) -> Iterator[Result[IBMCloudVPCPoolImageInfo, Failure]]:
            r_created_at = self.timestamp_to_datetime(raw_image['created_at'])

            if not is_successful(r_created_at):
                yield Error(
                    Failure.from_failure(
                        'Could not parse image create timestamp', r_created_at.failure(), image=raw_image['id']
                    )
                )

                return

            yield Ok(
                IBMCloudVPCPoolImageInfo(
                    crn=raw_image['crn'],
                    id=raw_image['id'],
                    name=raw_image['name'],
                    status=raw_image['status'],
                    visibility=raw_image['visibility'],
                    user_data_format=raw_image['user_data_format'],
                    arch=raw_image['operating_system']['architecture'],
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

        with IBMCloudSession(logger, self) as session:
            # Resource usage - instances and flavors
            def _fetch_instances(logger: gluetool.log.ContextAdapter) -> Result[list[BackendInstance], Failure]:
                r_backend_instances = self._query_backend_instances_sessionless(logger, session=session)

                if not is_successful(r_backend_instances):
                    return Error(r_backend_instances.failure())

                return Ok(
                    [
                        backend_instance
                        for backend_instance in r_backend_instances.unwrap()
                        if subnet_id
                        in [nics.get('subnet', {}).get('id') for nics in backend_instance.get('network_interfaces', [])]
                    ]
                )

            r_instances_with_flavors = self.get_instances_with_flavor_tags_names(logger, 'instance')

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

                # ibmcloud is doesn't have info about cores per instance, but rather vcpus per instance. Anyway, will
                # be storing this info under cores
                usage.cores += int(raw_instance.get('vcpu', {}).get('count', 0))
                # Instance memory is in GB
                usage.memory += UNITS.Quantity(raw_instance['memory'], UNITS.gigabytes).to('bytes').magnitude

                # Record actual flavor used. A tagged instance whose flavor is no longer in the cache
                # (e.g. the flavor was dropped from configuration) still has its real name in the
                # mapping, so prefer that over the UNKNOWN_FLAVOR_NAME sentinel.
                usage.record_flavor(
                    flavor.name if flavor else instances_with_flavors.get(raw_instance['name'], UNKNOWN_FLAVOR_NAME)
                )

                return Ok(None)

            r_instances_usage = self.do_fetch_pool_resources_metrics_flavor_usage(
                logger,
                resources.usage,
                _fetch_instances,
                lambda raw_instance: instances_with_flavors.get(raw_instance['name'], UNKNOWN_FLAVOR_NAME),
                _update_instance_usage,
            )

            if r_instances_usage.is_error:
                return Error(r_instances_usage.unwrap_error())

            # Get pool network metrics
            r_show_network = session.run(
                logger, ['is', 'subnet', subnet_id, '--json'], commandname='ibmcloud.is.show-network'
            )
            if r_show_network.is_error:
                return Error(Failure.from_failure('Could not get network metrics', r_show_network.unwrap_error()))

            network = cast(dict[str, Any], r_show_network.unwrap())

            # drop network address and broadcast
            resources.limits.networks[subnet_id] = PoolNetworkResources(
                addresses=int(network['total_ipv4_address_count']) - 2
            )
            # It's expected that used addresses won't precisely match number of instances on this network, as some
            # ips from the subnet range are additionally reserved for dns/dhcp/etc
            resources.usage.networks[subnet_id] = PoolNetworkResources(
                addresses=int(network['total_ipv4_address_count']) - int(network['available_ipv4_address_count'])
            )

        return Ok(resources)

    @override
    def _create_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        instance_name: str,
        instance_request: InstanceCreationRequest,
    ) -> _Result[InstanceCreationOutcome[IBMCloudVPCInstance], Failure]:
        with IBMCloudSession(logger, self) as cli_session:
            r_subnet_show = cli_session.run(
                logger,
                ['is', 'subnet', self.pool_config['subnet-id'], '--output', 'json'],
                commandname='ibmcloud-show-subnet',
            )
            if r_subnet_show.is_error:
                return _Error(
                    Failure.from_failure('Failed to execute show subnet details command', r_subnet_show.unwrap_error())
                )

            try:
                vpc_id = cast(dict[str, Any], r_subnet_show.unwrap())['vpc']['id']
            except KeyError as exc:
                return _Error(Failure.from_exc('Subnet details have no vpc information', exc))

            root_disk_size: Optional[SizeType] = None
            # If disk size is defined in flavor -> let's use it, otherwise take defaults from pool config
            if instance_request.flavor.disk and instance_request.flavor.disk[0].size is not None:
                root_disk_size = instance_request.flavor.disk[0].size
            else:
                # let's take boot partition size from the driver config
                if 'default-root-disk-size' in self.pool_config:
                    root_disk_size = UNITS.Quantity(self.pool_config['default-root-disk-size'], UNITS.gibibytes)

            # Now we are all set to create an instance
            create_cmd_args = [
                'is',
                'instance-create',
                instance_name,
                vpc_id,
                self.pool_config['zone'],
                instance_request.flavor.id,
                self.pool_config['subnet-id'],
                '--image',
                instance_request.image.id,
                '--allow-ip-spoofing=false',
                '--keys',
                self.pool_config['master-key-name'],
                '--output',
                'json',
            ]
            # If root_disk_size is specified will be passing specific --volume details
            if root_disk_size:
                boot_volume_specs = {
                    'name': instance_name,
                    'volume': {
                        'capacity': int(root_disk_size.to('GiB').magnitude),
                        'profile': {'name': 'general-purpose'},
                    },
                }
                create_cmd_args += ['--boot-volume', json.dumps(boot_volume_specs)]

            if instance_request.post_install_script:
                with create_tempfile(file_contents=instance_request.post_install_script) as user_data_file:
                    create_cmd_args += ['--user-data', f'@{user_data_file}']

                    r_instance_create = cli_session.run(logger, create_cmd_args, commandname='ibmcloud.instance-create')

            else:
                r_instance_create = cli_session.run(logger, create_cmd_args, commandname='ibmcloud.instance-create')

        if r_instance_create.is_error:
            return _Error(Failure.from_failure('Instance creation failed', r_instance_create.unwrap_error()))

        instance = cast(dict[str, Any], r_instance_create.unwrap())
        r_created_at = self.timestamp_to_datetime(instance['created_at'])
        if not is_successful(r_created_at):
            return _Error(
                Failure.from_failure(
                    'Could not parse instance create timestamp', r_created_at.failure(), instance=instance['id']
                )
            )

        return _Ok(
            InstanceCreationOutcome(
                resource=IBMCloudVPCInstance(
                    id=instance['id'],
                    name=instance['name'],
                    status=instance['status'],
                    created_at=r_created_at.unwrap(),
                ),
                flavor=instance_request.flavor,
                image=instance_request.image,
            )
        )

    @override
    def _do_construct_instance_from_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instance: BackendInstance,
    ) -> _Result[IBMCloudVPCInstance, Failure]:
        return _Result.do(
            IBMCloudVPCInstance(
                id=backend_instance['id'],
                name=backend_instance['name'],
                created_at=created_at,
                status=backend_instance['status'],
            )
            for created_at in self.timestamp_to_datetime(backend_instance['created_at'])
        )

    @override
    def _do_query_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[BackendInstance, Failure]:
        with IBMCloudSession(logger, self) as session:
            r_backend_instance = session.run(
                logger, ['is', 'instance', instance_id, '--output', 'json'], commandname='ibmcloud.vm-show'
            )

            if r_backend_instance.is_error:
                return _Error(
                    Failure.from_failure('failed to fetch instance information', r_backend_instance.unwrap_error())
                )

            backend_instance = cast(BackendInstance, r_backend_instance.unwrap())

            if include_tags:
                # Now send another request to resource api to retrieve tags information
                # Make sure a proper resource filter is used, name != id != crn
                r_resource_tags = self.get_resource_tags(logger, f'resource_id:{instance_id}')

                if r_resource_tags.is_error:
                    return _Error(
                        Failure.from_failure(
                            'failed to fetch resource tags information', r_resource_tags.unwrap_error()
                        )
                    )

                backend_instance['tags'] = r_resource_tags.unwrap()

            return _Ok(backend_instance)

    def _do_query_backend_instances_sessionless(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        session: IBMCloudSession,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstance], Failure]:
        r_backend_instances = session.run(
            logger, ['is', 'instances', '--json'], commandname='ibmcloud.is.instances-list'
        )

        if r_backend_instances.is_error:
            return _Error(Failure.from_failure('failed to list instances', r_backend_instances.unwrap_error()))

        backend_instances = cast(list[BackendInstance], r_backend_instances.unwrap())

        if not include_tags:
            return _Ok(backend_instances)

        # Now send another request to resource api to retrieve tags information
        # Make sure a proper resource filter is used, name != id != crn
        for backend_instance in backend_instances:
            r_resource_tags = self.get_resource_tags(logger, f'resource_id:{backend_instance["id"]}')

            if r_resource_tags.is_error:
                return _Error(
                    Failure.from_failure('failed to fetch resource tags information', r_resource_tags.unwrap_error())
                )

            backend_instance['tags'] = r_resource_tags.unwrap()

        return _Ok(backend_instances)

    @override
    def _do_query_backend_reserved_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstance], Failure]:
        with IBMCloudSession(logger, self) as session:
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

    def _query_backend_instances_sessionless(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        session: IBMCloudSession,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstance], Failure]:
        try:
            return self._do_query_backend_instances_sessionless(logger, session=session, include_tags=include_tags)

        except Exception as exc:
            return _Error(
                Failure.from_exc(
                    'could not query backend instances',
                    exc,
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
            return Error(Failure('Need an instance ID to fetch any information about a guest'))

        r_output = self._query_backend_reserved_instance(logger, instance_id, include_tags=True)

        if not is_successful(r_output):
            return Error(Failure.from_failure('no such instance', r_output.failure()))

        instance_details = r_output.unwrap()

        if not instance_details:
            return Error(Failure('Server show commmand output is empty'))

        pool_data = guest_request.pool_data.mine(self, IBMCloudPoolData)
        instance_name = instance_details['name']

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

        if not instance_details['tags']:
            # query_backend_instance would have fetched tags if there were any. So atm no tags have been assigned yet,
            # time to do that.

            # Try to tag the instance
            r_tag_instance = self.tag_resource(logger=logger, resource_name=instance_name, tags=tags)

            if r_tag_instance.is_error:
                return Error(
                    Failure.from_failure(
                        'Tagging instance failed', r_tag_instance.unwrap_error(), instance_name=instance_name
                    )
                )

        # Let's assign some tags to boot volume. No sense in checking if it already has some - it is still another call
        # to the resource endpoint
        volume_name = instance_details.get('boot_volume_attachment', {}).get('volume', {}).get('name')
        if not volume_name:
            # Maybe it is just early provisioning stages and volume is not there yet? Let's give it another try.
            return Ok(ProvisioningProgress(state=ProvisioningState.PENDING, pool_data=pool_data))

        # Try to tag boot volume.
        r_tag_volume = self.tag_resource(logger=logger, resource_name=volume_name, tags=tags)

        if r_tag_volume.is_error:
            return Error(Failure.from_failure('Tagging instance boot volume failed', r_tag_volume.unwrap_error()))

        status = instance_details['status'].lower()
        logger.info(f'current instance status {pool_data.instance_id}:{status}')

        if status == 'starting':
            return Ok(ProvisioningProgress(state=ProvisioningState.PENDING, pool_data=pool_data))

        if status == 'running':
            # Currently there is no support for public ips, so just taking primary ip
            ip_address = instance_details['primary_network_interface']['primary_ip'].get('address')

            return Ok(ProvisioningProgress(state=ProvisioningState.COMPLETE, pool_data=pool_data, address=ip_address))

        # Let's consider all other states as something unexpected and thus a failure
        PoolMetrics.inc_error(self.poolname, IBMCloudVPCErrorCauses.UNEXPECTED_INSTANCE_STATE)

        return Ok(
            ProvisioningProgress(
                state=ProvisioningState.CANCEL,
                pool_data=pool_data,
                pool_failures=[Failure(f'instance ended up in an unexpected state "{status}"')],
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
            with IBMCloudSession(logger, self) as session:
                self.inc_costs(logger, ResourceType.VIRTUAL_MACHINE, resource_ids.ctime)

                r_delete_instance = session.run(
                    logger,
                    ['is', 'instance-delete', resource_ids.instance_id, '-f'],
                    json_format=False,
                    commandname='ibmcloud.is.instance-delete',
                )
                if r_delete_instance.is_error:
                    failure = r_delete_instance.unwrap_error()

                    if failure.command_output:
                        cause = self.error_cause_extractor(output=failure.command_output)

                        if cause == IBMCloudVPCErrorCauses.MISSING_INSTANCE:
                            failure.recoverable = False
                            PoolMetrics.inc_error(self.poolname, cause)

                    return Error(failure)

        return Ok(ReleasePoolResourcesState.RELEASED)

    @override
    def trigger_reboot(self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest) -> Result[None, Failure]:
        pool_data = guest_request.pool_data.mine(self, IBMCloudPoolData)

        assert pool_data.instance_id is not None

        with IBMCloudSession(logger, self) as session:
            r_output = session.run(
                logger,
                ['is', 'instance-reboot', pool_data.instance_id, '--force', '--now-wait'],
                commandname='ibmcloud.instance-reboot',
            )

        if r_output.is_error:
            return Error(Failure.from_failure('failed to trigger instance reboot', r_output.unwrap_error()))

        return Ok(None)


PoolDriver._drivers_registry['ibmcloud-vpc'] = IBMCloudVPCDriver
