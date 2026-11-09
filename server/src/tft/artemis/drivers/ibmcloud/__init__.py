# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import abc
import dataclasses
import datetime
import functools
import os
import shutil
import string
from typing import Any, Generic, Optional, TypedDict, TypeVar, cast, override

import gluetool.log
import sqlalchemy.orm.session
from gluetool.result import Error, Ok, Result
from returns.pipeline import is_successful
from returns.result import Failure as _Error, Result as _Result, Success as _Ok

from tft.artemis.drivers import (
    UNKNOWN_FLAVOR_NAME,
    BackendFlavorT,
    CLISessionPermanentDir,
    ConsoleUrlData,
    ErrorCausesT,
    FlavorBasedPoolDriver,
    Instance,
    PoolData,
    PoolImageInfo,
    PoolResourcesIDs,
    ProvisioningProgress,
    ProvisioningState,
    ResourceCreationOutcome,
    ResourceCreationRequest,
    ResourceManager,
    Tags,
)
from tft.artemis.drivers.sanitizers import StringSanitizer, TagsSanitizer

from ... import Failure, rewrap_to_gluetool
from ...db import GuestRequest, Transaction
from ...environment import Flavor

# Limits imposed on tags in IBM cloud.
# https://cloud.ibm.com/docs/account?topic=account-tag&interface=ui#limits
#
# The length limit includes the name and colon!
TAG_MAX_LENGTH = 128
# NOTE(ivasilev) IBMCloud is petty about allowed characters in tags - only [A-Z][0-9] _-.: are allowed.
# COLDSTORE_URL is the one of our typical tags that it doesn't play nice with, so will be replacing all
# forbidden characters with prefixes.
TAG_ALLOWED_CHARACTERS = string.ascii_letters + string.digits + ' _-.'

IBMCLOUD_DATETIME_FORMAT = '%Y-%m-%dT%H:%M:%S.%fZ'


#: Represents a type of backend instance representation. It may be a data type based on JSON CLI output, or classes
#: provided by 3rd party backend library, but in every case its structure is not defined by Artemis.
#:
#: Backend counterpart of our :py:class:`tft.artemis.drivers.Instance`.
BackendInstanceT = TypeVar('BackendInstanceT')


@dataclasses.dataclass(frozen=True)
class IBMCloudPoolData(PoolData):
    instance_id: Optional[str] = None
    instance_name: Optional[str] = None
    flavor_name: Optional[str] = None


@dataclasses.dataclass
class IBMCloudPoolResourcesIDs(PoolResourcesIDs):
    instance_id: Optional[str] = None
    assorted_resource_ids: Optional[list[dict[str, str]]] = None


@dataclasses.dataclass
class IBMCloudInstance(Instance):
    status: str
    created_at: datetime.datetime

    def __post_init__(self) -> None:
        self.status = self.status.lower()

    @abc.abstractmethod
    @functools.cached_property
    def is_pending(self) -> bool:
        raise NotImplementedError

    @abc.abstractmethod
    @functools.cached_property
    def is_ready(self) -> bool:
        raise NotImplementedError

    @abc.abstractmethod
    @functools.cached_property
    def is_error(self) -> bool:
        raise NotImplementedError

    @override
    def to_pool_resource_ids(self) -> IBMCloudPoolResourcesIDs:
        return IBMCloudPoolResourcesIDs(instance_id=self.id)

    def serialize(self) -> dict[str, Any]:
        serialized = super().serialize()

        if self.created_at:
            serialized['created_at'] = self.created_at.strftime(IBMCLOUD_DATETIME_FORMAT)

        return serialized

    @classmethod
    def unserialize(cls, serialized: dict[str, Any]) -> 'IBMCloudInstance':
        instance = super().unserialize(serialized)

        if serialized['created_at']:
            instance.created_at = datetime.datetime.strptime(serialized['created_at'], IBMCLOUD_DATETIME_FORMAT)

        return instance


IBMCloudInstanceT = TypeVar('IBMCloudInstanceT', bound=IBMCloudInstance)


@dataclasses.dataclass
class IBMCloudFlavor(Flavor):
    numa_count: Optional[int] = None


class IBMResourceInfoType(TypedDict):
    name: str
    tags: list[str]


@dataclasses.dataclass
class InstanceCreationRequest(ResourceCreationRequest):
    flavor: Flavor
    image: PoolImageInfo
    tags: Optional[Tags] = None
    post_install_script: Optional[str] = None


@dataclasses.dataclass
class InstanceCreationOutcome(ResourceCreationOutcome[IBMCloudInstanceT]):
    flavor: Flavor
    image: PoolImageInfo


_tag_name_sanitizer = StringSanitizer(allowed_charset=TAG_ALLOWED_CHARACTERS, max_length=TAG_MAX_LENGTH)
_tag_value_sanitizer = StringSanitizer(allowed_charset=TAG_ALLOWED_CHARACTERS)

_sanitize_tags = TagsSanitizer(
    key_sanitizer=_tag_name_sanitizer,
    value_sanitizer=_tag_value_sanitizer,
    max_tag_length=TAG_MAX_LENGTH,
    delim_len=1,
    delim_optional=True,
)


def _sanitize_tag_name(name: str) -> str:
    """
    Sanitize a tag name the way IBMCloud would.

    IBMCloud drops disallowed characters from tag keys and silently lowercases them, so a tag name coming from
    Artemis configuration is not necessarily the tag name the cloud ends up storing.
    """

    return _tag_name_sanitizer(name).lower()


def _sanitize_flavor_tag_value(flavor_tag: str, flavor_name: str) -> str:
    """
    Reproduce the tag value IBMCloud ends up storing for a given flavor name.

    A flavor name is written as the value of a ``flavor_tag:<name>`` tag, so it goes through the very same
    character replacement and length truncation as any other tag value - and the truncation depends on the
    length of ``flavor_tag`` itself. On top of that IBMCloud silently lowercases tag values. To match the
    value we read back off an instance against the name the flavor cache is keyed by, we must apply the
    exact same transformation here.
    """

    _, tag_value = next(iter(_sanitize_tags({flavor_tag: flavor_name})))

    return tag_value.lower()


def _map_flavor_names_by_tag_value(flavor_tag: str, flavor_names: list[str]) -> tuple[dict[str, str], set[str]]:
    """
    Build a mapping from the tag value IBMCloud stores back onto the configured flavor name.

    :returns: a tuple of the ``stored tag value -> flavor name`` mapping and the set of tag values that
        more than one configured flavor name sanitizes to. Ambiguous tag values are mapped to
        :py:data:`UNKNOWN_FLAVOR_NAME` in the returned mapping, since the original name cannot be recovered.
    """

    mapping: dict[str, str] = {}
    ambiguous: set[str] = set()

    for flavor_name in flavor_names:
        tag_value = _sanitize_flavor_tag_value(flavor_tag, flavor_name)

        if tag_value in ambiguous:
            continue

        existing = mapping.get(tag_value)

        if existing is not None and existing != flavor_name:
            ambiguous.add(tag_value)
            mapping[tag_value] = UNKNOWN_FLAVOR_NAME

            continue

        mapping[tag_value] = flavor_name

    return mapping, ambiguous


def _serialize_tags(tags: Tags) -> list[str]:
    """
    Serialize tags to make them acceptable for IBM CLI.

    IBM accepts tags in form of ``key:value`` items, separated by comma:

    .. code-block:: python

       foo:bar,baz,...

    See https://cloud.ibm.com/docs/account?topic=account-tag&interface=ui for more details.
    """

    return [f'{name}:{value}' if value else name for name, value in _sanitize_tags(tags)]


class IBMCloudSession(CLISessionPermanentDir):
    PLUGINS_DIR = '.bluemix/plugins'

    @functools.cached_property
    def cli_prefix(self) -> str:
        return 'ibmcloud'

    @functools.cached_property
    def cli_cmd(self) -> str:
        return 'ibmcloud'

    @functools.cached_property
    def cli_config_dir_env_var(self) -> str:
        return 'IBMCLOUD_HOME'

    @override
    def _login(self, logger: gluetool.log.ContextAdapter) -> Result[None, Failure]:
        assert self.pool.pool_config['api-key']
        r_login = self._run_cmd(
            logger,
            [
                'login',
                '--apikey',
                self.pool.pool_config['api-key'],
                '-r',
                self.pool.pool_config['default-region'],
                # Do not ask if existing plugins need update, trust the process
                '-q',
            ],
            json_format=False,
            commandname='ibmcloud.login',
        )
        if r_login.is_error:
            return Error(Failure.from_failure('failed to log into tenant', r_login.unwrap_error()))

        return Ok(None)

    def _prepare_session_dir(self, logger: gluetool.log.ContextAdapter) -> Result[None, Failure]:
        plugins_abspath = os.path.join(self.session_dir_path, self.PLUGINS_DIR)
        # If there is no plugins in the session dir -> need to install some for driver to work. Plugins directory will
        # be created after a call to login, but it will be holding just a configuration file. To make sure there
        # are plugins there we'll need to check for subdirectories in the plugins dir.
        try:
            if next(os.walk(plugins_abspath))[1]:
                return Ok(None)
        except StopIteration:
            # Well, the plugins directory is not there at all - definitely need to install something
            pass

        # Make sure pool configuration has installed-plugins-dir defined, then copy its contents under plugins_dir
        # as is
        assert self.pool.pool_config['installed-plugins-dir']
        try:
            shutil.copytree(self.pool.pool_config['installed-plugins-dir'], plugins_abspath)
        except (shutil.Error, OSError) as exc:
            return Error(Failure.from_exc('failed to copy plugins from pool config dir', exc))

        return Ok(None)


@dataclasses.dataclass
class IBMCloudResourcesMetricsContext:
    """
    Context shared between the resource-metrics hooks of IBM Cloud drivers: a single backend session kept alive for
    the whole metrics gathering, plus the instance-to-flavor-name mapping recovered from instance tags.
    """

    session: IBMCloudSession
    instances_with_flavors: dict[str, str]


class IBMCloudDriver(
    FlavorBasedPoolDriver[ErrorCausesT, PoolImageInfo, IBMCloudFlavor, BackendFlavorT, IBMCloudInstanceT],
    abc.ABC,
    Generic[ErrorCausesT, BackendInstanceT, IBMCloudInstanceT, BackendFlavorT],
):
    drivername = 'abstract-ibmcloud-driver'

    flavor_info_class = IBMCloudFlavor
    pool_data_class = IBMCloudPoolData

    datetime_format = IBMCLOUD_DATETIME_FORMAT

    def __init__(
        self,
        logger: gluetool.log.ContextAdapter,
        poolname: str,
        pool_config: dict[str, Any],
    ) -> None:
        super().__init__(logger, poolname, pool_config)
        self.instance_resource_manager: ResourceManager[
            IBMCloudInstanceT, InstanceCreationRequest, InstanceCreationOutcome[IBMCloudInstanceT]
        ] = ResourceManager(
            logger=logger,
            pool=self,
            resource_type='instance',
            list_resources=self._query_instances_by_guest_request,
            resource_name=self._render_instance_name,
            create_resource_request=self._create_instance_request,
            create_resource=self._create_instance,
            reuse_resource=self._reuse_instance,
        )

    @classmethod
    def timestamp_to_datetime(cls, timestamp: str) -> Result[datetime.datetime, Failure]:
        try:
            return Ok(datetime.datetime.strptime(timestamp, IBMCLOUD_DATETIME_FORMAT))
        except Exception as exc:
            return Error(
                Failure.from_exc(
                    'failed to parse timestamp', exc, timestamp=timestamp, strptime_format=IBMCLOUD_DATETIME_FORMAT
                )
            )

    def tag_resource_sessionless(
        self,
        logger: gluetool.log.ContextAdapter,
        session: CLISessionPermanentDir,
        resource_name: str,
        tags: Tags,
    ) -> Result[None, Failure]:
        resource_tags = ','.join(_serialize_tags(tags))
        logger.debug(f'Adding the following tags to the resource {resource_name}: {resource_tags}')

        r_tag_resource = session.run(
            logger,
            [
                'resource',
                'tag-attach',
                '--tag-names',
                resource_tags,
                '--resource-name',
                resource_name,
            ],
            json_format=False,
            commandname='ibmcloud.tag-attach',
        )

        if r_tag_resource.is_error:
            return Error(
                Failure.from_failure(f'Tagging resource {resource_name} failed', r_tag_resource.unwrap_error())
            )

        return Ok(None)

    def tag_resource(
        self,
        logger: gluetool.log.ContextAdapter,
        resource_name: str,
        tags: Tags,
    ) -> Result[None, Failure]:
        with IBMCloudSession(logger, self) as ibm_session:
            return self.tag_resource_sessionless(logger, ibm_session, resource_name, tags)

    def get_resources_by_filter(
        self, logger: gluetool.log.ContextAdapter, resource_filter: str
    ) -> Result[list[IBMResourceInfoType], Failure]:
        """
        Retrieve information about the resource (instance, security group, workspace etc) from the resource endpoint.
        Can come in handy when dealing with post-creation tagging.
        Resource filter is valid search filter like crn:CRN or name: NAME.
        """
        with IBMCloudSession(logger, self) as ibm_session:
            r_resource_details = ibm_session.run(
                logger,
                ['resource', 'search', resource_filter, '--json'],
                json_format=True,
                commandname='ibmcloud.resource-get',
            )

        if r_resource_details.is_error:
            return Error(
                Failure.from_failure(
                    'Locating ibmcloud resource associated to instance failed',
                    r_resource_details.unwrap_error(),
                    resource_filter=resource_filter,
                )
            )
        resources = cast(dict[str, list[IBMResourceInfoType]], r_resource_details.unwrap())
        # Cornercase - no resources discovered
        if resources.get('items') == []:
            return Ok([])

        if not resources.get('items'):
            # No 'items' key discovered in the data that was sent
            return Error(
                Failure(f'Unexpected output of ibmcloud resource search command for {resource_filter}: {resources}')
            )

        return Ok(resources['items'])

    def get_resource_tags(
        self, logger: gluetool.log.ContextAdapter, resource_filter: str
    ) -> Result[list[str], Failure]:
        r_resources = self.get_resources_by_filter(logger, resource_filter)
        if r_resources.is_error:
            return Error(r_resources.unwrap_error())

        resources = r_resources.unwrap()
        if not resources:
            return Ok([])

        return Ok(resources[0].get('tags', []))

    def get_instances_with_flavor_tags_names(
        self, logger: gluetool.log.ContextAdapter, resource_type: str
    ) -> Result[dict[str, str], Failure]:
        """
        As IBMCloud does not allow cheap (as in number of api calls) fetching of instances with tags,
        let's make a single call for all ibmcloud resources of the given type that match the instance
        flavor:* tag, then form an instance_name: flavor mapping that will come handy in flavor usage
        metrics collection.
        """
        r_flavor_tag = self._instance_flavor_tag
        if r_flavor_tag.is_error:
            return Error(r_flavor_tag.unwrap_error())

        # IBMCloud strips certain characters and does not allow capital letters, so the default of ArtemisFlavor
        # won't fly, need to apply that to the expected tag name from artemis config.
        flavor_tag = _sanitize_tag_name(r_flavor_tag.unwrap())
        flavor_tag_prefix = f'{flavor_tag}:'

        r_flavors = self.get_pool_flavor_infos()
        if r_flavors.is_error:
            return Error(r_flavors.unwrap_error())

        # IBMCloud sanitizes and lowercases tag values, so the name we read back off an instance is not
        # necessarily the name we wrote. Reproduce the write-time transformation to map the stored value back
        # onto the name the flavor cache is keyed by, otherwise the usage lookup misses.
        known_flavor_names, ambiguous_tag_values = _map_flavor_names_by_tag_value(
            flavor_tag, [flavor.name for flavor in r_flavors.unwrap()]
        )

        if ambiguous_tag_values:
            # Two configured flavors collapsing to the same sanitized tag value is a configuration mistake we
            # cannot resolve: the stored value no longer identifies a single flavor. Failing here would abort
            # the whole metrics refresh (cores, memory, limits, usage), which routing and provisioning depend
            # on, so report it loudly instead and carry on with the ambiguous flavors resolved to
            # UNKNOWN_FLAVOR_NAME.
            Failure(
                'multiple flavor names map to the same sanitized tag value',
                ambiguous_tag_values=sorted(ambiguous_tag_values),
            ).handle(logger)

        # Resource search is global, let's restrict it to the pool's region to keep the mapping scoped
        # to the instances we actually account for.
        # Need * in region for vpc match to work as vpc has zones (!) in region field, like region: us-east-3..
        r_instances_with_flavors = self.get_resources_by_filter(
            logger, f'tags:{flavor_tag}* AND type:{resource_type} AND region:{self.pool_config["default-region"]}*'
        )

        if r_instances_with_flavors.is_error:
            r_instances_with_flavors.unwrap_error().handle(logger, label='failed to fetch instance flavor tags')
            return Ok({})

        def _flavor_name(instance: IBMResourceInfoType) -> str:
            for tag in instance.get('tags', []):
                if not tag.startswith(flavor_tag_prefix):
                    continue

                tagged_name = tag[len(flavor_tag_prefix) :]

                return known_flavor_names.get(tagged_name.lower(), tagged_name)

            return UNKNOWN_FLAVOR_NAME

        return Ok({instance['name']: _flavor_name(instance) for instance in r_instances_with_flavors.unwrap()})

    def _create_instance_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        transaction: Transaction,
        guest_request: GuestRequest,
    ) -> _Result[InstanceCreationRequest, Failure]:
        r_image_flavor_pairs = self._collect_image_flavor_pairs(logger, session, guest_request)

        if r_image_flavor_pairs.is_error:
            return _Error(r_image_flavor_pairs.unwrap_error())

        can_acquire, pairs = r_image_flavor_pairs.unwrap()

        if not can_acquire.can_acquire:
            assert can_acquire.reason is not None

            return _Error(Failure(can_acquire.reason.message))

        instance_request = InstanceCreationRequest(image=pairs[0][0], flavor=pairs[0][1])

        r_post_install_script = self.generate_post_install_script(guest_request)
        if r_post_install_script.is_error:
            return _Error(
                Failure.from_failure('Could not generate post-install script', r_post_install_script.unwrap_error())
            )

        instance_request.post_install_script = r_post_install_script.unwrap()

        return _Ok(instance_request)

    def _query_instances_by_guest_request(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> _Result[list[IBMCloudInstanceT], Failure]:
        """
        Fetch list of instances for a given guest request from the backend infrastructure.

        :returns: list of instances, sorted by their time of creation, from the newest to the oldest.
        """

        r_instances_list = self.list_instances(logger)
        if r_instances_list.is_error:
            return _Error(Failure.from_failure('failed to list instances', r_instances_list.unwrap_error()))

        # Let's get expected name to match against
        r_expected_name = self._render_instance_name(session, guest_request)
        if not is_successful(r_expected_name):
            return _Error(Failure.from_failure('failed to get expected instance name', r_expected_name.failure()))
        expected_name = r_expected_name.unwrap()

        res = [instance for instance in r_instances_list.unwrap() if instance.name.startswith(expected_name)]

        # Now order result ourselves by creation date in case ibmcloud API changes, oldest come first
        try:
            res = sorted(res, key=lambda x: x.created_at)
        except ValueError as exc:
            return _Error(Failure.from_exc('Double check time format, could not convert time data', exc))

        return _Ok(res)

    @override
    @rewrap_to_gluetool
    def acquire_guest(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        transaction: Transaction,
        guest_request: GuestRequest,
    ) -> _Result[ProvisioningProgress, Failure]:
        return (
            self.instance_resource_manager.acquire(logger, guest_request, session, transaction)
            .bind(
                lambda instance_outcome: _Ok(
                    ProvisioningProgress(
                        state=ProvisioningState.PENDING,
                        pool_data=IBMCloudPoolData(
                            instance_id=instance_outcome.resource.id,
                            instance_name=instance_outcome.resource.name,
                            flavor_name=instance_outcome.flavor.name,
                        ),
                        ssh_info=instance_outcome.image.ssh,
                    )
                )
            )
            .lash(
                lambda failure: (
                    _Error(failure)
                    if failure.recoverable
                    else _Ok(
                        ProvisioningProgress(
                            state=ProvisioningState.CANCEL,
                            pool_data=IBMCloudPoolData(),
                            pool_failures=[failure],
                        )
                    )
                )
            )
        )

    @abc.abstractmethod
    def _query_backend_instance(
        self, logger: gluetool.log.ContextAdapter, instance_id: str, *, include_tags: bool = False
    ) -> _Result[BackendInstanceT, Failure]:
        """
        Fetch instance info from the backed infrastructure.

        :returns: instance description.
        :param include_tags: fetch attributes that require additional api calls (like tags).
        """

        raise NotImplementedError

    @abc.abstractmethod
    def _create_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        instance_name: str,
        instance_request: InstanceCreationRequest,
    ) -> _Result[InstanceCreationOutcome[IBMCloudInstanceT], Failure]:
        """
        Create new instance.

        Send requests or invoke commands to instruct the backend infrastructure to create new instance for the given
        guest request.
        """

        raise NotImplementedError

    def _reuse_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        instance_request: InstanceCreationRequest,
        instance: IBMCloudInstanceT,
    ) -> _Result[InstanceCreationOutcome[IBMCloudInstanceT], Failure]:
        """
        Reuse existing instance.
        """

        return _Ok(
            InstanceCreationOutcome(
                resource=instance,
                flavor=instance_request.flavor,
                image=instance_request.image,
            )
        )

    @abc.abstractmethod
    def list_instances(self, logger: gluetool.log.ContextAdapter) -> Result[list[IBMCloudInstanceT], Failure]:
        """This method will issue a cloud guest list command and return a list of raw instances data"""

        raise NotImplementedError

    # The following are necessary implementations of abstract methods the driver does not have use for. They are
    # required, but we will remove them in the future.
    @override
    def acquire_console_url(
        self, logger: gluetool.log.ContextAdapter, guest: GuestRequest
    ) -> Result[ConsoleUrlData, Failure]:
        return Error(Failure('unsupported driver method', poolname=self.poolname, method='acquire_console_url'))
