# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

"""
Instances
=========

There are several kinds of instance representations:

* "internal" vs "backend" - the internal is modeled by the :py:class:`Instance` and its subclasses, the backend one is
  represented by whatever objects the driver and its tooling needs, from a simple dictionary emitted by a CLI tool, or
  classes provided by a 3rd party library used to access the backend.
* "reserved" vs "spot" - the reserved instances are the on-demand, persistent instances: once provisioned, they stay
  provisioned. On the other hand, spot instances are destined for the short, quick work, and usually the backend can
  and will take them away when resources get low, or when other user shows they were willing to pay more.

Backend primitives
==================

The following methods the driver needs to implement to provide the basic integration between the driver
and its backend infrastructure:

* ``_do_construct_instance_from_backend_reserved_instance`` - turn a backend reserved instance representation into
  internal instance representation.
* ``_do_construct_instance_from_backend_spot_instance`` - turn a backend spot instance representation into internal
  instance representation.
* ``_do_query_backend_reserved_instance`` - fetch backend representation of the given reserved instance.
* ``_do_query_backend_reserved_instances`` - fetch backend representation of all reserved instances.
* ``_do_query_backend_spot_instance`` - fetch backend representation of the given spot instance.
* ``_do_query_backend_spot_instances`` - fetch backend representation of all spot instances.
* ``_do_query_backend_reserved_instances_by_guest_request`` - fetch backend representation of all reserved instances
  corresponding to the given guest request.
* ``_do_query_backend_spot_instances_by_guest_request`` - fetch backend representation of all spot instances
  corresponding to the given guest request.

There are other methods, together comprising the instance-related driver API, but the rest provides default
implementations the drivers can override, but rarely would need to.
"""

import abc
import contextlib
import dataclasses
import datetime
import enum
import fcntl
import functools
import hashlib
import json
import os
import random
import re
import shlex
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from re import Pattern
from typing import (
    TYPE_CHECKING,
    Any,
    ClassVar,
    Generic,
    Literal,
    Optional,
    Protocol,
    Self,
    TypeAlias,
    TypeVar,
    Union,
    cast,
    final,
)

import gluetool
import gluetool.log
import gluetool.utils
import sqlalchemy
import sqlalchemy.orm.session
from gluetool.result import Error, Ok, Result
from pint import Unit
from returns.pipeline import is_successful
from returns.result import Failure as _Error, Result as _Result, Success as _Ok
from tmt.hardware import UNITS
from typing_extensions import TypedDict

from .. import (
    Failure,
    JSONType,
    Sentry,
    SerializableContainer,
    TracingOp,
    log_dict_yaml,
    process_output_to_str,
    render_template,
    rewrap_to_gluetool,
    safe_call,
    template_environment,
)
from ..cache import get_cached_mapping_item, get_cached_mapping_values, refresh_cached_mapping
from ..context import CACHE, LOGGER
from ..db import (
    GuestLog,
    GuestLogBlob as GuestLogBlobDB,
    GuestLogContentType,
    GuestLogState,
    GuestRequest,
    GuestTag,
    Pool,
    PoolTag,
    SafeQuery,
    SSHKey,
    Transaction,
)
from ..environment import (
    Environment,
    Flavor,
    FlavorBoot,
    FlavorBootMethodType,
    FlavorDisk,
    FlavorDisks,
    MeasurableConstraintValueType,
    SizeType,
)
from ..knobs import KNOB_POOL_ENABLED, Knob
from ..metrics import PoolCostsMetrics, PoolMetrics, PoolResourcesMetrics, PoolResourcesUsage, ResourceType
from ..script import hook_engine

if TYPE_CHECKING:
    from ._image_flavor_filtering import FilterReturnType, FilterRuling

T = TypeVar('T')
FlavorT = TypeVar('FlavorT', bound=Flavor)

#: Represents a type of backend flavor representation. It may be a data type based on JSON CLI output, or classes
#: provided by 3rd party backend library, but in every case its structure is not defined by Artemis.
#:
#: Backend counterpart of our :py:class:`tft.artemis.environment.Flavor`.
BackendFlavorT = TypeVar('BackendFlavorT')

Tags = dict[str, str]

UNKNOWN_FLAVOR_NAME = '<unknown>'

# Types for configuration of custom/patched flavors
#
# NOTE: sometimes we cannot use class-based approach to TypedDict because some keys contain dashes.

#: pools[].parameters.{custom-flavors,patch-flavors}[].cpu
ConfigFlavorCPUSpecType = TypedDict(
    'ConfigFlavorCPUSpecType',
    {
        'family': Optional[int],
        'family-name': Optional[str],
        'model': Optional[int],
        'model-name': Optional[str],
        'stepping': Optional[int],
        'flag': Optional[list[str]],
        'processors': Optional[int],
        'threads-per-core': Optional[int],
    },
)


#: pools[].parameters.{custom-flavors,patch-flavors}[].disk (static disk)
ConfigFlavorDiskSpecificSpecType = TypedDict(
    'ConfigFlavorDiskSpecificSpecType',
    {
        'size': Optional[Union[int, str]],
        'model-name': Optional[str],
    },
)

#: pools[].parameters.{custom-flavors,patch-flavors}[].disk (expansion)
ConfigFlavorDiskExpansionSpecType = TypedDict(
    'ConfigFlavorDiskExpansionSpecType',
    {
        'max-count': int,
        'min-size': Optional[Union[int, str]],
        'max-size': Optional[Union[int, str]],
        'model-name': Optional[str],
    },
)

ConfigFlavorDiskExpandedSpecType = TypedDict(
    'ConfigFlavorDiskExpandedSpecType', {'additional-disks': ConfigFlavorDiskExpansionSpecType}
)

ConfigFlavorDiskSpecType = Union[ConfigFlavorDiskSpecificSpecType, ConfigFlavorDiskExpandedSpecType]

#: pools[].parameters.{custom-flavors,patch-flavors}[].gpu
ConfigFlavorGPUSpecType = TypedDict(
    'ConfigFlavorGPUSpecType',
    {
        'device': Optional[int],
        'device-name': Optional[str],
        'vendor': Optional[int],
        'vendor-name': Optional[str],
        'driver': Optional[str],
    },
)


#: pools[].parameters.{custom-flavors,patch-flavors}[].system
ConfigFlavorSystemSpecType = TypedDict(
    'ConfigFlavorSystemSpecType',
    {
        'model': Optional[int],
        'model-name': Optional[str],
        'vendor': Optional[int],
        'vendor-name': Optional[str],
        'numa-nodes': Optional[int],
    },
)


#: pools[].parameters.{custom-flavors,patch-flavors}[].tpm
class ConfigFlavorTPMSpecType(TypedDict):
    version: Optional[str]


#: pools[].parameters.{custom-flavors,patch-flavors}[].virtualization
ConfigFlavorVirtualizationSpecType = TypedDict(
    'ConfigFlavorVirtualizationSpecType',
    {
        'confidential': Optional[bool],
        'is-supported': Optional[bool],
        'is-virtualized': Optional[bool],
        'hypervisor': Optional[str],
    },
)


#: pools[].parameters.{custom-flavors,patch-flavors}[].compatible
class ConfigFlavorCompatibleSpecType(TypedDict):
    distro: list[str]


#: pools[].parameters.{custom-flavors,patch-flavors}[].boot
class ConfigFlavorBootSpecType(TypedDict):
    method: list[FlavorBootMethodType]


#: pools[].parameters.patch-flavors[]
ConfigPatchFlavorSpecType = TypedDict(
    'ConfigPatchFlavorSpecType',
    {
        'name': str,
        'name-regex': str,
        'arch': str,
        'compatible': ConfigFlavorCompatibleSpecType,
        'cpu': ConfigFlavorCPUSpecType,
        'disk': list[ConfigFlavorDiskSpecType],
        'gpu': ConfigFlavorGPUSpecType,
        'system': ConfigFlavorSystemSpecType,
        'tpm': ConfigFlavorTPMSpecType,
        'virtualization': ConfigFlavorVirtualizationSpecType,
        'boot': ConfigFlavorBootSpecType,
        'memory': str,
    },
)


#: pools[].parameters.custom-flavors[]
class ConfigCustomFlavorSpecType(TypedDict):
    name: str
    base: str
    arch: str
    memory: str
    compatible: ConfigFlavorCompatibleSpecType
    cpu: ConfigFlavorCPUSpecType
    disk: list[ConfigFlavorDiskSpecType]
    gpu: ConfigFlavorGPUSpecType
    system: ConfigFlavorSystemSpecType
    tpm: ConfigFlavorTPMSpecType
    virtualization: ConfigFlavorVirtualizationSpecType
    boot: ConfigFlavorBootSpecType


ConfigFlavorSpecType = Union[ConfigPatchFlavorSpecType, ConfigCustomFlavorSpecType]


#: pools[].parameters.patch-images[].ssh
class ConfigImageSSHSpecType(TypedDict, total=False):
    username: str
    port: int


#: pools[].parameters.patch-images[].compatible
class ConfigImageCompatibleSpecType(TypedDict, total=False):
    distro: list[str]


ConfigImageSpecType = TypedDict(
    'ConfigImageSpecType',
    {
        'name': str,
        'name-regex': str,
        'ssh': ConfigImageSSHSpecType,
        'supports-kickstart': bool,
        'compatible': ConfigImageCompatibleSpecType,
    },
)


BaseConfigImageFilter = TypedDict(
    'BaseConfigImageFilter',
    {
        'name-regex': str,
    },
    total=False,
)


#: pools[].capabilities.disable-guest-logs
ConfigCapabilitiesDisableGuestLogType = TypedDict(
    'ConfigCapabilitiesDisableGuestLogType', {'log-name': str, 'content-type': str}
)


#: pools[].capabilities
ConfigCapabilitiesType = TypedDict(
    'ConfigCapabilitiesType',
    {
        'supported-architectures': Union[Literal['any'], list[str]],
        'supports-hostnames': Union[str, bool],
        'supports-spot-instances': Union[str, bool],
        'supports-confidential-computing': Union[str, bool],
        'disable-guest-logs': list[ConfigCapabilitiesDisableGuestLogType],
    },
)


IP_ADDRESS_PATTERN = re.compile(r'((?:[0-9]{1,3}\.){3}[0-9]{1,3})')


KNOB_INSTANCE_NAME_TEMPLATE: Knob[str] = Knob(
    'artemis.mapping.instance-name.template',
    'A pattern for artemis guest name',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_INSTANCE_NAME_TEMPLATE',
    cast_from_str=str,
    default='artemis-{{ GUESTNAME }}',
)

KNOB_INSTANCE_FLAVOR_TAG: Knob[str] = Knob(
    'artemis.instance.flavor.tag',
    'Artemis tag to hold the actual instance flavor',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_INSTANCE_FLAVOR_TAG',
    cast_from_str=str,
    default='ArtemisFlavor',
)


KNOB_DISPATCH_RESOURCE_CLEANUP_DELAY: Knob[int] = Knob(
    'pool.dispatch-resource-cleanup',
    """
    A delay, in seconds, to schedule pool resources release with. This may be useful for post mortem investigation
    of crashed resources.
    """,
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_DISPATCH_RESOURCE_CLEANUP_DELAY',
    cast_from_str=int,
    default=0,
)

KNOB_CLI_COMMAND_TIMEOUT_PATTERNS: Knob[str] = Knob(
    'cli.command.timeout.patterns',
    'Timeout and command patterns: "<timeout1>:<pattern1>;<timeout2>:<pattern2>;...',
    has_db=False,
    envvar='ARTEMIS_CLI_COMMAND_TIMEOUT_PATTERNS',
    cast_from_str=str,
    default=r'3600:.*',
)

KNOB_CLI_COMMAND_TIMEOUT_KILL_DELAY: Knob[int] = Knob(
    'cli.command.timeout.kill-delay',
    'How long to wait before sending SIGKILL to commands that did not finish after running out of time.',
    has_db=False,
    envvar='ARTEMIS_CLI_COMMAND_TIMEOUT_KILL_DELAY',
    cast_from_str=int,
    default=10,
)

KNOB_LOGGING_SLOW_CLI_COMMANDS: Knob[bool] = Knob(
    'logging.cli.slow-commands',
    """
    When enabled, Artemis would log "slow" CLI commands - commands whose execution took longer than
    ARTEMIS_LOG_SLOW_CLI_COMMAND_THRESHOLD seconds.
    """,
    has_db=False,
    envvar='ARTEMIS_LOG_SLOW_CLI_COMMANDS',
    cast_from_str=gluetool.utils.normalize_bool_option,
    default=False,
)

KNOB_LOGGING_SLOW_CLI_COMMAND_THRESHOLD: Knob[float] = Knob(
    'logging.cli.slow-command-threshold',
    'Minimal time, in seconds, spent executing a CLI command for it to be reported as "slow".',
    has_db=False,
    envvar='ARTEMIS_LOG_SLOW_CLI_COMMAND_THRESHOLD',
    cast_from_str=float,
    default=10.0,
)

KNOB_LOGGING_SLOW_CLI_COMMAND_PATTERN: Knob[str] = Knob(
    'logging.cli.slow-command-pattern',
    'Log only slow commands matching the pattern.',
    has_db=False,
    envvar='ARTEMIS_LOG_SLOW_CLI_COMMAND_PATTERN',
    cast_from_str=str,
    default=r'.*',
)

KNOB_UPDATE_GUEST_REQUEST_TICK: Knob[int] = Knob(
    'pool.update-guest-request-tick',
    'A delay, in seconds, between two calls of `update-guest-request` task checking provisioning progress.',
    # TODO: enable DB backing, but that will require more handling in drivers if fetching this value fails.
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_UPDATE_GUEST_REQUEST_TICK',
    cast_from_str=int,
    default=30,
)

KNOB_UPDATE_GUEST_REQUEST_LOG_TICK: Knob[int] = Knob(
    'pool.update-guest-request.log-tick',
    'How long, in seconds, to take between updating a guest log.',
    # TODO: enable DB backing, but that will require more handling in drivers if fetching this value fails.
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_UPDATE_GUEST_REQUEST_LOG_TICK',
    cast_from_str=int,
    default=300,
)


def parse_size(value: str) -> SizeType:
    """
    Parse a size, e.g. ``32 MiB`` or ``1 GB``. A number without units is a number of bytes.

    :raises pint.DimensionalityError: when the value is not a size, e.g. ``10 s``.
    :raises ValueError: when the value is smaller than one byte, e.g. ``0`` or ``-1 MiB``.
    """

    size = UNITS(value.strip())

    if size.unitless:
        size = size * UNITS.bytes

    size = size.to(UNITS.bytes)

    if size.magnitude < 1:
        raise ValueError(f'size must be at least 1 byte: {value}')

    return cast(SizeType, size)


def parse_positive_int(value: str) -> int:
    """
    Parse a positive integer.

    :raises ValueError: when the value is not an integer, or when it is smaller than one.
    """

    number = int(value)

    if number < 1:
        raise ValueError(f'value must be at least 1: {value}')

    return number


KNOB_UPDATE_GUEST_REQUEST_LOG_MAX_SIZE: Knob[SizeType] = Knob(
    'pool.update-guest-request.log-max-size',
    """
    The maximum size of a guest log Artemis downloads over HTTP and stores as a blob, e.g. `32 MiB` or `1 GB`.
    A number without units is a number of bytes. Larger logs are truncated: only their tail is stored, together with
    a note pointing to the full log. When the remote server does not support range requests, Artemis reads at most
    `pool.update-guest-request.log-tail-search-factor` times the limit; a log larger than that keeps its head, or,
    when its size is unknown, the last bytes read.
    """,
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_UPDATE_GUEST_REQUEST_LOG_MAX_SIZE',
    cast_from_str=parse_size,
    default=UNITS('32 MiB'),
    default_label='32 MiB',
    cast_to_str=str,
)

KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_FACTOR: Knob[int] = Knob(
    'pool.update-guest-request.log-tail-search-factor',
    """
    When the remote server does not support range requests, Artemis reads the guest log looking for its tail, but
    stops after this many times `pool.update-guest-request.log-max-size`. That bounds the time and bandwidth spent
    on a single log. Must be at least 1.
    """,
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_FACTOR',
    cast_from_str=parse_positive_int,
    default=8,
)

KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_CHUNK_SIZE: Knob[SizeType] = Knob(
    'pool.update-guest-request.log-tail-search-chunk-size',
    """
    The size of chunks Artemis reads while looking for the tail of a guest log, e.g. `1 MiB` or `64 KiB`. A number
    without units is a number of bytes.
    """,
    has_db=False,
    envvar='ARTEMIS_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_CHUNK_SIZE',
    cast_from_str=parse_size,
    default=UNITS('1 MiB'),
    default_label='1 MiB',
    cast_to_str=str,
)

KNOB_LOGGING_CLI_OUTPUT: Knob[bool] = Knob(
    'logging.cli.commands',
    """
    When enabled, Artemis would log CLI commands.
    """,
    has_db=False,
    envvar='ARTEMIS_LOG_CLI_COMMANDS',
    cast_from_str=gluetool.utils.normalize_bool_option,
    default=False,
)

KNOB_LOGGING_CLI_COMMAND_PATTERN: Knob[str] = Knob(
    'logging.cli.command-pattern',
    'Log only commands matching the pattern.',
    has_db=False,
    envvar='ARTEMIS_LOG_CLI_COMMAND_PATTERN',
    cast_from_str=str,
    default=r'.*',
)

KNOB_DEFAULT_POST_INSTALL_TEMPLATE: Knob[str] = Knob(
    'pool.default-post-install-template',
    'A post install template to use if nothing specific is defined in pool configuration',
    has_db=False,
    envvar='ARTEMIS_DEFAULT_POST_INSTALL_TEMPLATE',
    cast_from_str=str,
    default="""
{% if GUEST_REQUEST.post_install_script %}
{{ GUEST_REQUEST.post_install_script }}
{% endif %}
""",
)

KNOB_CLI_SESSION_CONFIGURATION_DIR: Knob[str] = Knob(
    'pool.cli-session-configuration-dir',
    'Path to directory where directories for CLI sessions will be created',
    has_db=False,
    envvar='ARTEMIS_CLI_SESSION_CONFIGURATION_DIR',
    cast_from_str=str,
    default='/var/tmp/artemis/cli-sessions',
)

KNOB_PARALLEL_CLI_SESSIONS: Knob[int] = Knob(
    'pool.max-parallel-cli-sessions',
    'A maximum number of parallel CLI sessions for the same pool',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_MAX_PARALLEL_CLI_SESSIONS',
    cast_from_str=int,
    # NOTE(ivasilev) The number of parallel sessions is still trial and error, let's keep 4 for now and increase later.
    default=4,
)

KNOB_RESOURCES_PER_REQUEST_LIMIT: Knob[int] = Knob(
    'pool.resources-per-request-limit',
    'Maximum number of resources allowed to be present in cloud simultaneously for a single guest request',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_POOL_RESOURCES_PER_REQUEST_LIMIT',
    cast_from_str=int,
    default=7,
)


# Precompile the slow command pattern
try:
    SLOW_CLI_COMMAND_PATTERN = re.compile(KNOB_LOGGING_SLOW_CLI_COMMAND_PATTERN.value)

except Exception as exc:
    Failure.from_exc(
        'failed to compile ARTEMIS_LOG_SLOW_CLI_COMMAND_PATTERN pattern',
        exc,
        pattern=KNOB_LOGGING_SLOW_CLI_COMMAND_PATTERN.value,
    ).handle(LOGGER.get())

    sys.exit(1)


# Precompile the logged command pattern
try:
    CLI_COMMAND_PATTERN = re.compile(KNOB_LOGGING_CLI_COMMAND_PATTERN.value)

except Exception as exc:
    Failure.from_exc(
        'failed to compile ARTEMIS_LOG_CLI_COMMAND_PATTERN pattern', exc, pattern=KNOB_LOGGING_CLI_COMMAND_PATTERN.value
    ).handle(LOGGER.get())

    sys.exit(1)


# Precompile the timeout command patterns
try:
    CLI_TIMEOUT_PATTERNS: list[tuple[Pattern[str], int]] = [
        (re.compile(command_pattern.split(':', 1)[1]), int(command_pattern.split(':', 1)[0]))
        for command_pattern in KNOB_CLI_COMMAND_TIMEOUT_PATTERNS.value.split(';')
    ]

except Exception as exc:
    Failure.from_exc(
        'failed to compile ARTEMIS_CLI_COMMAND_TIMEOUT_PATTERNS pattern',
        exc,
        pattern=KNOB_CLI_COMMAND_TIMEOUT_PATTERNS.value,
    ).handle(LOGGER.get())

    sys.exit(1)


if hasattr(shlex, 'join'):
    # We cannot use `type: ignore` comment here, because it applies to Python 3.7 only, where `shlex.join`
    # does not exist. In newer Python versions, is does and therefore the ignore hint is reported as unused.
    # And there is no way to disable *that* report :/ See https://github.com/python/mypy/issues/8823
    # Trying to work around this with a bit of `getattr()` - we *know* the attribute exists, and the types
    # are a match, we just need to fool mypy a bit.
    command_join = shlex.join

else:

    def command_join(split_command: Iterable[str]) -> str:
        return ' '.join(shlex.quote(arg) for arg in split_command)


class _AnyArchitecture:
    def __repr__(self) -> str:
        return '<Any>'


AnyArchitecture = _AnyArchitecture()


@dataclasses.dataclass
class CLIOutput:
    #: CLI tool output.
    process_output: gluetool.utils.ProcessOutput

    #: Shortcut to :py:attr:`output`.stdout
    stdout: str

    #: If JSON output was expected by CLI caller, this attribute carries tool output converted to a data structure.
    json: Optional[JSONType] = None


class PoolLogger(gluetool.log.ContextAdapter):
    def __init__(self, logger: gluetool.log.ContextAdapter, poolname: str) -> None:
        super().__init__(logger, {'ctx_pool_name': (10, poolname)})

    @property
    def poolname(self) -> str:
        return cast(str, self._contexts['pool_name'][1])


class ErrorCauses(enum.Enum):
    """
    A base class for enums listing various error causes recognized by pools for the purpose of collecting metrics.
    """

    NONE = 'none'


class CommonErrorCauses(enum.Enum):
    NONE = 'none'
    RESOURCE_METRICS_REFRESH_FAILED = 'resource-metrics-refresh-failed'
    FLAVOR_INFO_REFRESH_FAILED = 'flavor-info-refresh-failed'
    IMAGE_INFO_REFRESH_FAILED = 'image-info-refresh-failed'
    CLI_SESSION_FLOCK_FAILED = 'cli-session-flock-failed'


COMMON_ERROR_CAUSE_PATTERNS: dict[enum.Enum, Pattern[str]] = {
    CommonErrorCauses.CLI_SESSION_FLOCK_FAILED: re.compile(r'cli-session-flock-failed'),
}


ErrorCausesT = TypeVar('ErrorCausesT', bound=enum.Enum, covariant=True)  # noqa: PLC0105


class ErrorCauseExtractor(Protocol, Generic[ErrorCausesT]):
    def __call__(
        self, *, content: Optional[str] = None, output: Optional[gluetool.utils.ProcessOutput] = None
    ) -> ErrorCausesT:
        pass


def create_error_cause_extractor(
    causes: type[ErrorCausesT], patterns: Optional[dict[ErrorCausesT, Pattern[str]]] = None
) -> ErrorCauseExtractor[ErrorCausesT]:
    def _extract_from_text(content: Optional[str]) -> Optional[ErrorCausesT]:
        if content is None:
            return None

        actual_patterns = cast(dict[ErrorCausesT, Pattern[str]], COMMON_ERROR_CAUSE_PATTERNS).copy()
        actual_patterns.update(patterns or {})

        for cause, pattern in actual_patterns.items():
            if not pattern.search(content):
                continue

            return cause

        return None

    def _extractor(
        *,
        content: Optional[str] = None,
        output: Optional[gluetool.utils.ProcessOutput] = None,
    ) -> ErrorCausesT:
        cause = _extract_from_text(content)

        if cause:
            return cause

        if output:
            if output.exit_code == 0:
                return cast(ErrorCausesT, cast(ErrorCauses, causes).NONE)

            stderr = process_output_to_str(output, stream='stderr')

            cause = _extract_from_text(stderr.strip() if stderr is not None else None)

            if cause:
                return cause

            stdout = process_output_to_str(output, stream='stdout')

            cause = _extract_from_text(stdout.strip() if stdout is not None else None)

            if cause:
                return cause

        return cast(ErrorCausesT, cast(ErrorCauses, causes).NONE)

    return _extractor


@dataclasses.dataclass(repr=False)
class PoolImageSSHInfo(SerializableContainer):
    username: str = 'root'
    port: int = 22


@dataclasses.dataclass(repr=False)
class PoolImageCompatible(SerializableContainer):
    distro: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass(repr=False)
class PoolImageInfo(SerializableContainer):
    """
    Describes important information about a pool image.

    Name vs ID: many pool backends support 2 ways how to identify an image, a name and an ID. One is often nice
    and good looking, the other is ugly and hard to quickly identify. When talking to their backends, drivers
    almost exclusively use the ID, but when presenting information to users (logs, Sentry issues, events, compose
    => image mappings, and so on) the name is much better.

    :ivar name: a human-readable, easy-to-follow **name** of the image. It usually consists of distribution name,
        its version, maybe a release date and architecture, describing altogether what OS the image provides. For
        example, ``RHEL-8.3.0-20201012-x86_64`` is a typical "image name".
    :ivar id: ID of the image as understood by the pool backed. Images are often assigned an ID, ugly looking
        hash-ish ID the pool backend then uses to identify the image. :py:attr:`name` is supported by these
        clouds to make the situation easier for punny humans.
    """

    name: str
    id: str

    arch: Optional[str]
    boot: FlavorBoot
    ssh: PoolImageSSHInfo

    supports_kickstart: bool

    compatible: PoolImageCompatible

    created_at: Optional[datetime.datetime]

    def serialize_scrubbed(self) -> dict[str, Any]:
        """
        Serialize properties to JSON while scrubbing sensitive information.

        :returns: serialized form of flavor properties.
        """

        serialized = self.serialize()

        del serialized['id']

        return serialized

    def serialize(self) -> dict[str, Any]:
        serialized = super().serialize()

        if self.created_at:
            serialized['created_at'] = self.created_at.strftime(RESOURCE_CTIME_FMT)

        return serialized

    @classmethod
    def unserialize(cls, serialized: dict[str, Any]) -> 'PoolImageInfo':
        if 'compatible' not in serialized:
            serialized['compatible'] = {'distro': []}

        pool_image_info = super().unserialize(serialized)

        if serialized['created_at']:
            pool_image_info.created_at = datetime.datetime.strptime(serialized['created_at'], RESOURCE_CTIME_FMT)

        return pool_image_info

    @property
    def age(self) -> datetime.timedelta:
        if self.created_at is None:
            return datetime.timedelta()

        return datetime.datetime.utcnow() - self.created_at


class FlavorKeyGetterType(Protocol):
    def __call__(
        self, flavor: Flavor
    ) -> tuple[int, int, MeasurableConstraintValueType, tuple[MeasurableConstraintValueType, ...]]:
        pass


def flavor_to_key(
    flavor: Flavor,
) -> tuple[int, int, MeasurableConstraintValueType, tuple[MeasurableConstraintValueType, ...]]:
    # All are optional, meaning "don't care", and in this sorting it doesn't matter (possible?)
    # TODO: better algorithm would be better, one aware of optional values (first? last?)
    return (
        flavor.cpu.cores or 0,
        flavor.cpu.processors or 0,
        flavor.memory or 0,
        tuple(disk.size or 0 for disk in flavor.disk),
    )


@dataclasses.dataclass
class PoolCapabilities:
    supported_architectures: Union[list[str], _AnyArchitecture] = AnyArchitecture

    supports_console_url: bool = False

    #: If set, the pool provides spot instances. Otherwise, only regular instances are supported.
    supports_spot_instances: bool = False

    #: If set, the pool supports confidential computing.
    supports_confidential_computing: bool = False

    #: If set, the driver can handle the post-installation script on its own. Otherwise, Artemis core will
    #: execute it in the preparation stage.
    supports_native_post_install_script: bool = False

    #: List of log name/log content type pairs describing that logs are supported by the driver.
    supported_guest_logs: list[tuple[str, GuestLogContentType]] = dataclasses.field(default_factory=list)

    #: If set, the pool can find instances by their hostnames.
    supports_hostnames: bool = False

    #: If set, the pool supports kickstart and will handle it itself. If not set, Artemis will run
    #: a series of tasks to reinstall the guest to apply the requested kickstart directives.
    supports_native_kickstart: bool = False

    def supports_arch(self, arch: str) -> bool:
        """
        Check whether a given architecture is supported. It is either listed among architectures supported
        by the pool, or pool supports *any* architecture.

        :param arch: architecture to test support for.
        """

        if self.supported_architectures is AnyArchitecture:
            return True

        # Here we know the attribute must be a list, because we ruled out the `AnyArchitecture` above, but mypy
        # can't deduce it.
        return arch in cast(list[str], self.supported_architectures)

    def supports_guest_log(self, logname: str, contenttype: GuestLogContentType) -> bool:
        return (logname, contenttype) in self.supported_guest_logs


@dataclasses.dataclass
class ConsoleUrlData:
    """
    Base class for guest console data.
    """

    type: str
    url: str
    expires: datetime.datetime


SerializedPoolData = dict[str, Any]


@dataclasses.dataclass(frozen=True)
class PoolData:
    """
    Base class for containers of pool-specific data stored in guests requests. It is up to each driver
    to declare its own fields.
    """

    def serialize(self) -> SerializedPoolData:
        return dataclasses.asdict(self)

    @classmethod
    def unserialize(cls, serialized: SerializedPoolData) -> Self:
        return cls(**serialized)

    @property
    def is_empty(self) -> bool:
        """
        Whether the container contains allocated resources.

        The default implementation checks if all fields are unset. Drivers may override this to implement custom logic,
        such as preserving certain tracking fields that shouldn't affect the "empty" determination.

        :returns: True if no resources are allocated, False otherwise.
        """

        serialized = self.serialize()

        return serialized == {} or all(not value for value in serialized.values())

    def reset(self) -> Self:
        """
        Return an instance with all fields set to their defaults.
        """

        return type(self)()


@dataclasses.dataclass
class CanAcquire:
    """
    Container for reporting whether a pool can deliver for the given request.
    """

    #: Whether the pool can deliver.
    can_acquire: bool = True

    #: If the pool cannot satisfy the request, it may share one or more reasons why it is so. Each instance of
    #: :py:class:`Failure` shall represent one such reason, and its :py:attr:`Failure.recoverable` shall signal whether
    #: it is a temporary limitation or not.
    reason: Optional[Failure] = None

    details: list[Any] = dataclasses.field(default_factory=list[Any])

    @classmethod
    def cannot(cls, message: str, *, recoverable: bool = False, details: Optional[list[Any]] = None) -> 'CanAcquire':
        return CanAcquire(can_acquire=False, reason=Failure(message, recoverable=recoverable), details=details or [])


class ProvisioningState(enum.Enum):
    """
    State of the provisioning. Used by drivers to notify the core workflow about the progress.
    """

    #: Provisioning is still incomplete, yet progressing without issues.
    PENDING = 'pending'

    #: Provisioning is complete.
    COMPLETE = 'complete'

    #: For some driver-specirfic reasons, the provisioning should be cancelled.
    CANCEL = 'cancel'

    #: Guest request cannot be satisfied but could not be determined before provisioning.
    FAILED = 'failed'


@dataclasses.dataclass
class ProvisioningProgress:
    """
    Container for reporting provisioning progress by drivers.
    """

    #: State of the provisioning.
    state: ProvisioningState

    #: Pool-specific data drivers wishes to store for the guest request in question.
    pool_data: PoolData

    #: If the provisioning is complete - ``is_acquired`` is set to ``True``, driver is expected
    #: to set this property to guest's IP address.
    address: Optional[str] = None

    #: If set, update guest request SSH info to match provided values.
    #: The field is used by drivers to express SSH parameters when known.
    ssh_info: Optional[PoolImageSSHInfo] = None

    #: If set, it represents a suggestion from the pool driver: it does not make much sense
    #: to run :py:meth:`PoolDriver.update_guest` sooner than this many seconds in the future.
    #:
    #: If unset, :py:data:`KNOB_UPDATE_GUEST_REQUEST_TICK` will be used as a default value.
    delay_update: Optional[int] = None

    #: If pool driver encountered errors that were not critical enough to be returned immediately, causing
    #: reschedule of the provisioning step, then to make them visible and logged, such failures should
    #: be stored in this list.
    pool_failures: list[Failure] = dataclasses.field(default_factory=list)


class ReleasePoolResourcesState(enum.Enum):
    """
    State of the release pool resources.
    """

    #: The resource cannot be released at the current time because it is blocked by another resource but should be
    #: possible to release at a later time.
    BLOCKED = 'blocked'

    #: The resource was successfully released or a request was accepted by the remote and the resource is guaranteed to
    #: be released.
    RELEASED = 'released'


class WatchdogState(enum.Enum):
    """
    State of the guest watchdog.
    """

    CONTINUE = 'continue'
    COMPLETE = 'complete'


S = TypeVar('S', bound='PoolResourcesIDs')

SerializedPoolResourcesIDs = str

#: Used to serialize ``datetime`` instances that are part of ``PoolResourcesIDs``.
RESOURCE_CTIME_FMT: str = '%Y-%m-%dT%H:%M:%S.%f'


@dataclasses.dataclass
class PoolResourcesIDs(SerializableContainer):
    """
    Container for various pool resource IDs, used for scheduling their removal.

    Serves as a base class for pool-specific implementations that add the actual fields for resources and IDs.
    """

    ctime: Optional[datetime.datetime] = None

    def is_empty(self) -> bool:
        return all(value is None for key, value in dataclasses.asdict(self).items() if key != 'ctime')

    def serialize(self) -> dict[str, Any]:
        serialized = super().serialize()

        # Convert datetime object to string
        serialized['ctime'] = serialized['ctime'].strftime(RESOURCE_CTIME_FMT) if serialized['ctime'] else None

        return serialized

    @classmethod
    def unserialize(cls, serialized: dict[str, Any]) -> Self:
        # Convert ctime string to datetime object
        serialized['ctime'] = (
            datetime.datetime.strptime(serialized['ctime'], RESOURCE_CTIME_FMT) if serialized['ctime'] else None
        )

        return cls(**serialized)

    # Overwriting (un)serialize methods because we have a dedicated serialized type.
    def serialize_to_json(self) -> SerializedPoolResourcesIDs:
        return super().serialize_to_json()

    @classmethod
    def unserialize_from_json(cls, serialized: SerializedPoolResourcesIDs) -> Self:
        return super().unserialize_from_json(serialized)


def _spec_to_unit(
    value: Union[str, int], error_msg: str, error_details: dict[str, Any], default_units: Unit = UNITS.bytes
) -> Result[Optional[SizeType], Failure]:
    r_value = safe_call(UNITS, str(value))
    if r_value.is_error:
        return Error(Failure.from_failure(error_msg, r_value.unwrap_error(), details=error_details))
    raw_value = r_value.unwrap()

    res = (raw_value * default_units) if (isinstance(raw_value, (int, float)) or raw_value.unitless) else raw_value

    return Ok(res)


def _parse_flavor_disk_size(
    field_name: str, value: Optional[Union[str, int]], disk: FlavorDisk
) -> Result[Optional[SizeType], Failure]:
    if value is None:
        return Ok(None)

    property_name = field_name.replace('-', '_')

    r_value = _spec_to_unit(
        value=value, error_msg=f'failed to parse flavor disk.{field_name}', error_details={property_name: value}
    )
    if r_value.is_error:
        return Error(r_value.unwrap_error())

    real_value = r_value.unwrap()

    setattr(disk, property_name, real_value)

    return Ok(real_value)


def _apply_flavor_specification(flavor: Flavor, flavor_spec: ConfigFlavorSpecType) -> Result[None, Failure]:
    """
    Apply a flavor specification - originating from the configuration - to a given flavor.

    This is a helper for building custom and patching existing flavors. Both kinds use the same configuration
    fields.
    """

    if 'arch' in flavor_spec:
        flavor.arch = flavor_spec['arch']

    if 'boot' in flavor_spec:
        boot_patch = flavor_spec['boot']

        if 'method' in boot_patch:
            flavor.boot = FlavorBoot(method=boot_patch['method'])

    if 'compatible' in flavor_spec:
        compatible_patch = flavor_spec['compatible']

        if 'distro' in compatible_patch:
            flavor.compatible.distro = compatible_patch['distro']

    if 'cpu' in flavor_spec:
        cpu_patch = flavor_spec['cpu']

        if 'processors' in cpu_patch:
            flavor.cpu.processors = cpu_patch['processors']

        if 'threads-per-core' in cpu_patch:
            flavor.cpu.threads_per_core = cpu_patch['threads-per-core']

        if 'family' in cpu_patch:
            flavor.cpu.family = cpu_patch['family']

        if 'family-name' in cpu_patch:
            flavor.cpu.family_name = cpu_patch['family-name']

        if 'model' in cpu_patch:
            flavor.cpu.model = cpu_patch['model']

        if 'model-name' in cpu_patch:
            flavor.cpu.model_name = cpu_patch['model-name']

        if 'stepping' in cpu_patch:
            flavor.cpu.stepping = cpu_patch['stepping']

        if 'flag' in cpu_patch:
            flavor.cpu.flag = cpu_patch['flag'] or []

    if 'disk' in flavor_spec:
        # TODO: introduce way how to actually patch the list of disks, instead of recreating it. It's easier,
        # but hardly future-proof.
        patched_disks: list[FlavorDisk] = []

        for disk_patch in flavor_spec['disk']:
            disk = FlavorDisk()
            patched_disks.append(disk)

            if 'additional-disks' not in disk_patch:
                r_size = _parse_flavor_disk_size('size', disk_patch.get('size'), disk)

                if r_size.is_error:
                    return Error(r_size.unwrap_error())

                if disk_patch.get('model-name'):
                    disk.model_name = disk_patch.get('model-name')

            else:
                expansion_disk_patch = cast(ConfigFlavorDiskExpandedSpecType, disk_patch)['additional-disks']

                disk.is_expansion = True
                disk.max_additional_items = expansion_disk_patch['max-count']

                r_size = _parse_flavor_disk_size('min-size', expansion_disk_patch['min-size'], disk)

                if r_size.is_error:
                    return Error(r_size.unwrap_error())

                r_size = _parse_flavor_disk_size('max-size', expansion_disk_patch['max-size'], disk)

                if r_size.is_error:
                    return Error(r_size.unwrap_error())

                if disk_patch.get('model-name'):
                    disk.model_name = expansion_disk_patch.get('model-name')

        flavor.disk = FlavorDisks(patched_disks)

    if 'gpu' in flavor_spec:
        gpu_patch = flavor_spec['gpu']

        if 'device-name' in gpu_patch:
            flavor.gpu.device_name = gpu_patch['device-name']

        if 'device' in gpu_patch:
            flavor.gpu.device = gpu_patch['device']

        if 'vendor-name' in gpu_patch:
            flavor.gpu.vendor_name = gpu_patch['vendor-name']

        if 'vendor' in gpu_patch:
            flavor.gpu.vendor = gpu_patch['vendor']

        if 'driver' in gpu_patch:
            flavor.gpu.driver = gpu_patch['driver']

    if 'system' in flavor_spec:
        system_patch = flavor_spec['system']

        if 'model' in system_patch:
            flavor.system.model = system_patch['model']

        if 'model-name' in system_patch:
            flavor.system.model_name = system_patch['model-name']

        if 'numa-nodes' in system_patch:
            flavor.system.numa_nodes = system_patch['numa-nodes']

        if 'vendor' in system_patch:
            flavor.system.vendor = system_patch['vendor']

        if 'vendor-name' in system_patch:
            flavor.system.vendor_name = system_patch['vendor-name']

    if 'tpm' in flavor_spec:
        tpm_patch = flavor_spec['tpm']

        if 'version' in tpm_patch:
            flavor.tpm.version = tpm_patch['version']

    if 'virtualization' in flavor_spec:
        virtualization_patch = flavor_spec['virtualization']

        if 'confidential' in virtualization_patch:
            flavor.virtualization.confidential = virtualization_patch['confidential']

        if 'is-supported' in virtualization_patch:
            flavor.virtualization.is_supported = virtualization_patch['is-supported']

        if 'is-virtualized' in virtualization_patch:
            flavor.virtualization.is_virtualized = virtualization_patch['is-virtualized']

        if 'hypervisor' in virtualization_patch:
            flavor.virtualization.hypervisor = virtualization_patch['hypervisor']

    if 'memory' in flavor_spec:
        memory_patch = flavor_spec['memory']

        r_value = _spec_to_unit(
            value=memory_patch,
            error_msg='failed to parse flavor memory',
            error_details={'memory': memory_patch},
            default_units=UNITS.gibibytes,
        )
        if r_value.is_error:
            return Error(r_value.unwrap_error())

        flavor.memory = r_value.unwrap()

    return Ok(None)


def _patch_flavors(
    logger: gluetool.log.ContextAdapter, flavors: Mapping[str, Flavor], patches: list[ConfigPatchFlavorSpecType]
) -> Result[None, Failure]:
    """
    "Patch" existing flavors as specified by configuration.

    :param logger: logger to use for logging.
    :param flavors: a set of flavors to modify.
    :param patches: list of flavor patches.
    """

    if not patches:
        return Ok(None)

    log_dict_yaml(logger.debug, 'base flavors', flavors)

    for patch_spec in patches:
        if 'name' in patch_spec:
            flavorname = patch_spec['name']

            target_flavors = [flavors[flavorname]] if flavorname in flavors else []

        elif 'name-regex' in patch_spec:
            flavorname = patch_spec['name-regex']

            try:
                flavor_name_pattern = re.compile(flavorname)

            except re.error as exc:
                return Error(
                    Failure.from_exc('failed to compile patched flavor name-regex', exc, flavorname=flavorname)
                )

            target_flavors = [
                flavor for flavor in flavors.values() if flavor_name_pattern.match(flavor.name) is not None
            ]

        else:
            # guarded by schema validation, we should always have `name` or `name-regex`
            raise AssertionError('unreachable')

        if not target_flavors:
            return Error(Failure('unknown patched flavor', flavorname=flavorname))

        for target_flavor in target_flavors:
            r_apply_spec = _apply_flavor_specification(target_flavor, patch_spec)

            if r_apply_spec.is_error:
                return Error(
                    r_apply_spec.unwrap_error().update(flavorname=flavorname, target_flavorname=target_flavor.name)
                )

    return Ok(None)


def _custom_flavors(
    logger: gluetool.log.ContextAdapter, flavors: Mapping[str, FlavorT], patches: list[ConfigCustomFlavorSpecType]
) -> Result[list[FlavorT], Failure]:
    """
    Create custom flavors based on existing ones.

    Custom flavors are clones of existing flavors, but with some of the original properties changed in the clone.

    :param logger: logger to use for logging.
    :param flavors: actual existing flavors that serve as basis for custom flavors.
    :param patches: list of flavor patches.
    """

    if not patches:
        return Ok([])

    custom_flavors = []

    log_dict_yaml(logger.debug, 'base flavors', flavors)

    for custom_flavor_spec in patches:
        customname = custom_flavor_spec['name']

        # Either choose base flavor for modification or start on a blank canvas
        if 'base' in custom_flavor_spec:
            basename = custom_flavor_spec['base']

            if basename not in flavors:
                return Error(Failure('unknown base flavor', customname=customname, basename=basename))

            base_flavor = flavors[basename]

            custom_flavor = base_flavor.clone()
            custom_flavor.name = customname
        else:
            custom_flavor = Flavor(name=customname, id=customname)

        r_apply_spec = _apply_flavor_specification(custom_flavor, custom_flavor_spec)

        if r_apply_spec.is_error:
            failure = r_apply_spec.unwrap_error()
            failure.update(customname=customname, basename=basename)

            return Error(failure)

        custom_flavors.append(custom_flavor)

    log_dict_yaml(logger.debug, 'custom flavors', custom_flavors)

    return Ok(custom_flavors)


def _apply_image_specification(image: PoolImageInfo, image_spec: ConfigImageSpecType) -> Result[None, Failure]:
    """
    Apply an image specification - originating from the configuration - to a given image.

    This is a helper for building custom and patching existing images. Both kinds use the same configuration
    fields.
    """

    if 'ssh' in image_spec:
        ssh_patch = image_spec['ssh']

        if 'username' in ssh_patch:
            image.ssh.username = ssh_patch['username']

        if 'port' in ssh_patch:
            image.ssh.port = ssh_patch['port']

    if 'supports-kickstart' in image_spec:
        image.supports_kickstart = image_spec['supports-kickstart']

    if 'compatible' in image_spec:
        compatible_patch = image_spec['compatible']

        if 'distro' in compatible_patch:
            image.compatible.distro = compatible_patch['distro']

    return Ok(None)


@dataclasses.dataclass
class GuestLogBlob:
    ctime: datetime.datetime
    content: str
    content_hash: str

    def save(
        self,
        logger: gluetool.log.ContextAdapter,
        transaction: Transaction,
        guest_log: GuestLog,
        *,
        overwrite: bool = False,
    ) -> Result[None, Failure]:
        if guest_log.blobs and overwrite:
            return guest_log.blobs[0].update(logger, transaction, content=self.content, content_hash=self.content_hash)

        return GuestLogBlobDB.create(
            logger,
            transaction,
            guestname=guest_log.guestname,
            logname=guest_log.logname,
            contenttype=guest_log.contenttype,
            ctime=self.ctime,
            content=self.content,
            content_hash=self.content_hash,
        )

    @staticmethod
    def sanitize_content(content: str) -> str:
        """
        Sanitize log content to make it safe for database storage.

        :param content: raw log content string.
        :returns: sanitized log content string.
        """

        return content.replace('\x00', '\ufffd')

    @classmethod
    def from_content(cls, content: str) -> 'GuestLogBlob':
        """
        Populate GuestLogBlob from the contents and infer/calculate remaining fields.

        :param content: log content string.
        """

        content = cls.sanitize_content(content)

        return cls(
            ctime=datetime.datetime.utcnow(),
            content=content,
            content_hash=hashlib.sha256(content.encode('utf-8', errors='ignore')).hexdigest(),
        )


@dataclasses.dataclass
class GuestLogUpdateProgress:
    state: GuestLogState

    url: Optional[str] = None
    expires: Optional[datetime.datetime] = None

    overwrite: bool = False
    blobs: list[GuestLogBlob] = dataclasses.field(default_factory=list)

    #: If set, it represents a suggestion from the pool driver: it does not make much sense
    #: to run :py:meth:`PoolDriver.update_guest` sooner than this second in the future. If
    #: left unset, Artemis core will probably run the update as soon as possible.
    delay_update: Optional[int] = None

    @classmethod
    def from_snapshot(
        cls,
        logger: gluetool.log.ContextAdapter,
        log: GuestLog,
        timestamp: Optional[datetime.datetime],
        content: Optional[str],
        is_known_callback: Callable[[GuestLog, datetime.datetime, str, str], bool],
    ) -> 'GuestLogUpdateProgress':
        """
        Create guest log progress update from new "snapshot" content.

        :param logger: logger to use for logging.
        :param log: guest log to extend.
        :param timestamp: if not set, the progress update would state the log is still in ``PENDING`` state.
            If set, the timestamp would be assigned as "created at" timestamp to the new guest log blob.
        :param content: if not set, the progress update would state the log is still in ``PENDING`` state.
            If set, the content would be stored in the new guest log blob.
        :param is_known_callback: a callable returning ``True`` if the new snapshot content is already stored.
            In that case, no new blob would be added.
        """

        if timestamp is None:
            logger.info('no blob received')

            return GuestLogUpdateProgress(state=GuestLogState.PENDING)

        if content is None:
            logger.info('no log content received')

            return GuestLogUpdateProgress(state=GuestLogState.PENDING)

        content = GuestLogBlob.sanitize_content(content)

        content_hash = hashlib.sha256(content.encode('utf-8', errors='ignore')).hexdigest()

        if not log.blobs:
            logger.info(f'first log blob: {timestamp} {content_hash}')

            return GuestLogUpdateProgress(
                state=GuestLogState.IN_PROGRESS,
                blobs=[GuestLogBlob(ctime=timestamp, content=content, content_hash=content_hash)],
            )

        for blob in log.blobs:
            logger.info(f'existing log blob: {blob.ctime} {blob.content_hash}')

        if is_known_callback(log, timestamp, content, content_hash):
            logger.info(f'known log blob: {timestamp} {content_hash}')

            return GuestLogUpdateProgress(state=GuestLogState.IN_PROGRESS)

        logger.info(f'new log blob: {timestamp} {content_hash}')

        return GuestLogUpdateProgress(
            state=GuestLogState.IN_PROGRESS,
            blobs=[GuestLogBlob(ctime=timestamp, content=content, content_hash=content_hash)],
        )

    @classmethod
    def from_unabridged(
        cls,
        logger: gluetool.log.ContextAdapter,
        log: GuestLog,
        content: Optional[str],
    ) -> 'GuestLogUpdateProgress':
        """
        Create guest log progress update from new unabridged, complete content.

        :param logger: logger to use for logging.
        :param log: guest log to extend.
        :param content: if not set, the progress update would state the log is still in ``PENDING`` state.
            If set, the content would be stored as the new - and only - guest log blob.
        """

        if content is None:
            logger.info('no log content received')

            return GuestLogUpdateProgress(state=GuestLogState.PENDING, overwrite=True)

        blob = GuestLogBlob.from_content(content)

        if not log.blobs:
            logger.info(f'first log blob: {blob.ctime} {blob.content_hash}')

            return GuestLogUpdateProgress(state=GuestLogState.IN_PROGRESS, overwrite=True, blobs=[blob])

        for existing_blob in log.blobs:
            logger.info(f'existing log blob: {existing_blob.ctime} {existing_blob.content_hash}')

        logger.info(f'overwrite log blob: {blob.ctime} {blob.content_hash}')

        return GuestLogUpdateProgress(state=GuestLogState.IN_PROGRESS, overwrite=True, blobs=[blob])


#
# Mapping guest requests to images
#
PoolImageInfoT = TypeVar('PoolImageInfoT', bound='PoolImageInfo')

#: Represents a type of backend image representation. It may be a data type based on JSON CLI output, or classes
#: provided by 3rd party backend library, but in every case its structure is not defined by Artemis.
#:
#: Backend counterpart of our :py:class:`tft.artemis.drivers.PoolImageInfo`.
BackendImageT = TypeVar('BackendImageT')

#: Represents a type describing image filter configuration mapping the driver supports.
ConfigImageFilterT = TypeVar('ConfigImageFilterT', bound=BaseConfigImageFilter)


ImageInfoMapperResultType = Result[list[T], Failure]


class GuestLogUpdaterType(Protocol):
    __name__: str

    def __call__(
        self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest, guest_log: GuestLog
    ) -> Result[GuestLogUpdateProgress, Failure]:
        pass


def guest_log_updater(
    drivername: str, logname: str, contenttype: GuestLogContentType
) -> Callable[[GuestLogUpdaterType], GuestLogUpdaterType]:
    def wrapper(func: GuestLogUpdaterType) -> GuestLogUpdaterType:
        PoolDriver.guest_log_updaters[(drivername, logname, contenttype)] = func.__name__

        return func

    return wrapper


@rewrap_to_gluetool
def render_tags(
    logger: gluetool.log.ContextAdapter,
    tags: Tags,
    template_vars: dict[str, Any],
) -> _Result[Tags, Failure]:
    for name, tag_template in tags.items():
        r_rendered = render_template(tag_template, **template_vars)

        if not is_successful(r_rendered):
            return _Error(
                Failure.from_failure('failed to render guest tags', r_rendered.failure(), tag_template=tag_template)
            )

        tags[name] = r_rendered.unwrap()

    return _Ok(tags)


InstanceT = TypeVar('InstanceT', bound='Instance', covariant=True)  # noqa: PLC0105

#: Represents a type of backend instance representation. It may be a data type based on JSON CLI output, or classes
#: provided by 3rd party backend library, but in every case its structure is not defined by Artemis.
#:
#: Backend counterpart of our :py:class:`tft.artemis.drivers.Instance`, and a sibling of
#: :py:class:`tft.artemis.drivers.BackendSpotInstanceT`.
BackendInstanceT = TypeVar('BackendInstanceT')


#: Represents a type of backend spot instance representation. It may be a data type based on JSON CLI output, or classes
#: provided by 3rd party backend library, but in every case its structure is not defined by Artemis.
#:
#: Backend counterpart of our :py:class:`tft.artemis.drivers.Instance`, and a sibling of
#: :py:class:`tft.artemis.drivers.BackendInstanceT`.
BackendSpotInstanceT = TypeVar('BackendSpotInstanceT')

#: A type representing any driver, with no specification of its components.
AnyPoolDriver: TypeAlias = 'PoolDriver[Any, Any, Any, Any, Any, Any, Any]'

#: A type representing any flavor-based driver, with no specification of its components.
AnyFlavorBasedPoolDriver: TypeAlias = 'FlavorBasedPoolDriver[Any, Any, Any, Any, Any, Any, Any, Any, Any]'


class PoolDriver(
    gluetool.log.LoggerMixin,
    Generic[
        ErrorCausesT,
        InstanceT,
        BackendInstanceT,
        BackendSpotInstanceT,
        PoolImageInfoT,
        BackendImageT,
        ConfigImageFilterT,
    ],
):
    drivername: str

    _image_map_hook_name: str

    image_info_class: type[PoolImageInfoT] = PoolImageInfo  # type: ignore[assignment]
    pool_data_class: type[PoolData] = PoolData

    error_cause_extractor: ErrorCauseExtractor[ErrorCausesT]

    #: Template for a cache key holding pool image info.
    POOL_IMAGE_INFO_CACHE_KEY = 'pool.{}.image-info'

    #: Hold all known guest log updaters, with key being driver name, log name and its content type.
    guest_log_updaters: ClassVar[dict[tuple[str, str, GuestLogContentType], str]] = {}

    datetime_format: str = RESOURCE_CTIME_FMT

    def __init__(self, logger: gluetool.log.ContextAdapter, poolname: str, pool_config: dict[str, Any]) -> None:
        super().__init__(logger)

        self.poolname = poolname
        self.pool_config = pool_config

        self._pool_resources_metrics: Optional[PoolResourcesMetrics] = None
        self._pool_costs_metrics: Optional[PoolCostsMetrics] = None

        self.image_info_cache_key = self.POOL_IMAGE_INFO_CACHE_KEY.format(self.poolname)  # noqa: FS002

    _drivers_registry: ClassVar[dict[str, type[AnyPoolDriver]]] = {}

    @staticmethod
    def _instantiate(
        logger: gluetool.log.ContextAdapter, driver_name: str, poolname: str, pool_config: dict[str, Any]
    ) -> Result['AnyPoolDriver', Failure]:
        pool_driver_class = PoolDriver._drivers_registry.get(driver_name)

        if pool_driver_class is None:
            return Error(Failure('cannot find pool driver', drivername=driver_name))

        pool = pool_driver_class(logger, poolname, pool_config)

        r_sanity = pool.sanity()

        if r_sanity.is_error:
            return Error(r_sanity.unwrap_error())

        return Ok(pool)

    # Because sometimes we just don't know whether the given pool actually exists or not...
    @staticmethod
    def load_or_none(
        logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, poolname: str
    ) -> Result[Optional['AnyPoolDriver'], Failure]:
        r_pool_record = SafeQuery.from_session(session, Pool).filter(Pool.poolname == poolname).one_or_none()

        if r_pool_record.is_error:
            return Error(r_pool_record.unwrap_error())

        pool_record = r_pool_record.unwrap()

        if pool_record is None:
            return Ok(None)

        r_pool = PoolDriver._instantiate(logger, pool_record.driver, poolname, pool_record.parameters)

        if r_pool.is_error:
            return Error(r_pool.unwrap_error())

        return Ok(r_pool.unwrap())

    # ... and sometimes, we are pretty sure the pool does exist, and it's a hard error if we can't find it.
    @staticmethod
    def load(
        logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, poolname: str
    ) -> Result['AnyPoolDriver', Failure]:
        r_pool = PoolDriver.load_or_none(logger, session, poolname)

        if r_pool.is_error:
            return Error(r_pool.unwrap_error())

        pool = r_pool.unwrap()

        if pool is None:
            return Error(Failure('no such pool', poolname=poolname))

        return Ok(pool)

    @staticmethod
    def load_all(
        logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, *, enabled_only: bool = True
    ) -> Result[list['AnyPoolDriver'], Failure]:
        r_pools = SafeQuery.from_session(session, Pool).all()

        if r_pools.is_error:
            return Error(r_pools.unwrap_error())

        pools: list[AnyPoolDriver] = []

        for pool_record in r_pools.unwrap():
            r_pool = PoolDriver._instantiate(logger, pool_record.driver, pool_record.poolname, pool_record.parameters)

            if r_pool.is_error:
                return Error(r_pool.unwrap_error())

            pool = r_pool.unwrap()

            if enabled_only is True:
                r_enabled = pool.is_enabled(session)

                if r_enabled.is_error:
                    return Error(r_enabled.unwrap_error())

                if r_enabled.unwrap() is not True:
                    continue

            pools.append(pool)

        return Ok(pools)

    def __repr__(self) -> str:
        return f'<{self.__class__.__name__}: {self.poolname}>'

    def is_enabled(self, session: sqlalchemy.orm.session.Session) -> Result[bool, Failure]:
        return KNOB_POOL_ENABLED.get_value(session=session, entityname=self.poolname)

    @property
    def ssh_options(self) -> list[str]:
        return gluetool.utils.normalize_multistring_option(self.pool_config.get('ssh-options', []))

    @property
    def use_only_when_addressed(self) -> bool:
        return gluetool.utils.normalize_bool_option(self.pool_config.get('use-only-when-addressed', False))

    @property
    def preserve_for_investigation(self) -> bool:
        return gluetool.utils.normalize_bool_option(self.pool_config.get('preserve-for-investigation', False))

    def sanity(self) -> Result[bool, Failure]:
        """
        Do sanity checks after initializing the driver. Useful to check for pool configuration
        correctness or anything else.
        """
        return Ok(True)

    def image_name_to_image_info(
        self, logger: gluetool.log.ContextAdapter, imagename: str
    ) -> Result[PoolImageInfoT, Failure]:
        """
        Retrieve image info container for a given image name.
        """

        r_image_info = self.get_cached_pool_image_info(imagename)

        if r_image_info.is_error:
            return Error(r_image_info.unwrap_error())

        image_info = r_image_info.unwrap()

        if image_info is None:
            return Error(Failure('cannot find image by name', imagename=imagename))

        return Ok(image_info)

    @functools.cached_property
    def _instance_flavor_tag(self) -> _Result[str, Failure]:
        r_value = KNOB_INSTANCE_FLAVOR_TAG.get_value(entityname=self.poolname)

        if r_value.is_error:
            return _Error(Failure.from_failure('Could not get instance flavor tag name', r_value.unwrap_error()))

        return _Ok(r_value.unwrap())

    def _render_instance_name(
        self, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> _Result[str, Failure]:
        r_instance_name_template = KNOB_INSTANCE_NAME_TEMPLATE.get_value(entityname=self.poolname)
        if r_instance_name_template.is_error:
            return _Error(
                Failure.from_failure('Could not get instance_name template', r_instance_name_template.unwrap_error())
            )

        return render_template(
            r_instance_name_template.unwrap(),
            GUESTNAME=guest_request.guestname,
            ENVIRONMENT=guest_request.environment,
        ).alt(lambda failure: Failure.from_failure('Could not render instance name template', failure))

    def _guest_request_to_image_or_none(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> Result[list[PoolImageInfoT], Failure]:
        r_engine = hook_engine(self._image_map_hook_name)

        if r_engine.is_error:
            return Error(r_engine.unwrap_error().update(environment=guest_request.environment))

        engine = r_engine.unwrap()

        r_images = cast(
            Result[list[PoolImageInfoT], Failure],
            engine.run_hook(
                self._image_map_hook_name,
                logger=logger,
                session=session,
                pool=self,
                environment=guest_request.environment,
            ),
        )

        if r_images.is_error:
            r_images.unwrap_error().update(environment=guest_request.environment)

        return r_images

    def _guest_request_to_image(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> Result[list[PoolImageInfoT], Failure]:
        r_images: Result[list[PoolImageInfoT], Failure] = self._guest_request_to_image_or_none(
            logger, session, guest_request
        )

        if r_images.is_error:
            return Error(r_images.unwrap_error())

        images = r_images.unwrap()

        if not images:
            return Error(Failure('no suitable image', environment=guest_request.environment, recoverable=False))

        return r_images

    def dispatch_resource_cleanup(
        self,
        logger: gluetool.log.ContextAdapter,
        transaction: Transaction,
        *resource_ids: PoolResourcesIDs,
        guest_request: Optional[GuestRequest] = None,
        delay: Optional[int] = None,
    ) -> Result[None, Failure]:
        """
        Schedule a removal of pool resources.

        Resources are identified by a sequence of :py:class:`PoolResourceIDs` containers. Containers are processed
        in sequence, and for each a dedicated ``release-pool-resources`` task is scheduled, but only after the previous
        one finished.
        """

        if not resource_ids or all(resource_id.is_empty() for resource_id in resource_ids):
            Failure('no pool resources to release').handle(logger)

            return Ok(None)

        if delay is None:
            r_delay = KNOB_DISPATCH_RESOURCE_CLEANUP_DELAY.get_value(entityname=self.poolname)

            if r_delay.is_error:
                return Error(r_delay.unwrap_error())

            delay = r_delay.unwrap()

        for resource_id in resource_ids:
            resource_id.ctime = guest_request.ctime if guest_request else None

        # Local import, to avoid circular imports
        from ..tasks import _request_task, _request_task_sequence
        from ..tasks.release_pool_resources import release_pool_resources

        if len(resource_ids) == 1:
            return _request_task(
                logger,
                transaction,
                release_pool_resources,
                self.poolname,
                resource_id.serialize_to_json(),
                guest_request.guestname if guest_request else None,
                delay=delay,
                guestname=None if guest_request is None else guest_request.guestname,
            )

        return _request_task_sequence(
            logger,
            transaction,
            [
                (
                    release_pool_resources,
                    (
                        self.poolname,
                        resource_id.serialize_to_json(),
                        guest_request.guestname if guest_request else None,
                    ),
                )
                for resource_id in resource_ids
            ],
            delay=delay,
            guestname=None if guest_request is None else guest_request.guestname,
        )

    @abc.abstractmethod
    def release_pool_resources(
        self, logger: gluetool.log.ContextAdapter, raw_resources_ids: SerializedPoolResourcesIDs
    ) -> Result[ReleasePoolResourcesState, Failure]:
        """
        Release any pool resources identified by provided IDs.

        This method should implement the actual removal of cloud VM, instances, volumes, IP addresses and other
        resources that together comprise what has been provisioned for a guest. Instead of performing
        this "cleanup" in the main acquire/update/release chains, the chains should schedule execution of this method
        by calling :py:meth:`dispatch_resource_cleanup`. This will let them proceed with update of their given guest
        without worrying about the cleaup after the previous - possibly crashed - provisioning attempt.

        :param resources_ids: mapping of resource names and their IDs. The content is fully cloud-specific and
            understandable by this particular driver only.
        """

        raise NotImplementedError

    @abc.abstractmethod
    def _query_backend_images(
        self, logger: gluetool.log.ContextAdapter, filters: Optional[ConfigImageFilterT] = None
    ) -> _Result[list[BackendImageT], Failure]:
        """
        Fetch image info from the backed infrastructure.

        :param filters: optional filtering options to be applied on the cloud side.
        :returns: list of raw flavor info descriptions.
        """

        raise NotImplementedError

    @final
    def _construct_pool_image_infos(
        self,
        logger: gluetool.log.ContextAdapter,
        fetch: Callable[
            [gluetool.log.ContextAdapter, Optional[ConfigImageFilterT]], _Result[list[BackendImageT], Failure]
        ],
        constructor: Callable[[gluetool.log.ContextAdapter, BackendImageT], Iterator[Result[PoolImageInfoT, Failure]]],
    ) -> Result[list[PoolImageInfoT], Failure]:
        """
        A helper implementation for constructing image info.

        :param logger: logger to use for logging.
        :param fetch: a callable that returns a list of raw image information, one entry per
            image. The actual type of each raw image entry is not important for this helper, it
            must match input type expected ``constructor``.
        :param constructor: a callable that yields actual :py:class:`PoolImageInfo` instances, one for each
            image constructed from a given raw image.
        """

        def __construct_pool_image_infos(
            filters: Optional[ConfigImageFilterT] = None,
        ) -> Result[list[PoolImageInfoT], Failure]:
            def _process_regex_filter(filters: ConfigImageFilterT, filter_name: str) -> Optional[re.Pattern[Any]]:
                if filter_name not in filters:
                    return None

                # ignore[literal-required]: we claim that `ConfigImageFilterT` is a typed dict, but type checkers then
                # allow literal keys only.
                return re.compile(filters[filter_name])  # type: ignore[literal-required]

            filters = filters or cast(BaseConfigImageFilter, {})  # type: ignore[assignment]
            assert filters is not None  # narrow type

            # Here will be all possible post cloud image list fetch filters
            max_age: Optional[int] = cast(Optional[int], filters.get('max-age'))

            name_pattern: Optional[re.Pattern[str]]
            arch_pattern: Optional[re.Pattern[str]]
            creation_date_pattern: Optional[re.Pattern[str]]

            try:
                name_pattern = _process_regex_filter(filters, 'name-regex')
                arch_pattern = _process_regex_filter(filters, 'arch-regex')
                creation_date_pattern = _process_regex_filter(filters, 'creation-date-regex')

            except re.error as exc:
                return Error(Failure.from_exc('failed to compile regex', exc))

            r_raw_images = fetch(logger, filters)

            if not is_successful(r_raw_images):
                return Error(r_raw_images.failure())

            images: list[PoolImageInfoT] = []

            for raw_image in r_raw_images.unwrap():
                try:
                    for r_image in constructor(logger, raw_image):
                        if r_image.is_error:
                            return Error(
                                Failure.from_failure(
                                    'failed to extract image info', r_image.unwrap_error(), raw_image=raw_image
                                )
                            )

                        image = r_image.unwrap()

                        if name_pattern and not name_pattern.match(image.name):
                            continue

                        if arch_pattern and image.arch and not arch_pattern.match(image.arch):
                            continue

                        # NOTE(ivasilev) If some images have no creation date specified (for ex. cloud provides no
                        # information, like is the case of azure or openstack) they will be selected regardless of
                        # max-age / creation-date filters.
                        if (
                            creation_date_pattern is not None
                            and image.created_at
                            and not creation_date_pattern.match(image.created_at.strftime(self.datetime_format))
                        ):
                            continue

                        if max_age is not None and image.age.total_seconds() > max_age:
                            continue

                        # If reached that point -> image passed with flying colours, let's cache it
                        images.append(image)

                except Exception as exc:
                    return Error(Failure.from_exc('failed to extract image info', exc, raw_image=raw_image))

            return Ok(images)

        images: list[PoolImageInfoT] = []
        image_filters = cast(list[ConfigImageFilterT], self.pool_config.get('image-filters', []))

        if image_filters:
            for filters in image_filters:
                r_images = __construct_pool_image_infos(filters=filters)

                if r_images.is_error:
                    return r_images

                images += r_images.unwrap()

        else:
            r_images = __construct_pool_image_infos()

            if r_images.is_error:
                return r_images

            images += r_images.unwrap()

        return Ok(images)

    @abc.abstractmethod
    def _do_construct_instance_from_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instance: BackendInstanceT,
    ) -> _Result[InstanceT, Failure]:
        """
        Create internal instance representation from the given backend reserved instance representation.

        .. important::

            This is a method the driver must implement.

        .. important::

            This method is never called directly, always via
            :py:meth:`_construct_instance_from_backend_reserved_instance` which takes care of exception handling.

        :param logger: logger to use for logging.
        :param backend_instance: backend instance representation.
        """

        raise NotImplementedError

    @final
    def _construct_instance_from_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instance: BackendInstanceT,
    ) -> _Result[InstanceT, Failure]:
        """
        Create internal instance representation from the given backend reserved instance representation.

        .. important::

            This is a safe-call wrapper over
            :py:meth:`_do_construct_instance_from_backend_reserved_instance`.

        :param logger: logger to use for logging.
        :param backend_instance: backend instance representation.
        """

        try:
            return self._do_construct_instance_from_backend_reserved_instance(logger, backend_instance)

        except Exception as exc:
            return _Error(
                Failure.from_exc(
                    'could not convert backend instance info to instance info',
                    exc,
                    instance=backend_instance if isinstance(backend_instance, dict) else str(backend_instance),
                )
            )

    @final
    def _construct_instances_from_backend_reserved_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instances: list[BackendInstanceT],
    ) -> _Result[list[InstanceT], Failure]:
        """
        Create internal instance representations from the given backend reserved instance representations.

        .. important::

            This is a safe-call wrapper over
            :py:meth:`_do_construct_instance_from_backend_reserved_instances`, with added loop.

        :param logger: logger to use for logging.
        :param backend_instances: backend instance representations.
        """

        instances: list[InstanceT] = []

        for backend_instance in backend_instances:
            r_instance = self._construct_instance_from_backend_reserved_instance(logger, backend_instance)

            if not is_successful(r_instance):
                return _Error(r_instance.failure())

            instances.append(r_instance.unwrap())

        return _Ok(instances)

    def _do_construct_instance_from_backend_spot_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instance: BackendSpotInstanceT,
    ) -> _Result[InstanceT, Failure]:
        """
        Create internal instance representation from the given backend spot instance representation.

        .. important::

            This is a method the driver must implement when it supports spot instances. The default implementation
            is provided, returning a failure.

        .. important::

            This method is never called directly, always via :py:meth:`_construct_instance_from_backend` which takes
            care of exception handling.

        :param logger: logger to use for logging.
        :param backend_instance: backend instance representation.
        """

        return _Error(Failure('spot instances not supported'))

    @final
    def _construct_instance_from_backend_spot_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instance: BackendSpotInstanceT,
    ) -> _Result[InstanceT, Failure]:
        """
        Create internal instance representation from the given backend spot instance representation.

        .. important::

            This is a safe-call wrapper over :py:meth:`_do_construct_instance_from_backend`.

        :param logger: logger to use for logging.
        :param backend_instance: backend instance representation.
        """

        try:
            return self._do_construct_instance_from_backend_spot_instance(logger, backend_instance)

        except Exception as exc:
            return _Error(
                Failure.from_exc(
                    'could not convert backend spot instance info to instance info',
                    exc,
                    instance=backend_instance if isinstance(backend_instance, dict) else str(backend_instance),
                )
            )

    @final
    def _construct_instances_from_backend_spot_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instances: list[BackendSpotInstanceT],
    ) -> _Result[list[InstanceT], Failure]:
        """
        Create internal instance representations from the given backend spot instance representations.

        .. important::

            This is a safe-call wrapper over :py:meth:`_do_construct_instance_from_spot_backend`, with added loop.

        :param logger: logger to use for logging.
        :param backend_instances: backend instance representations.
        """

        instances: list[InstanceT] = []

        for backend_instance in backend_instances:
            r_instance = self._construct_instance_from_backend_spot_instance(logger, backend_instance)

            if not is_successful(r_instance):
                return _Error(r_instance.failure())

            instances.append(r_instance.unwrap())

        return _Ok(instances)

    @abc.abstractmethod
    def _do_query_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[BackendInstanceT, Failure]:
        """
        Fetch backend reserved instance representation for the given instance ID.

        .. important::

            This is a method the driver must implement.

        .. important::

            This method is never called directly, always via :py:meth:`_query_backend_instance` which takes
            care of exception handling.

        :param logger: logger to use for logging.
        :param instance_id: instance ID to fetch.
        """

        raise NotImplementedError

    @final
    def _query_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[BackendInstanceT, Failure]:
        """
        Fetch backend reserved instance representation for the given instance ID.

        .. important::

            This is a safe-call wrapper over :py:meth:`_do_query_backend_instance`.

        :param logger: logger to use for logging.
        :param instance_id: instance ID to fetch.
        """

        try:
            return self._do_query_backend_reserved_instance(logger, instance_id, include_tags=include_tags)

        except Exception as exc:
            return _Error(Failure.from_exc('could not query backend instance', exc, instance_id=instance_id))

    @final
    def _query_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[InstanceT, Failure]:
        """
        Fetch internal instance representation for the given instance ID.

        :param logger: logger to use for logging.
        :param instance_id: instance ID to fetch.
        """

        return self._query_backend_reserved_instance(logger, instance_id, include_tags=include_tags).bind(
            lambda raw_instance: self._construct_instance_from_backend_reserved_instance(logger, raw_instance)
        )

    def _do_query_backend_spot_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        spot_instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[BackendSpotInstanceT, Failure]:
        """
        Fetch backend spot instance representation for the given instance ID.

        .. important::

            This is a method the driver must implement when it supports spot instances. The default implementation
            is provided, returning a failure.

        .. important::

            This method is never called directly, always via :py:meth:`_query_backend_spot_instance` which takes
            care of exception handling.

        :param logger: logger to use for logging.
        :param spot_instance_id: spot instance ID to fetch.
        """

        return _Error(Failure('spot instances not supported', spot_instance_id=spot_instance_id))

    @final
    def _query_backend_spot_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        spot_instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[BackendSpotInstanceT, Failure]:
        """
        Fetch backend spot instance representation for the given instance ID.

        .. important::

            This is a safe-call wrapper over :py:meth:`_do_query_backend_spot_instance`.

        :param logger: logger to use for logging.
        :param spot_instance_id: spot instance ID to fetch.
        """

        try:
            return self._do_query_backend_spot_instance(logger, spot_instance_id, include_tags=include_tags)

        except Exception as exc:
            return _Error(
                Failure.from_exc('could not query backend spot instance', exc, spot_instance_id=spot_instance_id)
            )

    @final
    def _query_spot_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        spot_instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[InstanceT, Failure]:
        """
        Fetch internal instance representation for the given instance ID.

        :param logger: logger to use for logging.
        :param spot_instance_id: spot instance ID to fetch.
        """

        return self._query_backend_spot_instance(logger, spot_instance_id, include_tags=include_tags).bind(
            lambda raw_instance: self._construct_instance_from_backend_spot_instance(logger, raw_instance)
        )

    @abc.abstractmethod
    def _do_query_backend_reserved_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstanceT], Failure]:
        """
        Fetch backend reserved instance representations.

        .. important::

            This is a method the driver must implement.

        .. important::

            This method is never called directly, always via :py:meth:`_query_backend_instances` which takes
            care of exception handling.

        :param logger: logger to use for logging.
        """

        raise NotImplementedError

    @final
    def _query_backend_reserved_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstanceT], Failure]:
        """
        Fetch backend reserved instance representations.

        .. important::

            This is a safe-call wrapper over :py:meth:`_do_query_backend_instances`.

        :param logger: logger to use for logging.
        """

        try:
            return self._do_query_backend_reserved_instances(logger, include_tags=include_tags)

        except Exception as exc:
            return _Error(
                Failure.from_exc(
                    'could not query backend instances',
                    exc,
                )
            )

    @final
    def _query_reserved_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[InstanceT], Failure]:
        """
        Fetch internal instance representations.

        :param logger: logger to use for logging.
        """

        return self._query_backend_reserved_instances(logger, include_tags=include_tags).bind(
            lambda raw_instances: self._construct_instances_from_backend_reserved_instances(logger, raw_instances)
        )

    def _do_query_backend_spot_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[BackendSpotInstanceT], Failure]:
        """
        Fetch backend spot instance representations.

        .. important::

            This is a method the driver must implement when it supports spot instances. The default implementation
            is provided, returning an empty list.

        .. important::

            This method is never called directly, always via :py:meth:`_query_backend_instances` which takes
            care of exception handling.

        :param logger: logger to use for logging.
        """

        return _Ok([])

    @final
    def _query_backend_spot_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[BackendSpotInstanceT], Failure]:
        """
        Fetch backend spot instance representations.

        .. important::

            This is a safe-call wrapper over :py:meth:`_do_query_backend_spot_instances`.

        :param logger: logger to use for logging.
        """

        try:
            return self._do_query_backend_spot_instances(logger, include_tags=include_tags)

        except Exception as exc:
            return _Error(
                Failure.from_exc(
                    'could not query backend spot instances',
                    exc,
                )
            )

    @final
    def _query_spot_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[InstanceT], Failure]:
        """
        Fetch internal instance representations.

        :param logger: logger to use for logging.
        """

        return self._query_backend_spot_instances(logger, include_tags=include_tags).bind(
            lambda raw_instances: self._construct_instances_from_backend_spot_instances(logger, raw_instances)
        )

    @abc.abstractmethod
    def _do_query_backend_reserved_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[BackendInstanceT], Failure]:
        """
        Fetch backend reserved instance representations corresponding to the given guest request.

        .. important::

            This is a method the driver must implement when it supports spot instances. The default implementation
            is provided, returning a failure.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request whose instances we are collecting.
        """

        raise NotImplementedError

    @final
    def _query_backend_reserved_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[BackendInstanceT], Failure]:
        """
        Fetch backend reserved instance representations corresponding to the given guest request.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request whose instances we are collecting.
        """

        try:
            return self._do_query_backend_reserved_instances_by_guest_request(logger, session, guest_request)

        except Exception as exc:
            return _Error(
                Failure.from_exc(
                    'failed to list instances for a guest request',
                    exc,
                    guestname=guest_request.guestname,
                )
            )

    @final
    def _query_reserved_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[InstanceT], Failure]:
        """
        Fetch internal instance representations corresponding to the given guest request.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request whose instances we are collecting.
        """

        return self._query_backend_reserved_instances_by_guest_request(logger, session, guest_request).bind(
            lambda raw_instances: self._construct_instances_from_backend_reserved_instances(logger, raw_instances)
        )

    def _do_query_backend_spot_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[BackendSpotInstanceT], Failure]:
        """
        Fetch backend spot instance representations corresponding to the given guest request.

        .. important::

            This is a method the driver must implement when it supports spot instances. The default implementation
            is provided, returning an empty list.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request whose instances we are collecting.
        """

        return _Ok([])

    @final
    def _query_backend_spot_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[BackendSpotInstanceT], Failure]:
        """
        Fetch backend spot instance representations corresponding to the given guest request.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request whose spot instances we are collecting.
        """

        try:
            return self._do_query_backend_spot_instances_by_guest_request(logger, session, guest_request)

        except Exception as exc:
            return _Error(
                Failure.from_exc(
                    'failed to list instances for a guest request',
                    exc,
                    guestname=guest_request.guestname,
                )
            )

    @final
    def _query_spot_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[InstanceT], Failure]:
        """
        Fetch internal instance representations corresponding to the given guest request.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request whose instances we are collecting.
        """

        return self._query_backend_spot_instances_by_guest_request(logger, session, guest_request).bind(
            lambda raw_instances: self._construct_instances_from_backend_spot_instances(logger, raw_instances)
        )

    def _query_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[InstanceT], Failure]:
        """
        Fetch internal instance representations corresponding to the given guest request.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request whose instances we are collecting.
        """

        return (
            _Result.do(
                reserved_instances + spot_instances
                for reserved_instances in self._query_reserved_instances_by_guest_request(
                    logger, session, guest_request
                )
                for spot_instances in self._query_spot_instances_by_guest_request(logger, session, guest_request)
            )
            .map(lambda instances: sorted(instances, key=lambda instance: instance.created_at))  # type: ignore[misc]
            .alt(
                lambda failure: Failure.from_failure(
                    'failed to list instances for a guest request',
                    failure,
                    guestname=guest_request.guestname,
                )
            )
        )

    def can_acquire(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> Result[CanAcquire, Failure]:
        """
        Find our whether this driver can provision a guest that would satisfy the given environment.

        By default, the driver base class tries to run tests that are common for majority - if not all - of drivers:

        * make sure the requested architecture is supported by the driver.

        :param guest_request: guest_request to check.
        :rtype: result.Result[bool, Failure]
        :returns: a container describing whether the pool can deliver, or specification of error.
        """

        r_capabilities = self.capabilities()

        if not is_successful(r_capabilities):
            return Error(r_capabilities.failure())

        capabilities = r_capabilities.unwrap()

        if not capabilities.supports_arch(guest_request.environment.hw.arch):
            return Ok(CanAcquire.cannot('architecture not supported'))

        # Check whether given HW constraints do not go against what pool can deliver.
        #
        # There may be more checks implemented by the driver, but some conflicts we
        # can identify right away.
        if guest_request.environment.has_hw_constraints:
            r_constraints = guest_request.environment.get_hw_constraints()

            if r_constraints.is_error:
                return Error(r_constraints.unwrap_error())

            constraints = r_constraints.unwrap()

            assert constraints is not None

            # If request may depend on particular machine hostname to be available
            # (or not available), pool must support hostnames first.
            if not capabilities.supports_hostnames:
                r_uses_hostname = constraints.uses_constraint(logger, 'hostname')

                if r_uses_hostname.is_error:
                    return Error(r_uses_hostname.unwrap_error())

                if r_uses_hostname.unwrap() is True:
                    return Ok(CanAcquire.cannot('hostname HW constraint not supported'))

        # Validate kickstart installation pre-requisites when the pool does not support kickstart natively
        if guest_request.environment.has_ks_specification and not capabilities.supports_native_kickstart:
            if guest_request.skip_prepare_verify_ssh:
                return Ok(CanAcquire.cannot('SSH access is required to perform non-native kickstart installation'))

            if guest_request.environment.kickstart.metadata is not None and any(
                m.split('=')[0] not in ['auth', 'autopart_type', 'no_autopart', 'ignoredisk', 'lang', 'packages']
                for m in guest_request.environment.kickstart.metadata.split()
            ):
                return Ok(CanAcquire.cannot('unsupported kickstart metadata option specified'))

        return Ok(CanAcquire())

    def log_acquisition_attempt(
        self,
        logger: gluetool.log.ContextAdapter,
        transaction: Transaction,
        guest_request: GuestRequest,
        flavor: Optional[Flavor] = None,
        image: Optional[PoolImageInfoT] = None,
    ) -> Result[None, Failure]:
        details: Any = {}
        scrubbed_details: Any = {}

        if flavor is not None:
            details['flavor'] = flavor.serialize()
            scrubbed_details['flavor'] = flavor.serialize_scrubbed()

        if image is not None:
            details['image'] = image.serialize()
            scrubbed_details['image'] = image.serialize_scrubbed()

        log_dict_yaml(logger.info, 'provisioning from', details)

        guest_request.log_event(logger, transaction, 'acquisition-attempt', **scrubbed_details)

        return Ok(None)

    @abc.abstractmethod
    def acquire_guest(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        transaction: Transaction,
        guest_request: GuestRequest,
    ) -> Result[ProvisioningProgress, Failure]:
        """
        Acquire one guest from the pool. The guest must satisfy requirements specified by `environment`.

        Method is expected to return :py:class:`ProvisioningProgress` instance, with ``is_acquired`` signaling
        whether the process has finished or not. If set to ``False``, :py:meth:`update_guest` call will be
        scheduled by Artemis core, to check and update the progress.

        If the process finished - ``is_acquired`` set to ``True`` - method is expected to provide guest details
        via :py:class:`ProvisioningProgress` fields, namely ``address``.

        :param logger: logger to use for logging.
        :param guest_request: guest request to provision for.
        """

        raise NotImplementedError

    @abc.abstractmethod
    def update_guest(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> Result[ProvisioningProgress, Failure]:
        """
        Update provisioning progress of a given request. The method is expected to check what :py:meth:`acquire_guest`
        may have started.

        Method is expected to return :py:class:`ProvisioningProgress` instance, with ``is_acquired`` signaling
        whether the process has finished or not. If set to ``False``, :py:meth:`update_guest` call will be
        scheduled by Artemis core, to check and update the progress.

        If the process finished - ``is_acquired`` set to ``True`` - method is expected to provide guest details
        via :py:class:`ProvisioningProgress` fields, namely ``address``.

        :param logger: logger to use for logging.
        :param guest_request: guest request to provision for.
        """

        raise NotImplementedError

    def guest_watchdog(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        transaction: Transaction,
        guest_request: GuestRequest,
    ) -> Result[WatchdogState, Failure]:
        """
        Perform any periodic tasks the driver might need to apply while the request is in use.

        :param logger: logger to use for logging.
        :param guest_request: guest request to provision for.
        """

        return Ok(WatchdogState.COMPLETE)

    @abc.abstractmethod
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

        raise NotImplementedError

    @abc.abstractmethod
    def acquire_console_url(
        self, logger: gluetool.log.ContextAdapter, guest: GuestRequest
    ) -> Result[ConsoleUrlData, Failure]:
        """
        Acquire a guest console url.
        """

        raise NotImplementedError

    def get_guest_log_updater(self, guest_log: GuestLog) -> Optional[GuestLogUpdaterType]:
        updater_name = self.guest_log_updaters.get(
            (self.drivername, guest_log.logname, GuestLogContentType(guest_log.contenttype))
        )

        if updater_name is None:
            return None

        return cast(GuestLogUpdaterType, getattr(self, updater_name, None))

    def update_guest_log(
        self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest, guest_log: GuestLog
    ) -> Result[GuestLogUpdateProgress, Failure]:
        """
        Call driver-specific code to update a given guest log.

        Guest log updater can be any method accepting guest request and log objcts and decorated
        with :py:attr:`PoolDriver.guest_log_updater`:

        .. code-block:: python

           @PoolDriver.guest_log_updater('driver name', 'console', GuestLogContentType.BLOB)
           def _update_guest_log_console_blob(
               self,
               guest_request: GuestRequest,
               guest_log: GuestLog
           ) -> Result[GuestLogUpdateProgress, Failure]:
               ...
        """

        updater = self.get_guest_log_updater(guest_log)

        if updater is None:
            return Ok(GuestLogUpdateProgress(state=GuestLogState.ERROR))

        return updater(logger, guest_request, guest_log)

    @abc.abstractmethod
    def trigger_reboot(self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest) -> Result[None, Failure]:
        """
        Trigger a hard reboot of a guest.
        """

        raise NotImplementedError

    def adjust_capabilities(self, capabilities: PoolCapabilities) -> _Result[PoolCapabilities, Failure]:
        """
        Allows pool drivers to modify pool capabilities extracted from configuration.

        This method is for drivers to override, to provide driver-specific and update known capabilities
        to match what the driver can actually deliver.
        """

        return _Ok(capabilities)

    def capabilities(self) -> _Result[PoolCapabilities, Failure]:
        capabilities = PoolCapabilities()

        capabilities_config = cast(ConfigCapabilitiesType, self.pool_config.get('capabilities'))

        if not capabilities_config:
            return self.adjust_capabilities(capabilities)

        if 'supported-architectures' in capabilities_config:
            supported_architectures = capabilities_config['supported-architectures']

            if isinstance(supported_architectures, str) and supported_architectures.strip().lower() == 'any':
                # Already set by initialization
                pass

            elif isinstance(supported_architectures, list):
                capabilities.supported_architectures = [
                    str(arch) for arch in capabilities_config['supported-architectures']
                ]

            else:
                return _Error(
                    Failure(
                        'cannot parse supported architectures',
                        # converting to string because at this point, we don't know what's the type, and the failure
                        # might land in db, causing troubles to serialization.
                        supported_architectures=repr(supported_architectures),
                    )
                )

        if 'supports-spot-instances' in capabilities_config:
            capabilities.supports_spot_instances = gluetool.utils.normalize_bool_option(
                capabilities_config['supports-spot-instances']
            )

        if 'supports-confidential-computing' in capabilities_config:
            capabilities.supports_confidential_computing = gluetool.utils.normalize_bool_option(
                capabilities_config['supports-confidential-computing']
            )

        if 'supports-hostnames' in capabilities_config:
            capabilities.supports_hostnames = gluetool.utils.normalize_bool_option(
                capabilities_config['supports-hostnames']
            )

        def _disable_guest_logs(capabilities: PoolCapabilities) -> _Result[PoolCapabilities, Failure]:
            if 'disable-guest-logs' in capabilities_config:
                for log_spec in capabilities_config['disable-guest-logs']:
                    disabled_log = (log_spec['log-name'], GuestLogContentType(log_spec['content-type']))

                    capabilities.supported_guest_logs = [
                        guest_log for guest_log in capabilities.supported_guest_logs if guest_log != disabled_log
                    ]

            return _Ok(capabilities)

        return self.adjust_capabilities(capabilities).bind(_disable_guest_logs)

    def get_pool_tags(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session
    ) -> Result[Tags, Failure]:
        """
        Get all tags applicable for this pool.
        """

        r_tags = PoolTag.fetch_pool_tags(session, self.poolname)

        if r_tags.is_error:
            return Error(r_tags.unwrap_error())

        tags: Tags = {r.tag: r.value for r in r_tags.unwrap()}

        tags['poolname'] = self.poolname
        tags['drivername'] = self.drivername

        r_rendered_tags = render_tags(logger, tags, {'POOL': self})

        if r_rendered_tags.is_error:
            return Error(r_rendered_tags.unwrap_error())

        return Ok(r_rendered_tags.unwrap())

    def get_guest_tags(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        extra_tags: Optional[dict[str, str]] = None,
    ) -> Result[Tags, Failure]:
        """
        Get all tags applicable for a given guest request.

        Collects all system, pool, guest-level tags, and guest user data.

        Currently provided guest-level tags:

        * ``ArtemisGuestName``: guestname as known to Artemis, identifying the guest request. This tag does not change
          over time.
        * ``ArtemisGuestLabel``: nice, human-readable label assigned to the guest, usable e.g. for naming instances.
          This label **does** change over time.
        """
        extra_tags = extra_tags or {}

        system_tags = GuestTag.fetch_system_tags(session)

        if system_tags.is_error:
            return Error(system_tags.unwrap_error())

        pool_tags = GuestTag.fetch_pool_tags(session, self.poolname)

        if pool_tags.is_error:
            return Error(pool_tags.unwrap_error())

        tags: Tags = {
            **{r.tag: r.value for r in system_tags.unwrap()},
            **{r.tag: r.value for r in pool_tags.unwrap()},
            **extra_tags,
        }

        if guest_request.user_data:
            tags.update(
                {key: value if value is not None else 'null' for key, value in (guest_request.user_data or {}).items()}
            )

        tags['ArtemisGuestName'] = guest_request.guestname

        r_guest_name = self._render_instance_name(session, guest_request)
        if not is_successful(r_guest_name):
            return Error(Failure.from_failure('failed to get expected instance name', r_guest_name.failure()))

        tags['ArtemisGuestLabel'] = r_guest_name.unwrap()

        r_rendered_tags = render_tags(
            logger, tags, {'GUESTNAME': guest_request.guestname, 'ENVIRONMENT': guest_request.environment}
        )

        if r_rendered_tags.is_error:
            return Error(r_rendered_tags.unwrap_error())

        return Ok(r_rendered_tags.unwrap())

    def do_fetch_pool_resources_metrics_instance_usage(
        self,
        logger: gluetool.log.ContextAdapter,
        usage: PoolResourcesUsage,
        fetch: Callable[[gluetool.log.ContextAdapter], Result[list[T], Failure]],
        update: Callable[[gluetool.log.ContextAdapter, PoolResourcesUsage, T], Result[None, Failure]],
    ) -> Result[None, Failure]:
        """
        A helper implementation for constructing pool instance usage metrics.

        :param logger: logger to use for logging.
        :param usage: pool resource usage container.
        :param fetch: a callable that returns a list of raw instance information, one entry per
            instance. The actual type of each raw instance entry is not important for this helper,
            it must match input types expected by ``update``.
        :param update: a callable that accepts pool resource usage, a raw instance, and shall update pool resource
            usage by adding data about the instance.
        """

        usage._instances = {}
        usage.cores = 0
        usage.memory = 0
        usage.diskspace = 0

        r_raw_instances = fetch(logger)

        if r_raw_instances.is_error:
            return Error(r_raw_instances.unwrap_error())

        raw_instances = r_raw_instances.unwrap()

        for raw_instance in raw_instances:
            try:
                r_update = update(logger, usage, raw_instance)

            except Exception as exc:
                return Error(
                    Failure.from_exc('failed to extract instance resource info', exc, raw_instance=raw_instance)
                )

            if r_update.is_error:
                return Error(
                    Failure.from_failure(
                        'failed to extract instance resource info', r_update.unwrap_error(), raw_instance=raw_instance
                    )
                )

        return Ok(None)

    def _fetch_pool_resources_metrics_from_config(
        self, logger: gluetool.log.ContextAdapter
    ) -> Result[PoolResourcesMetrics, Failure]:
        """
        Initialize resource metrics with data specified by the pool configuration - purely optional, but this
        gives maintainers a chance to enforce limits where pool lacks the necessary functionality or when
        they decide other than existing limits are needed.
        """

        metrics = PoolResourcesMetrics(self.poolname)

        resources = self.pool_config.get('resources', None)
        if not resources:
            return Ok(metrics)

        configured_limits = resources.get('limits', {})

        if 'instances' in configured_limits:
            try:
                metrics.limits._instances['unknown'] = int(configured_limits['instances'])

            except ValueError as exc:
                return Error(
                    Failure.from_exc(
                        'failed to parse configured pool limit',
                        exc,
                        field_name='instances',
                        field_value=configured_limits['instances'],
                    )
                )

        for field_name in metrics.limits._TRIVIAL_FIELDS:
            if field_name not in configured_limits:
                continue

            try:
                setattr(metrics.limits, field_name, int(configured_limits[field_name]))

            except ValueError as exc:
                return Error(
                    Failure.from_exc(
                        'failed to parse configured pool limit',
                        exc,
                        field_name=field_name,
                        field_value=configured_limits[field_name],
                    )
                )

        return Ok(metrics)

    def fetch_pool_resources_metrics(
        self, logger: gluetool.log.ContextAdapter
    ) -> Result[PoolResourcesMetrics, Failure]:
        """
        Responsible for fetching the most up-to-date resources metrics.

        This is the only method common driver needs to reimplement. The default
        implementation yields "do not care" defaults for all resources as it
        has no actual pool to query. The real driver would probably to query
        its pool's API, and retrieve actual data.
        """

        return self._fetch_pool_resources_metrics_from_config(logger)

    def refresh_pool_resources_metrics(self, logger: gluetool.log.ContextAdapter) -> Result[None, Failure]:
        """
        Responsible for updating the database records with the most up-to-date
        metrics. For that purpose, it calls
        :py:meth:`fetch_pool_resources_metrics` to retrieve the actual data
        - this part is driver-specific, while the database operations are not.

        This is the "writer" - called periodically, it updates database with
        fresh metrics every now and then.
        :py:meth:`get_pool_resources_metrics` is the corresponding "reader".

        Since :py:meth:`fetch_pool_resources_metrics` is presumably going to
        talk to pool API, we cannot allow it to be part of the critical paths
        like routing, therefore we exchange metrics through the database.
        """

        r_resource_metrics = self.fetch_pool_resources_metrics(logger)

        if r_resource_metrics.is_error:
            PoolMetrics(self.poolname).inc_error(self.poolname, CommonErrorCauses.RESOURCE_METRICS_REFRESH_FAILED)

            return Error(r_resource_metrics.unwrap_error())

        resources = r_resource_metrics.unwrap()

        log_dict_yaml(logger.debug, 'resources metrics refresh', dataclasses.asdict(resources))

        resources.limits.store()
        resources.usage.store()

        return Ok(None)

    def inc_costs(
        self,
        logger: gluetool.log.ContextAdapter,
        resource_type: ResourceType,
        ctime: Optional[datetime.datetime],
    ) -> Result[None, Failure]:
        if not ctime:
            return Ok(None)

        duration = (datetime.datetime.utcnow() - ctime).total_seconds()

        costs_metrics = PoolCostsMetrics(self.poolname)

        resource_cost = self.pool_config.get('cost', {}).get(resource_type.value, 0)
        costs_metrics.inc_costs(resource_type, round(resource_cost * duration))

        return Ok(None)

    @abc.abstractmethod
    def fetch_pool_image_info(self) -> Result[list[PoolImageInfoT], Failure]:
        """
        Responsible for fetching the most up-to-date image info.

        This is the only method common driver needs to reimplement. The default
        implementation yields "no images" default as it has no actual pool to query.
        The real driver would probably to query its pool's API, and retrieve actual data.
        """

        raise NotImplementedError

    @rewrap_to_gluetool
    def generate_post_install_script(self, guest_request: GuestRequest) -> _Result[str, Failure]:
        """
        A helper that combines pool-defined post-install-script template with portion of user-supplied
        post-install-script to generate final script to be passed to the pool driver.
        Any possible templating will be resolved at this point.
        """

        def _get_template() -> _Result[str, Failure]:
            post_install_template = self.pool_config.get('post-install-template')

            if post_install_template:
                return _Ok(post_install_template)

            # No pool configuration for post-install means that default one will be used
            r_default_template = KNOB_DEFAULT_POST_INSTALL_TEMPLATE.get_value(entityname=self.poolname)

            if r_default_template.is_error:
                return _Error(r_default_template.unwrap_error())

            return _Ok(r_default_template.unwrap())

        return _get_template().bind(
            lambda post_install_template: render_template(post_install_template, **template_environment(guest_request))
        )

    def _patch_pool_image_info_from_config(
        self, logger: gluetool.log.ContextAdapter, images: dict[str, PoolImageInfoT]
    ) -> Result[None, Failure]:
        """
        "Patch" existing images as specified by configuration. Some information may not be available via API,
        therefore maintainers can use ``patch-images`` to modify images as needed.

        :param images: actual existing images.
        """

        patch_image_specs = cast(list[ConfigImageSpecType], self.pool_config.get('patch-images', []))

        if not patch_image_specs:
            return Ok(None)

        log_dict_yaml(logger.debug, 'base images', images)

        for patch_image_spec in patch_image_specs:
            if 'name' in patch_image_spec:
                imagename = patch_image_spec['name']

                target_images = [images[imagename]] if imagename in images else []

            elif 'name-regex' in patch_image_spec:
                imagename = patch_image_spec['name-regex']

                try:
                    image_name_pattern = re.compile(imagename)

                except re.error as exc:
                    return Error(
                        Failure.from_exc('failed to compile patched image name-regex', exc, imagename=imagename)
                    )

                target_images = [image for image in images.values() if image_name_pattern.match(image.name) is not None]

            else:
                raise AssertionError('unreachable')

            if not target_images:
                return Error(Failure('unknown patched image', imagename=imagename))

            for target_image in target_images:
                r_apply_spec = _apply_image_specification(target_image, patch_image_spec)

                if r_apply_spec.is_error:
                    return Error(
                        r_apply_spec.unwrap_error().update(imagename=imagename, target_imagename=target_image.name)
                    )

        return Ok(None)

    def _update_pool_image_info_from_config(
        self, logger: gluetool.log.ContextAdapter, images: list[PoolImageInfoT]
    ) -> Result[list[PoolImageInfoT], Failure]:
        """
        "Fetch" image infos from the driver configuration. This includes both custom image and patch information.

        :param images: actual existing images that serve as basis for custom images.
        """

        image_map = {image.name: image for image in images}

        if 'patch-images' in self.pool_config:
            r_patched_images = self._patch_pool_image_info_from_config(logger, image_map)

            if r_patched_images.is_error:
                return Error(r_patched_images.unwrap_error())

        return Ok(list(image_map.values()))

    def refresh_cached_pool_image_info(self) -> Result[None, Failure]:
        """
        Responsible for updating the cache with the most up-to-date image info. For that purpose, it calls
        :py:meth:`fetch_pool_image_info` to retrieve the actual data - this part is driver-specific, while
        the cache operations are not.

        Since :py:meth:`fetch_pool_image_info` is presumably going to talk to pool API, we cannot allow it
        to be part of the critical paths like routing, therefore we exchange metrics through the cache.

        Data are stored as a mapping between image name and a containers serialized into JSON blobs.
        """

        r_image_info = self.fetch_pool_image_info()

        if r_image_info.is_error:
            PoolMetrics(self.poolname).inc_error(self.poolname, CommonErrorCauses.IMAGE_INFO_REFRESH_FAILED)

            return Error(r_image_info.unwrap_error())

        image_info = r_image_info.unwrap()

        r_updated_images = self._update_pool_image_info_from_config(LOGGER.get(), image_info)

        if r_updated_images.is_error:
            return Error(r_updated_images.unwrap_error())

        patched_images = r_updated_images.unwrap()

        r_refresh = refresh_cached_mapping(
            CACHE.get(), self.image_info_cache_key, {ii.name: ii for ii in patched_images if ii.name}
        )

        if r_refresh.is_error:
            return Error(r_refresh.unwrap_error())

        PoolMetrics(self.poolname).refresh_image_info_metrics(self.poolname, len(patched_images))

        return Ok(None)

    def get_cached_pool_image_info(self, imagename: str) -> Result[Optional[PoolImageInfoT], Failure]:
        """
        Retrieve pool image info for an image of a given name.
        """

        return get_cached_mapping_item(CACHE.get(), self.image_info_cache_key, imagename, self.image_info_class)

    def get_cached_pool_image_infos(self) -> Result[list[PoolImageInfoT], Failure]:
        """
        Retrieve pool image info for all known images.
        """

        with Sentry.start_span(
            TracingOp.FUNCTION, description='PoolDriver.get_cached_pool_image_infos'
        ) as tracing_span:
            tracing_span.set_tag('poolname', self.poolname)

            return get_cached_mapping_values(CACHE.get(), self.image_info_cache_key, self.image_info_class)


class FlavorFilter(Protocol, Generic[FlavorT]):
    def __call__(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        image: PoolImageInfo,
        suitable_flavors: list[FlavorT],
    ) -> Result[list[FlavorT], Failure]:
        pass


class FlavorBasedPoolDriver(
    PoolDriver[
        ErrorCausesT,
        InstanceT,
        BackendInstanceT,
        BackendSpotInstanceT,
        PoolImageInfoT,
        BackendImageT,
        ConfigImageFilterT,
    ],
    abc.ABC,
    Generic[
        ErrorCausesT,
        PoolImageInfoT,
        BackendImageT,
        ConfigImageFilterT,
        FlavorT,
        BackendFlavorT,
        InstanceT,
        BackendInstanceT,
        BackendSpotInstanceT,
    ],
):
    """
    A base class for drivers spawning guests from "images" and "flavors".

    Drivers of this type work with images and flavors, and the class provides implementation of shared concepts and
    behavior of such drivers.
    """

    flavor_info_class: type[FlavorT] = Flavor  # type: ignore[assignment]

    #: Template for a cache key holding flavor image info.
    POOL_FLAVOR_INFO_CACHE_KEY = 'pool.{}.flavor-info'

    #: Name of the hook filtering suitable flavors.
    _flavor_filter_hook_name: str

    def __init__(self, logger: gluetool.log.ContextAdapter, poolname: str, pool_config: dict[str, Any]) -> None:
        super().__init__(logger, poolname, pool_config)

        self.flavor_info_cache_key = self.POOL_FLAVOR_INFO_CACHE_KEY.format(self.poolname)  # noqa: FS002

    @abc.abstractmethod
    def _query_backend_flavors(self, logger: gluetool.log.ContextAdapter) -> _Result[list[BackendFlavorT], Failure]:
        """
        Fetch flavor info from the backed infrastructure.

        :returns: list of raw flavor info descriptions.
        """

        raise NotImplementedError

    def _guest_request_to_flavor_or_none(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        image: PoolImageInfoT,
    ) -> Result[tuple[Optional[FlavorT], 'FilterRuling[FlavorT]'], Failure]:
        """
        Map a guest request and image to the most fitting flavor.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request to map to a flavor.
        :param image: image selected for the provisioning.
        :returns: flavor most suitable for the given combination of the guest request and image, or ``None`` if no
            suitable flavor was found.
        """

        r_suitable_flavors = self._map_environment_to_flavor_info_by_cache_by_constraints(
            logger, guest_request.environment
        )

        if r_suitable_flavors.is_error:
            return Error(r_suitable_flavors.unwrap_error())

        r_engine = hook_engine(self._flavor_filter_hook_name)

        if r_engine.is_error:
            return Error(r_engine.unwrap_error().update(environment=guest_request.environment))

        engine = r_engine.unwrap()

        with Sentry.start_span(
            TracingOp.FUNCTION, description='run_hook', tags={'hookname': self._flavor_filter_hook_name}
        ):
            try:
                r_ruling: FilterReturnType[FlavorT] = engine.run_hook(
                    self._flavor_filter_hook_name,
                    logger=logger,
                    session=session,
                    pool=self,
                    guest_request=guest_request,
                    image=image,
                    flavors=r_suitable_flavors.unwrap(),
                )

            except Exception as exc:
                return Error(Failure.from_exc('unhandled hook error', exc))

        if r_ruling.is_error:
            return Error(r_ruling.unwrap_error().update(environment=guest_request.environment))

        ruling = r_ruling.unwrap()

        filtered_suitable_flavors = ruling.matched_flavors

        return Ok((filtered_suitable_flavors[0] if filtered_suitable_flavors else None, ruling))

    def _guest_request_to_flavor(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        image: PoolImageInfoT,
    ) -> Result[tuple[FlavorT, 'FilterRuling[FlavorT]'], Failure]:
        """
        Map a guest request and image to the most fitting flavor.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request to map to a flavor.
        :param image: image selected for the provisioning.
        :returns: either a valid result, the most suitable flavor for the given combination of the guest request and
            image, or an error with a :py:class:`Failure` describing the problem.
        """

        r = self._guest_request_to_flavor_or_none(logger, session, guest_request, image)

        if r.is_error:
            return Error(r.unwrap_error())

        flavor, filter_ruling = r.unwrap()

        if flavor is None:
            return Error(
                Failure(
                    'no suitable flavor',
                    environment=guest_request.environment,
                    flavor_filter_rulings=filter_ruling.serialized_history,
                )
            )

        return Ok((flavor, filter_ruling))

    def _collect_image_flavor_pairs(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> Result[tuple[CanAcquire, list[tuple[PoolImageInfoT, FlavorT]]], Failure]:
        """
        Find all possible image and flavor combinations for a given guest request.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest request to map to image/flavor pairs.
        :returns: either a valid result, a tuple of :py:class:`CanAcquire` instance and a list of image/flavor tuples,
            or an error with a :py:class:`Failure` describing the problem. If the list is empty,
            :py:attr:`CanAcquire.reason` describes the cause.

            .. warning::

                Do not propagate failure stored in :py:attr:`CanAcquire.reason` as its :py:attr:`Failure.recoverable`
                may be set. Propagating it of the :py:meth:`can_acquire` method may terminate the whole guest request.
        """

        r_images: Result[list[PoolImageInfoT], Failure] = self._guest_request_to_image_or_none(
            logger, session, guest_request
        )

        if r_images.is_error:
            return Error(r_images.unwrap_error())

        images = r_images.unwrap()

        if not images:
            return Ok((CanAcquire.cannot('compose not supported'), []))

        if guest_request.environment.has_ks_specification:
            r_capabilities = self.capabilities()

            if not is_successful(r_capabilities):
                return Error(r_capabilities.failure())

            capabilities = r_capabilities.unwrap()

            if not capabilities.supports_native_kickstart:
                # The driver does not support kickstart natively. Filter only images we can perform ks install on.
                images = [image for image in images if image.supports_kickstart is True]

            if not images:
                return Ok((CanAcquire.cannot('compose does not support kickstart'), []))

        pair_filter_rulings: list[tuple[PoolImageInfoT, FilterRuling[FlavorT], Optional[FlavorT]]] = []

        def _serialize_filter_rulings() -> list[Any]:
            return [
                {
                    'flavor-filter-rulings': [
                        {'imagename': image.name, 'rulings': filter_ruling.serialized_history}
                        for image, filter_ruling, _ in pair_filter_rulings
                    ]
                }
            ]

        for image in images:
            r_flavor = self._guest_request_to_flavor_or_none(logger, session, guest_request, image)

            if r_flavor.is_error:
                return Error(r_flavor.unwrap_error())

            flavor, filter_ruling = r_flavor.unwrap()

            pair_filter_rulings.append((image, filter_ruling, flavor))

            log_dict_yaml(logger.info, 'image/flavor pair filter ruling', filter_ruling.serialized_history)

        valid_pairs = [
            (image, filter_ruling, flavor) for image, filter_ruling, flavor in pair_filter_rulings if flavor is not None
        ]

        if not valid_pairs:
            return Ok(
                (
                    CanAcquire.cannot(
                        'no suitable image/flavor combination found', details=_serialize_filter_rulings()
                    ),
                    [],
                )
            )

        log_dict_yaml(
            logger.info,
            'available image/flavor combinations',
            [{'flavor': flavor.serialize(), 'image': image.serialize()} for image, _, flavor in valid_pairs],
        )

        return Ok(
            (CanAcquire(details=_serialize_filter_rulings()), [(image, flavor) for image, _, flavor in valid_pairs])
        )

    def can_acquire(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> Result[CanAcquire, Failure]:
        """
        Find our whether the pool can provision a guest that would satisfy the given guest request environment.

        :param logger: logger to use for logging.
        :param session: DB session to use for DB access.
        :param guest_request: guest_request to check.
        :returns: either a valid result, a :py:class:`CanAcquire` instance describing the ability to provision from this
            pool, or an error with a :py:class:`Failure` describing the problem.
        """

        # Check what the parent implementation thinks about the request first.
        r_answer = super().can_acquire(logger, session, guest_request)

        if r_answer.is_error:
            return Error(r_answer.unwrap_error())

        if r_answer.unwrap().can_acquire is False:
            return r_answer

        # Find out whether there are any image/flavor combinations.
        r_image_flavor_pairs = self._collect_image_flavor_pairs(logger, session, guest_request)

        if r_image_flavor_pairs.is_error:
            return Error(r_image_flavor_pairs.unwrap_error())

        answer, _ = r_image_flavor_pairs.unwrap()

        return Ok(answer)

    # TODO: I dislike the naming scheme here very much...
    def _map_environment_to_flavor_info_by_cache_by_name_or_none(
        self, logger: gluetool.log.ContextAdapter, flavorname: str
    ) -> Result[Optional[FlavorT], Failure]:
        """
        Find a flavor matching the given name.

        :returns: a flavor info or ``None`` if such a name does not exist.
        """

        r_flavor = get_cached_mapping_item(CACHE.get(), self.flavor_info_cache_key, flavorname, self.flavor_info_class)

        if r_flavor.is_error:
            return Error(r_flavor.unwrap_error())

        return r_flavor

    def _map_environment_to_flavor_info_by_cache_by_name_pattern_or_none(
        self, logger: gluetool.log.ContextAdapter, flavorname_pattern: Pattern[str]
    ) -> Result[list[FlavorT], Failure]:
        """
        Find a flavor matching the given name pattern.

        :returns: a list of matching flavors.
        """

        r_flavors = get_cached_mapping_values(CACHE.get(), self.flavor_info_cache_key, self.flavor_info_class)

        if r_flavors.is_error:
            return Error(r_flavors.unwrap_error())

        return Ok([flavor for flavor in r_flavors.unwrap() if flavorname_pattern.match(flavor.name)])

    def _map_environment_to_flavor_info_by_cache_by_name(
        self, logger: gluetool.log.ContextAdapter, flavorname: str
    ) -> Result[FlavorT, Failure]:
        """
        Find a flavor matching the given name.

        :returns: a flavor info.
        """

        r_flavor = self._map_environment_to_flavor_info_by_cache_by_name_or_none(logger, flavorname)

        if r_flavor.is_error:
            return Error(r_flavor.unwrap_error())

        picked_flavor = r_flavor.unwrap()

        if picked_flavor is None:
            return Error(Failure('no such flavor', flavorname=flavorname))

        return Ok(picked_flavor)

    def _map_environment_to_flavor_info_by_cache_by_constraints(
        self,
        logger: gluetool.log.ContextAdapter,
        environment: Environment,
        sort_key_getter: FlavorKeyGetterType = flavor_to_key,
    ) -> Result[list[FlavorT], Failure]:
        """
        Evaluate the given environment, and return flavors suitable for the environment given its HW constraints.

        :returns: list of two-item tuples consisting of a pool flavor info paired with a corresponding
            :py:class:`environment.Flavor` instance.
        """

        # Fetch available flavor infos and pool capabilities first.
        r_flavors = self.get_pool_flavor_infos()

        if r_flavors.is_error:
            return Error(r_flavors.unwrap_error())

        flavors = r_flavors.unwrap()

        log_dict_yaml(logger.debug, 'available flavors', flavors)

        # Extract HW constraints specified by the environment.
        r_constraints = environment.get_hw_constraints()

        if r_constraints.is_error:
            return Error(r_constraints.unwrap_error())

        constraints = r_constraints.unwrap()

        if constraints is None:
            return Ok(flavors)

        log_dict_yaml(logger.debug, 'constraint', constraints.serialize())

        # The actual filter: pick flavors that pass the test and match the requirements.
        suitable_flavors = []

        for flavor in flavors:
            r_suitable = constraints.eval_flavor(logger, flavor)

            if r_suitable.is_error:
                return Error(r_suitable.unwrap_error())

            if r_suitable.unwrap() is True:
                suitable_flavors.append(flavor)

        log_dict_yaml(logger.debug, 'suitable flavors', suitable_flavors)

        if not suitable_flavors:
            return Ok([])

        # Sort suitable flavors, the "smaller" ones first. The less cores, memory and diskpace the flavor has,
        # the smaller it is in eyes of this ordering.
        sorted_suitable_flavors = sorted(suitable_flavors, key=sort_key_getter)

        log_dict_yaml(logger.debug, 'sorted suitable flavors', sorted_suitable_flavors)

        log_dict_yaml(logger.debug, 'environment', environment.serialize())
        log_dict_yaml(logger.debug, 'constraints', constraints.serialize())

        return Ok(sorted_suitable_flavors)

    @final
    def _construct_pool_flavor_infos(
        self,
        logger: gluetool.log.ContextAdapter,
        fetch: Callable[[gluetool.log.ContextAdapter], _Result[list[T], Failure]],
        name_getter: Callable[[T], str],
        constructor: Callable[[gluetool.log.ContextAdapter, T], Iterator[Result[FlavorT, Failure]]],
    ) -> Result[list[FlavorT], Failure]:
        """
        A helper implementation for constructing flavor info.

        :param logger: logger to use for logging.
        :param fetch: a callable that returns a list of raw flavor information, one entry per
            flavor. The actual type of each raw flavor entry is not important for this helper, it
            must match input types expected by ``name_getter`` and ``constructor``.
        :param name_getter: a callable that returns a name of the flavor for a given raw flavor entry.
        :param constructor: a callable that yields actual :py:class:`Flavor` instances, one for each
            flavor constructed from a given raw flavor.
        """

        flavor_name_pattern: Optional[Pattern[str]] = None

        if self.pool_config.get('flavor-regex'):
            try:
                flavor_name_pattern = re.compile(self.pool_config['flavor-regex'])

            except re.error as exc:
                return Error(Failure.from_exc('failed to compile flavor-regex pattern', exc))

        r_raw_flavors = fetch(logger)

        if not is_successful(r_raw_flavors):
            return Error(r_raw_flavors.failure())

        raw_flavors = r_raw_flavors.unwrap()

        flavors: list[FlavorT] = []

        for raw_flavor in raw_flavors:
            try:
                flavor_name = name_getter(raw_flavor)

            except Exception as exc:
                return Error(Failure.from_exc('malformed flavor description', exc, raw_flavor=raw_flavor))

            if flavor_name_pattern is not None and not flavor_name_pattern.match(flavor_name):
                continue

            try:
                for r_flavor in constructor(logger, raw_flavor):
                    if r_flavor.is_error:
                        return Error(
                            Failure.from_failure(
                                'failed to extract flavor info', r_flavor.unwrap_error(), raw_flavor=raw_flavor
                            )
                        )

                    flavors.append(r_flavor.unwrap())

            except Exception as exc:
                return Error(Failure.from_exc('failed to extract flavor info', exc, raw_flavor=raw_flavor))

        return Ok(flavors)

    @abc.abstractmethod
    def fetch_pool_flavor_info(self) -> Result[list[FlavorT], Failure]:
        """
        Responsible for fetching the most up-to-date flavor info..

        This is the only method common driver needs to reimplement. The driver would probably query its backend,
        retrieve flavor-related information, and turn it into :py:class:`Flavor` instances.
        """

        raise NotImplementedError

    @final
    def _fetch_custom_pool_flavor_info_from_config(
        self, logger: gluetool.log.ContextAdapter, flavors: Mapping[str, FlavorT]
    ) -> Result[list[FlavorT], Failure]:
        """
        "Fetch" custom flavors specified in driver configuration. These are clones of existing flavors, but with
        some of the original properties changed in the clone.

        :param flavors: actual existing flavors that serve as basis for custom flavors.
        """

        return _custom_flavors(
            logger, flavors, cast(list[ConfigCustomFlavorSpecType], self.pool_config.get('custom-flavors', []))
        )

    @final
    def _fetch_patched_pool_flavor_info_from_config(
        self, logger: gluetool.log.ContextAdapter, flavors: Mapping[str, Flavor]
    ) -> Result[None, Failure]:
        """
        "Patch" existing flavors as specified by configuration. Some information may not be available via API,
        therefore maintainers can use ``patch-flavors`` to modify flavors as needed.

        :param flavors: actual existing flavors that serve as basis for custom flavors.
        """

        return _patch_flavors(
            logger, flavors, cast(list[ConfigPatchFlavorSpecType], self.pool_config.get('patch-flavors', []))
        )

    @final
    def _fetch_pool_flavor_info_from_config(
        self, logger: gluetool.log.ContextAdapter, flavors: list[FlavorT]
    ) -> Result[list[Flavor], Failure]:
        """
        "Fetch" flavor infos from the driver configuration. This includes both custom flavors and patch information.

        :param flavors: actual existing flavors that serve as basis for custom flavors.
        """

        flavors_map = {flavor.name: flavor for flavor in flavors}

        if 'custom-flavors' in self.pool_config:
            r_custom_flavors = self._fetch_custom_pool_flavor_info_from_config(logger, flavors_map)

            if r_custom_flavors.is_error:
                return Error(r_custom_flavors.unwrap_error())

            for flavor in r_custom_flavors.unwrap():
                flavors_map[flavor.name] = flavor

        if 'patch-flavors' in self.pool_config:
            r_patched_flavors = self._fetch_patched_pool_flavor_info_from_config(logger, flavors_map)

            if r_patched_flavors.is_error:
                return Error(r_patched_flavors.unwrap_error())

        return Ok(list(flavors_map.values()))

    @final
    def refresh_pool_flavor_info(self) -> Result[None, Failure]:
        """
        Responsible for updating the cache with the most up-to-date flavor info.

        For that purpose, it calls :py:meth:`fetch_pool_flavor_info` to retrieve the actual data - this part is
        driver-specific, while the cache operations are not.

        Data are stored as a mapping between image name and a container serialized into JSON blobs.
        """

        r_flavor_info = self.fetch_pool_flavor_info()

        if r_flavor_info.is_error:
            PoolMetrics(self.poolname).inc_error(self.poolname, CommonErrorCauses.FLAVOR_INFO_REFRESH_FAILED)

            return Error(r_flavor_info.unwrap_error())

        real_flavors = r_flavor_info.unwrap()

        r_config_flavors = self._fetch_pool_flavor_info_from_config(LOGGER.get(), real_flavors)

        if r_config_flavors.is_error:
            return Error(r_config_flavors.unwrap_error())

        all_flavors = real_flavors + r_config_flavors.unwrap()

        r_refresh = refresh_cached_mapping(
            CACHE.get(), self.flavor_info_cache_key, {fi.name: fi for fi in all_flavors if fi.name}
        )

        if r_refresh.is_error:
            return Error(r_refresh.unwrap_error())

        PoolMetrics(self.poolname).refresh_flavor_info_metrics(self.poolname, len(all_flavors))

        return Ok(None)

    @final
    def get_pool_flavor_info(self, flavorname: str) -> Result[Optional[FlavorT], Failure]:
        """
        Retrieve flavor info for the given flavor.

        .. note::

           There is a small window opened to race conditions: if provisioning gets to this method *before*
           pool's flavor info has been fetched and stored in the cache, after the cache was emptied (e.g. by
           a caching service restart), then this method will return ``None``, falsely pretending the flavor
           is unknown.
        """

        with Sentry.start_span(TracingOp.FUNCTION, description='PoolDriver.get_pool_flavor_info') as tracing_span:
            tracing_span.set_tag('poolname', self.poolname)

            return get_cached_mapping_item(CACHE.get(), self.flavor_info_cache_key, flavorname, self.flavor_info_class)

    @final
    def get_pool_flavor_infos(self) -> Result[list[FlavorT], Failure]:
        """
        Retrieve flavor info for all flavors known to the pool.

        .. note::

           There is a small window opened to race conditions: if provisioning gets to this method *before*
           pool's flavor info has been fetched and stored in the cache, after the cache was emptied (e.g. by
           a caching service restart), then this method will return an empty list, falsely pretending there
           are no flavors.
        """

        with Sentry.start_span(TracingOp.FUNCTION, description='PoolDriver.get_pool_flavor_infos') as tracing_span:
            tracing_span.set_tag('poolname', self.poolname)

            return get_cached_mapping_values(CACHE.get(), self.flavor_info_cache_key, self.flavor_info_class)

    def do_fetch_pool_resources_metrics_flavor_usage(
        self,
        logger: gluetool.log.ContextAdapter,
        usage: PoolResourcesUsage,
        fetch: Callable[[gluetool.log.ContextAdapter], Result[list[T], Failure]],
        flavor_name_getter: Optional[Callable[[T], str]],
        update: Callable[[gluetool.log.ContextAdapter, PoolResourcesUsage, T, Optional[Flavor]], Result[None, Failure]],
    ) -> Result[None, Failure]:
        """
        A helper implementation for constructing pool flavor usage metrics.

        :param logger: logger to use for logging.
        :param usage: pool resource usage container.
        :param fetch: a callable that returns a list of raw instance information, one entry per
            instance. The actual type of each raw instance entry is not important for this helper,
            it must match input types expected by ``flavor_name_getter`` and ``update``.
        :param flavor_name_getter: a callable that returns a name of the flavor for a given raw
            instance entry.
        :param update: a callable that accepts pool resource usage, a raw instance and optionally
            a flavor, and shall update pool resource usage by adding data about the instance.
        """

        r_flavors = self.get_pool_flavor_infos()

        if r_flavors.is_error:
            return Error(r_flavors.unwrap_error())

        flavors = {flavor.name: flavor for flavor in r_flavors.unwrap()}

        usage._instances = {}
        usage.cores = 0
        usage.memory = 0
        usage.diskspace = 0

        r_raw_instances = fetch(logger)

        if r_raw_instances.is_error:
            return Error(r_raw_instances.unwrap_error())

        raw_instances = r_raw_instances.unwrap()

        for raw_instance in raw_instances:
            if flavor_name_getter is not None:
                try:
                    flavor_name = flavor_name_getter(raw_instance)

                except Exception as exc:
                    return Error(Failure.from_exc('malformed instance description', exc, raw_instance=raw_instance))

                flavor = flavors.get(flavor_name)

                # This may happen, with multiple pools with different flavors using the same credentials
                # and overlapping subnets.
                if flavor is None:
                    logger.warning(f'flavor {flavor_name} not cached')

            else:
                flavor = None

            try:
                r_update = update(logger, usage, raw_instance, flavor)

            except Exception as exc:
                return Error(
                    Failure.from_exc('failed to extract instance resource info', exc, raw_instance=raw_instance)
                )

            if r_update.is_error:
                return Error(
                    Failure.from_failure(
                        'failed to extract instance resource info', r_update.unwrap_error(), raw_instance=raw_instance
                    )
                )

        return Ok(None)


def vm_info_to_ip(
    output: dict[str, Any], key: str, regex: Optional[Pattern[str]] = None
) -> Result[Optional[str], Failure]:
    if not output[key]:
        # It's ok! That means the instance is not ready yet. We need to wait a bit for ip address.
        return Ok(None)

    regex = regex or IP_ADDRESS_PATTERN

    match_obj = regex.search(output[key])

    if not match_obj:
        return Error(Failure('failed to parse an IP address', input=output[key]))

    return Ok(match_obj.group(1))


def run_cli_tool(
    logger: gluetool.log.ContextAdapter,
    command: list[str],
    *,
    json_output: bool = False,
    command_scrubber: Optional[Callable[[list[str]], list[str]]] = None,
    allow_empty: bool = True,
    env: Optional[dict[str, str]] = None,
    deadline: Optional[datetime.timedelta] = None,
    # for CLI calls metrics
    guestname: Optional[str] = None,
    poolname: Optional[str] = None,
    commandname: Optional[str] = None,
    cause_extractor: Optional[ErrorCauseExtractor[ErrorCausesT]] = None,
) -> Result[CLIOutput, Failure]:
    """
    Run a given command, and return its output.

    This helper is designed for pool drivers that require a common functionality:

    * run a CLI tool, with options
    * capture its standard output
    * optionally, convert the standard output to JSON.

    This function does exactly this, and tries to make life easier for drivers that need to do some
    processing of this output. Returns the original command output as well.

    :param command: command to execute, plus its options.
    :param json_output: if set, command's standard output will be parsed as JSON.
    :param command_strubber: a callback for converting the command to its "scrubbed" version, without any
        credentials or otherwise sensitive items. If unset, a default 1:1 no-op scrubbing is used.
    :param allow_empty: under some conditions, the standard output, as returned by Python libraries,
        may be ``None``. If this parameter is unset, such an output would be reported as a failure,
        if set, ``None`` would be converted to an empty string, and processed as any other output.
    :returns: either a valid result, :py:class:`CLIOutput` instance, or an error with a :py:class:`Failure` describing
        the problem.
    """

    # We have our own no-op scrubber, preserving the command.
    def _noop_scrubber(_command: list[str]) -> list[str]:
        return _command

    command_scrubber = command_scrubber or _noop_scrubber
    failure_details: dict[str, Any] = {
        'scrubbed_command': command_scrubber(command),
        'guestname': guestname,
        'poolname': poolname,
        'commandname': commandname,
        # TODO: logging complete environ is a security hole. Needs to be scrubbed first.
        # 'environ': env
    }

    joined_command = command_join(command)

    # Decide whether timeout applies
    actual_timeout: Optional[int] = None

    if deadline is not None:
        actual_timeout = int(deadline.total_seconds())

    else:
        for pattern, timeout in CLI_TIMEOUT_PATTERNS:
            if pattern.match(joined_command) is not None:
                actual_timeout = timeout
                break

    if actual_timeout is not None:
        command = [
            'timeout',
            '--preserve-status',
            '--kill-after',
            str(KNOB_CLI_COMMAND_TIMEOUT_KILL_DELAY.value),
            '--signal',
            'SIGTERM',
            '--verbose',
            str(actual_timeout),
            *command,
        ]

    start_time = time.monotonic()

    def _log_command(output: gluetool.utils.ProcessOutput) -> None:
        command_time = time.monotonic() - start_time

        if poolname is not None and commandname is not None:
            PoolMetrics.inc_cli_call(
                poolname,
                commandname,
                output.exit_code,
                command_time,
                cause=cause_extractor(output=output) if cause_extractor is not None else None,
            )

        # We are expected to log the command when either one of these conditions is true:
        #
        # * CLI logging is enabled, and command matches given pattern, or
        # * logging of *slow* commands is enabled, and the command matches given pattern *and* it took long enough.

        def _log() -> None:
            assert command_scrubber is not None

            Failure('detected a slow CLI command', command_output=output, time=command_time, **failure_details).handle(
                logger, label='CLI output'
            )

        if KNOB_LOGGING_CLI_OUTPUT.value and CLI_COMMAND_PATTERN.match(joined_command):
            _log()
            return

        if (
            KNOB_LOGGING_SLOW_CLI_COMMANDS.value
            and SLOW_CLI_COMMAND_PATTERN.match(joined_command)
            and command_time < KNOB_LOGGING_SLOW_CLI_COMMAND_THRESHOLD.value
        ):
            _log()
            return

    try:
        with Sentry.start_span(TracingOp.SUBPROCESS, description=' '.join(failure_details['scrubbed_command'])):
            output = gluetool.utils.Command(command, logger=logger).run(env=env)

    except gluetool.glue.GlueCommandError as exc:
        _log_command(exc.output)

        return Error(Failure.from_exc('error running CLI command', exc, command_output=exc.output, **failure_details))

    else:
        _log_command(output)

    if output.stdout is None:
        if not allow_empty:
            return Error(Failure('CLI did not emit any output', command_output=output, **failure_details))

        output_stdout = ''

    else:
        # We *know* for sure that `output.stdout` is not `None`, therefore `process_output_to_str` can never return
        # `None`. Type checking can't infere this information, therefore it believes the return value may be `None`,
        # and complains about type collision with variable set in the `if` branch above (which is *not* `Optional`).
        output_stdout = cast(str, process_output_to_str(output, stream='stdout'))

    if json_output:
        if not output_stdout:
            return Error(
                Failure('CLI did not emit any output, cannot treat as JSON', command_output=output, **failure_details)
            )

        try:
            return Ok(CLIOutput(output, output_stdout, json=json.loads(output_stdout)))

        except Exception as exc:
            return Error(
                Failure.from_exc('failed to convert string to JSON', exc=exc, command_output=output, **failure_details)
            )

    return Ok(CLIOutput(output, output_stdout))


def run_remote(
    logger: gluetool.log.ContextAdapter,
    guest_request: GuestRequest,
    command: list[str],
    *,
    key: SSHKey,
    ssh_timeout: int,
    ssh_options: Optional[list[str]] = None,
    deadline: Optional[datetime.timedelta] = None,
    # for CLI calls metrics
    guestname: Optional[str] = None,
    poolname: Optional[str] = None,
    commandname: Optional[str] = None,
    cause_extractor: Optional[ErrorCauseExtractor[ErrorCausesT]] = None,
) -> Result[CLIOutput, Failure]:
    if guest_request.address is None:
        return Error(Failure('cannot connect to unknown remote address'))

    ssh_options = ssh_options or []

    with create_tempfile(file_contents=key.private) as private_key_filepath:
        ssh_command = [
            'ssh',
            '-i',
            private_key_filepath,
            '-o',
            'UserKnownHostsFile=/dev/null',
            '-o',
            'StrictHostKeyChecking=no',
            '-o',
            f'ConnectTimeout={ssh_timeout}',
            *ssh_options,
            '-l',
            guest_request.ssh_username,
            '-p',
            str(guest_request.ssh_port),
            guest_request.address,
            # To stay consistent, command is given as a list of strings, but we pass it down to SSH as one of its
            # parameters. Therefore joining it into a single string here, instead of bothering the caller.
            command_join(command),
        ]

        return run_cli_tool(
            logger,
            ssh_command,
            guestname=guestname,
            poolname=poolname,
            commandname=commandname,
            cause_extractor=cause_extractor,
        )


def copy_to_remote(
    logger: gluetool.log.ContextAdapter,
    guest_request: GuestRequest,
    src: str,
    dst: str,
    *,
    key: SSHKey,
    ssh_timeout: int,
    ssh_options: Optional[list[str]] = None,
    deadline: Optional[datetime.timedelta] = None,
    # for CLI calls metrics
    guestname: Optional[str] = None,
    poolname: Optional[str] = None,
    commandname: Optional[str] = None,
    cause_extractor: Optional[ErrorCauseExtractor[ErrorCauses]] = None,
) -> Result[CLIOutput, Failure]:
    if guest_request.address is None:
        return Error(Failure('cannot connect to unknown remote address'))

    ssh_options = ssh_options or []

    with create_tempfile(file_contents=key.private) as private_key_filepath:
        scp_command = [
            'scp',
            '-i',
            private_key_filepath,
            '-o',
            'UserKnownHostsFile=/dev/null',
            '-o',
            'StrictHostKeyChecking=no',
            '-o',
            f'ConnectTimeout={ssh_timeout}',
            *ssh_options,
            '-P',
            str(guest_request.ssh_port),
            src,
            f'{guest_request.ssh_username}@{guest_request.address}:{dst}',
        ]

        return run_cli_tool(
            logger,
            scp_command,
            guestname=guestname,
            poolname=poolname,
            commandname=commandname,
            cause_extractor=cause_extractor,
        )


def copy_from_remote(
    logger: gluetool.log.ContextAdapter,
    guest_request: GuestRequest,
    src: str,
    dst: str,
    *,
    key: SSHKey,
    ssh_timeout: int,
    ssh_options: Optional[list[str]] = None,
    deadline: Optional[datetime.timedelta] = None,
    # for CLI calls metrics
    guestname: Optional[str] = None,
    poolname: Optional[str] = None,
    commandname: Optional[str] = None,
    cause_extractor: Optional[ErrorCauseExtractor[ErrorCauses]] = None,
) -> Result[CLIOutput, Failure]:
    if guest_request.address is None:
        return Error(Failure('cannot connect to unknown remote address'))

    ssh_options = ssh_options or []

    with create_tempfile(file_contents=key.private) as private_key_filepath:
        scp_command = [
            'scp',
            '-i',
            private_key_filepath,
            '-o',
            'UserKnownHostsFile=/dev/null',
            '-o',
            'StrictHostKeyChecking=no',
            '-o',
            f'ConnectTimeout={ssh_timeout}',
            *ssh_options,
            '-P',
            str(guest_request.ssh_port),
            f'{guest_request.ssh_username}@{guest_request.address}:{src}',
            dst,
        ]

        return run_cli_tool(
            logger,
            scp_command,
            guestname=guestname,
            poolname=poolname,
            commandname=commandname,
            cause_extractor=cause_extractor,
        )


def ping_shell_remote(
    logger: gluetool.log.ContextAdapter,
    guest_request: GuestRequest,
    *,
    key: SSHKey,
    ssh_timeout: int,
    ssh_options: Optional[list[str]] = None,
    # for CLI calls metrics
    guestname: Optional[str] = None,
    poolname: Optional[str] = None,
    commandname: Optional[str] = None,
    cause_extractor: Optional[ErrorCauseExtractor[ErrorCausesT]] = None,
) -> Result[bool, Failure]:
    """
    Try to run a simple ``echo`` command on a given guest, and verify its output.

    :param logger: logger to use for logging.
    :param guest_request: guest requst to connect to.
    :param key: SSH key to use for authentication.
    :param ssh_timeout: SSH connection timeout, in seconds.
    """

    commandname = commandname or 'shell-ping'

    r_ssh = run_remote(
        logger,
        guest_request,
        ['bash', '-c', 'echo ping'],
        key=key,
        ssh_timeout=ssh_timeout,
        ssh_options=ssh_options,
        guestname=guestname,
        poolname=poolname,
        commandname=commandname,
        cause_extractor=cause_extractor,
    )

    if r_ssh.is_error:
        return Error(r_ssh.unwrap_error())

    ssh_output = r_ssh.unwrap()

    if ssh_output.stdout.strip() != 'ping':
        return Error(Failure('did not receive expected response', command_output=ssh_output.process_output))

    return Ok(True)


@contextlib.contextmanager
def create_tempfile(file_contents: Optional[str] = None, **kwargs: Any) -> Iterator[str]:
    """Returns a path to the temporary file with given contents."""
    with tempfile.NamedTemporaryFile(delete=False, **kwargs) as temp_file:
        if file_contents:
            temp_file.write(file_contents.encode('utf-8'))
            # Make sure all changes are committed to the OS
            temp_file.flush()
    try:
        yield temp_file.name
    finally:
        os.unlink(temp_file.name)


class CLISessionDir(abc.ABC):
    """
    A base representation of an authenticated cli session.

    When it's not possible to pass credentials to distinct cli commands (azure, ibmcloud),
    one needs to authenticate using cli directories. Subclasses define the directory
    management strategy (temporary vs permanent).

    For cases when there is no specific session directory configuration involved
    (no need for plugins installation or extra configuration effort like choosing a workspace) we can get away
    with just a temporary directory that will be created for the purpose of running a specific command and
    later cleaned up.

    This class uses ``cli_config_dir`` env var to store credentials in a dedicated
    directory.
    """

    pool: 'AnyPoolDriver'
    _login_result: Result[None, Failure]

    @property
    @abc.abstractmethod
    def cli_prefix(self) -> str:
        pass

    @property
    @abc.abstractmethod
    def cli_cmd(self) -> str:
        pass

    @property
    @abc.abstractmethod
    def cli_config_dir_env_var(self) -> str:
        pass

    def _prepare_session_dir(self, logger: gluetool.log.ContextAdapter) -> Result[None, Failure]:
        """
        In case some more work is needed to end up with a functional session dir (like choosing a workspace,
        installing / copying plugins etc) this will be done by this method.
        """
        return Ok(None)

    def __enter__(self) -> Self:
        return self

    @abc.abstractmethod
    def __exit__(self, *args: object) -> None:
        pass

    @abc.abstractmethod
    def _login(self, logger: gluetool.log.ContextAdapter) -> Result[None, Failure]:
        pass

    @abc.abstractmethod
    def _run_cmd(
        self,
        logger: gluetool.log.ContextAdapter,
        options: list[str],
        *,
        json_format: bool = True,
        guestname: Optional[str] = None,
        commandname: Optional[str] = None,
    ) -> Result[Union[JSONType, str], Failure]:
        pass

    def run(
        self,
        logger: gluetool.log.ContextAdapter,
        options: list[str],
        *,
        json_format: bool = True,
        commandname: Optional[str] = None,
    ) -> Result[Union[JSONType, str], Failure]:
        if self._login_result and self._login_result.is_error:
            return Error(self._login_result.unwrap_error())

        return self._run_cmd(logger, options, json_format=json_format, commandname=commandname)


class CLISessionTemporaryDir(CLISessionDir):
    """
    A representation of an authenticated cli session that is using a temporary directory.

    For cases when there is no specific session directory configuration involved (like no need for plugins
    installation or extra configuration effort like choosing a workspace) we can get away with just a temporary
    directory that will be created for the purpose of running a specific command and later cleaned up.
    """

    def __init__(self, logger: gluetool.log.ContextAdapter, pool: 'AnyPoolDriver') -> None:
        self.pool = pool

        # Create a temporary directory to serve as cli config directory.
        self.session_directory = tempfile.TemporaryDirectory(prefix=f'{self.cli_prefix}-{self.pool.poolname}')

        # Now let's attempt to set it up
        r_session_dir = self._prepare_session_dir(logger)

        if r_session_dir.is_error:
            self._login_result: Result[None, Failure] = Error(r_session_dir.unwrap_error())
            return

        # Log into the tenant, and since we cannot raise an exception, save the result.
        # If we fail, any call to `run()` would return this saved result.
        self._login_result = self._login(logger)

    def __exit__(self, *args: object) -> None:
        if self.session_directory is not None:
            self.session_directory.cleanup()

    def _run_cmd(
        self,
        logger: gluetool.log.ContextAdapter,
        options: list[str],
        *,
        json_format: bool = True,
        guestname: Optional[str] = None,
        commandname: Optional[str] = None,
    ) -> Result[Union[JSONType, str], Failure]:
        environ = {**os.environ, self.cli_config_dir_env_var: self.session_directory.name}

        r_run = run_cli_tool(
            logger,
            [self.cli_cmd, *options],
            env=environ,
            json_output=json_format,
            command_scrubber=lambda cmd: [self.cli_prefix, *options],
            guestname=guestname,
            poolname=self.pool.poolname,
            commandname=commandname,
            cause_extractor=self.pool.error_cause_extractor,
        )

        if r_run.is_error:
            return Error(r_run.unwrap_error())

        if json_format:
            return Ok(r_run.unwrap().json)

        return Ok(r_run.unwrap().stdout)


class CLISessionPermanentDir(CLISessionDir):
    """
    A representation of an authenticated cli session that is using same config directory.

    When it's not possible to pass credentials to distinct cli commands (azure, ibmcloud),
    one needs to authenticate, and then all future commands share credentials the cli stores in
    a configuration directory. The directory is created and set up one time, all future commands
    reuse it.

    To prevent possible problems with simultaneous execution there is an exclusive lock in place for config directory
    access.

    This class uses ``cli_config_dir`` env var to store credentials in a dedicated
    directory, all commands executed by the session would then share these
    credentials, which in turn enables concurrent use of cloud cli for different
    pools and guest requests.
    """

    def __init__(self, logger: gluetool.log.ContextAdapter, pool: 'AnyPoolDriver') -> None:
        self.pool = pool

        r_session_dir_path = KNOB_CLI_SESSION_CONFIGURATION_DIR.get_value(entityname=self.pool.poolname)

        # Can't raise exceptions there, so saving the error in _login_result
        if r_session_dir_path.is_error:
            self._login_result: Result[None, Failure] = Error(r_session_dir_path.unwrap_error())
            return

        r_parallel_sessions = KNOB_PARALLEL_CLI_SESSIONS.get_value(entityname=self.pool.poolname)

        if r_parallel_sessions.is_error:
            self._login_result = Error(r_parallel_sessions.unwrap_error())

        self.parallel_sessions = r_parallel_sessions.unwrap()

        self.session_dir_path = os.path.join(
            r_session_dir_path.unwrap(),
            f'{self.cli_prefix}-{self.pool.poolname}-{random.randint(1, self.parallel_sessions)}',
        )

        if not os.path.exists(self.session_dir_path):
            # First try creating an empty session directory
            try:
                os.makedirs(self.session_dir_path)
            except OSError as err:
                self._login_result = Error(Failure.from_exc('Failed to create directory for cli session', err))
                return

            # Now let's attempt to set it up
            r_session_dir = self._prepare_session_dir(logger)

            if r_session_dir.is_error:
                self._login_result = Error(r_session_dir.unwrap_error())
                return

        # Log into the tenant, and since we cannot raise an exception, save the result.
        # If we fail, any call to `run` would return this saved result.
        self._login_result = self._login(logger)

    def __exit__(self, *args: object) -> None:
        return

    def _run_cmd(
        self,
        logger: gluetool.log.ContextAdapter,
        options: list[str],
        *,
        json_format: bool = True,
        guestname: Optional[str] = None,
        commandname: Optional[str] = None,
    ) -> Result[Union[JSONType, str], Failure]:
        environ = {**os.environ, self.cli_config_dir_env_var: self.session_dir_path}

        session_dir_fd = os.open(self.session_dir_path, os.O_RDONLY)

        # Obtain lock
        try:
            fcntl.flock(session_dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

            PoolMetrics.inc_cli_call(
                self.pool.poolname,
                'cli-session-acquire-lock',
                0,
                0.0,
            )

        except OSError as err:
            fcntl.flock(session_dir_fd, fcntl.LOCK_UN)
            os.close(session_dir_fd)

            PoolMetrics.inc_cli_call(
                self.pool.poolname,
                'cli-session-acquire-lock',
                err.errno,
                0.0,
                cause=self.pool.error_cause_extractor(content='cli-session-flock-failed'),
            )

            return Error(
                Failure.from_exc(
                    'Failed to obtain the lock - another command is running',
                    err,
                    session_dir_path=self.session_dir_path,
                )
            )

        # Run command, isolation should be guaranteed now
        r_run = run_cli_tool(
            logger,
            [self.cli_cmd, *options],
            env=environ,
            json_output=json_format,
            command_scrubber=lambda cmd: [self.cli_prefix, *options],
            guestname=guestname,
            poolname=self.pool.poolname,
            commandname=commandname,
            cause_extractor=self.pool.error_cause_extractor,
        )

        # Release the lock
        fcntl.flock(session_dir_fd, fcntl.LOCK_UN)
        os.close(session_dir_fd)

        if r_run.is_error:
            return Error(r_run.unwrap_error().update(session_path=self.session_dir_path))

        if json_format:
            return Ok(r_run.unwrap().json)

        return Ok(r_run.unwrap().stdout)


#
# Resource manager
#


@dataclasses.dataclass
class Resource(SerializableContainer, abc.ABC):
    """
    Represents a resource acquired from the backend.
    """

    #: Resource name.
    name: str

    @functools.cached_property
    def is_pending(self) -> bool:
        return False

    @functools.cached_property
    def is_ready(self) -> bool:
        return True

    @functools.cached_property
    def is_error(self) -> bool:
        return False

    @abc.abstractmethod
    def to_pool_resource_ids(self) -> PoolResourcesIDs:
        raise NotImplementedError


@dataclasses.dataclass
class Instance(Resource):
    """
    Represents a backend instance.

    .. note::

        This applies not just to cloud-like backends where language often works with the term "instance", it is more
        general, and covers all machine-like objects backends can offer.
    """

    #: Instance ID.
    id: str

    #: The time the instance was created.
    created_at: datetime.datetime

    def serialize(self) -> dict[str, Any]:
        serialized = super().serialize()

        serialized['created_at'] = self.created_at.isoformat()

        return serialized

    @classmethod
    def unserialize(cls, serialized: dict[str, Any]) -> Self:
        instance = super().unserialize(serialized)

        instance.created_at = datetime.datetime.fromisoformat(serialized['created_at'])

        return instance


#: Represents a type of backend resource.
ResourceT = TypeVar('ResourceT', bound=Resource, covariant=True)  # noqa: PLC0105

#: Represents a type of backend resource creation request.
ResourceCreationRequestT = TypeVar(  # noqa: PLC0105
    'ResourceCreationRequestT', bound='ResourceCreationRequest', covariant=True
)

#: Represents a type of backend resource creation outcome.
ResourceCreationOutcomeT = TypeVar(  # noqa: PLC0105
    'ResourceCreationOutcomeT', bound='ResourceCreationOutcome[Resource]', covariant=True
)


@dataclasses.dataclass
class ResourceCreationRequest(SerializableContainer):
    """
    Bundles components needed to create a resource.
    """


@dataclasses.dataclass
class ResourceCreationOutcome(Generic[ResourceT]):
    """
    Bundles components of the created resource, including the resource itself.
    """

    resource: ResourceT


#: When invoked, provide a list of resources for the given guest request.
RMListResourcesCallback = Callable[
    [
        gluetool.log.ContextAdapter,
        sqlalchemy.orm.session.Session,
        GuestRequest,
    ],
    _Result[list[ResourceT], Failure],
]


#: When invoked, create a resource creation request.
RMCreateResourceRequestCallback = Callable[
    [
        gluetool.log.ContextAdapter,
        sqlalchemy.orm.session.Session,
        Transaction,
        GuestRequest,
    ],
    _Result[ResourceCreationRequestT, Failure],
]


#: When invoked, issue commands to the backend to obtain the resource, and provide its description.
RMCreateResourceCallback = Callable[
    [
        gluetool.log.ContextAdapter,
        sqlalchemy.orm.session.Session,
        GuestRequest,
        str,
        ResourceCreationRequestT,
    ],
    _Result[ResourceCreationOutcomeT, Failure],
]


#: When invoked, take existing resource, and provide its description as if it was just created.
RMReuseResourceCallback = Callable[
    [
        gluetool.log.ContextAdapter,
        sqlalchemy.orm.session.Session,
        GuestRequest,
        ResourceCreationRequestT,
        ResourceT,
    ],
    _Result[ResourceCreationOutcomeT, Failure],
]


#: When invoked, provide name of the resource for the given guest request.
RMResourceNameCallback = Callable[
    [
        sqlalchemy.orm.session.Session,
        GuestRequest,
    ],
    _Result[str, Failure],
]


#: When invoked, decide whether an existing resource may be reused to satisfy the given creation request.
#: A resource that is otherwise reusable (pending/ready) but incompatible with the request - e.g. a spot
#: instance for a request that no longer wants spot - must not be reused, and is cleaned up instead.
#: Returns a ``Result``: ``Ok(True)``/``Ok(False)`` for a definite reuse decision, or ``Error`` when the check
#: itself could not be carried out (e.g. a transient backend failure). An ``Error`` aborts the acquire so it is
#: retried, rather than being misread as "not reusable" and triggering a needless (and possibly harmful) recreate.
RMCanReuseResourceCallback = Callable[
    [
        ResourceCreationRequestT,
        ResourceT,
    ],
    _Result[bool, Failure],
]


class ResourceManager(Generic[ResourceT, ResourceCreationRequestT, ResourceCreationOutcomeT]):
    def __init__(
        self,
        logger: gluetool.log.ContextAdapter,
        pool: AnyPoolDriver,
        resource_type: str,
        list_resources: RMListResourcesCallback[ResourceT],
        resource_name: RMResourceNameCallback,
        create_resource_request: RMCreateResourceRequestCallback[ResourceCreationRequestT],
        create_resource: RMCreateResourceCallback[ResourceCreationRequestT, ResourceCreationOutcomeT],
        reuse_resource: RMReuseResourceCallback[ResourceCreationRequestT, ResourceT, ResourceCreationOutcomeT],
        can_reuse_resource: Optional[RMCanReuseResourceCallback[ResourceCreationRequestT, ResourceT]] = None,
    ) -> None:
        self.logger = logger
        self.pool = pool

        self.resource_type = resource_type

        self.create_resource = create_resource
        self.reuse_resource = reuse_resource
        self.list_resources = list_resources
        self.resource_name = resource_name
        self.create_resource_request = create_resource_request
        self.can_reuse_resource = can_reuse_resource

    def acquire(
        self,
        logger: gluetool.log.ContextAdapter,
        guest_request: GuestRequest,
        session: sqlalchemy.orm.session.Session,
        transaction: Transaction,
    ) -> _Result[ResourceCreationOutcomeT, Failure]:
        failure_details: dict[str, Any] = {'resource_type': self.resource_type, 'pool': self.pool.poolname}

        r_resource_request = self.create_resource_request(logger, session, transaction, guest_request)

        if not is_successful(r_resource_request):
            return _Error(r_resource_request.failure().update(**failure_details))

        resource_request = r_resource_request.unwrap()
        failure_details['resource_request'] = resource_request.serialize()

        r_resource_name = self.resource_name(session, guest_request)
        if not is_successful(r_resource_name):
            return _Error(
                Failure.from_failure('Could not get resource name', r_resource_name.failure(), **failure_details)
            )
        resource_name = r_resource_name.unwrap()
        failure_details['resource_name'] = resource_name

        log_dict_yaml(logger.info, 'acquiring resource', failure_details['resource_request'])

        guest_request.log_event(logger, transaction, 'resource-acquisition-attempt', **failure_details)

        r_existing_resources = self.list_resources(logger, session, guest_request)
        if not is_successful(r_existing_resources):
            return _Error(
                Failure.from_failure(
                    'Could not list already allocated resources for guest request',
                    r_existing_resources.failure(),
                    **failure_details,
                )
            )
        existing_resources = r_existing_resources.unwrap()

        if not existing_resources:
            return self.create_resource(logger, session, guest_request, resource_name, resource_request).alt(
                lambda failure: failure.update(**failure_details)
            )

        # Let's check state first - if the resource is already broken it is of no use to us, while resources in
        # build or active state can be reused.
        pending_resources = [resource for resource in existing_resources if resource.is_pending or resource.is_ready]
        error_resources = [resource for resource in existing_resources if resource.is_error]

        # An otherwise reusable resource may still be incompatible with the current request - e.g. a spot instance
        # left over from a previous attempt while the pool (or request) no longer asks for spot. Such resources must
        # not be reused; treat them as leftovers so they get cleaned up and a fresh, compatible one is created.
        if self.can_reuse_resource is not None:
            pending_reusability: list[tuple[ResourceT, bool]] = []
            for resource in pending_resources:
                r_reusable = self.can_reuse_resource(resource_request, resource)
                # A failed check (e.g. transient backend error) must not be read as "not reusable": abort and retry
                # the whole acquire instead of discarding/recreating a resource that may well be fine.
                if not is_successful(r_reusable):
                    return _Error(r_reusable.failure().update(**failure_details))
                pending_reusability.append((resource, r_reusable.unwrap()))
            incompatible_resources = [resource for resource, is_reusable in pending_reusability if not is_reusable]
            pending_resources = [resource for resource, is_reusable in pending_reusability if is_reusable]
        else:
            incompatible_resources = []

        leftover_resources = pending_resources[1:] + error_resources + incompatible_resources

        # Schedule cleanup of resources we won't use
        for leftover in leftover_resources:
            self.pool.dispatch_resource_cleanup(
                logger,
                transaction,
                leftover.to_pool_resource_ids(),
                guest_request=guest_request,
            )

        if pending_resources:
            # At least one reusable resource has been found
            # Resources are sorted by provisioning time, let's take the first provisioned one.
            resource_to_use = pending_resources[0]

            if len(pending_resources) > 1:
                Failure(
                    'Multiple reusable resources found for a guest request',
                    guestname=guest_request.guestname,
                    poolname=self.pool.poolname,
                    resource_ids=[resource.name for resource in pending_resources],
                    chosen_resource=resource_to_use.name,
                ).handle(logger)

            return self.reuse_resource(logger, session, guest_request, resource_request, resource_to_use).alt(
                lambda failure: failure.update(**failure_details)
            )

        # If we ended up here this means all preallocated resources are in unusable state. At the same time we may
        # not be able to use the expected artemis-GUESTNAME naming as clouds may not allow two resources with the
        # same name. So let's generate a postfix, append it to the expected name, this way the resource will be
        # tracked in a list_resources call among related to this guest request.
        # To avoid going into eternal loop the iterations will be limited by resources_per_request_limit knob,
        # and once exhausted a definitive error will be returned so that request could be given another
        # chance by a different pool.
        claimed_names = {leftover.name for leftover in leftover_resources}

        if resource_name not in claimed_names:
            return self.create_resource(logger, session, guest_request, resource_name, resource_request).alt(
                lambda failure: failure.update(**failure_details)
            )

        r_max_resources_limit = KNOB_RESOURCES_PER_REQUEST_LIMIT.get_value(entityname=self.pool.poolname)
        if r_max_resources_limit.is_error:
            return _Error(
                Failure.from_failure(
                    'Could not get max resources per request limit',
                    r_max_resources_limit.unwrap_error(),
                    **failure_details,
                )
            )

        # Can't use the expected resource_name because there is a leftover resource with this name. Let's try
        # to pick up a new one
        expected_resource_name = resource_name
        for postfix in range(1, r_max_resources_limit.unwrap()):
            resource_name = f'{expected_resource_name}-{postfix}'
            if resource_name not in claimed_names:
                return self.create_resource(logger, session, guest_request, resource_name, resource_request).alt(
                    lambda failure: failure.update(**failure_details)
                )

        else:
            # seems that all allowed names are already claimed by leftover resources, which means something
            # is wrong -> can't continue
            return _Error(
                Failure('Too many leftover resources', recoverable=False, fail_guest_request=False, **failure_details)
            )
