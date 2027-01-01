# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import base64
import dataclasses
import datetime
import enum
import functools
import ipaddress
import json
import operator
import os
import re
import string
from collections.abc import Callable, Iterator, MutableSequence, Sequence
from typing import (
    Any,
    Literal,
    NotRequired,
    Optional,
    TypeAlias,
    Union,
    cast,
    override,
)

import gluetool.log
import gluetool.utils
import jq
import sqlalchemy.orm.session
from gluetool.log import ContextAdapter
from gluetool.result import Error, Ok, Result
from gluetool.utils import normalize_bool_option
from jinja2 import Template
from returns.pipeline import is_successful
from returns.result import Failure as _Error, Result as _Result, Success as _Ok
from tmt.hardware import UNITS, Operator
from typing_extensions import TypedDict

from .. import (
    Failure,
    JSONType,
    SerializableContainer,
    log_dict_yaml,
    logging_filter,
    render_template,
    rewrap_to_gluetool,
)
from ..db import GuestLog, GuestLogContentType, GuestLogState, GuestRequest, Transaction
from ..environment import (
    Constraint,
    Flavor,
    FlavorBoot,
    FlavorBootMethodType,
    FlavorCpu,
    FlavorNetwork,
    FlavorNetworks,
    FlavorVirtualization,
    SizeType,
)
from ..knobs import Knob
from ..metrics import PoolMetrics, PoolNetworkResources, PoolResourcesMetrics, PoolResourcesUsage, ResourceType
from ..routing_policies import KNOB_USE_SPOT_LABEL
from ..security_group_rules import SecurityGroupRule, SecurityGroupRules
from . import (
    ConsoleUrlData,
    FlavorBasedPoolDriver,
    GuestLogUpdateProgress,
    Instance,
    PoolCapabilities,
    PoolData,
    PoolDriver,
    PoolImageCompatible,
    PoolImageInfo,
    PoolImageSSHInfo,
    PoolResourcesIDs,
    ProvisioningProgress,
    ProvisioningState,
    ReleasePoolResourcesState,
    Resource,
    ResourceCreationOutcome,
    ResourceCreationRequest,
    ResourceManager,
    SerializedPoolResourcesIDs,
    Tags,
    WatchdogState,
    create_error_cause_extractor,
    guest_log_updater,
    run_cli_tool,
)
from ._image_flavor_filtering import (
    FilterReturnType,
    FilterRuling,
    image_flavor_filter,
)
from ._sanitizers import StringSanitizer, TagsSanitizer

#
# Custom typing types
#
InstanceOwnerType = tuple[dict[str, Any], str]

# EBS volume types.
#
# https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ebs-volume-types.html
#
# Note: not using enum which would wrap the values with a Python class - these are being passed directly
# in and out of AWS EC2 API, therefore sticking with plain strings.
EBSVolumeTypeType = Literal['gp2', 'gp3', 'io1', 'io2', 'sc1', 'st1', 'standard']


# Type of container holding EBS properties of a block device mapping.
#
# https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-ec2-blockdev-template.html
class APIBlockDeviceMappingEbsType(TypedDict, total=False):
    DeleteOnTermination: bool
    Encrypted: bool
    Iops: int
    KmsKeyId: str
    SnapshotId: str
    VolumeSize: int
    VolumeType: EBSVolumeTypeType


# Type of container holding block device mapping.
#
# https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-ec2-blockdev-mapping.html
class APIBlockDeviceMappingType(TypedDict, total=True):
    DeviceName: str
    Ebs: APIBlockDeviceMappingEbsType


# Type of container holding processor info of an instance type
#
# https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-instance-types.html
# https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ProcessorInfo.html
class APIInstanceTypeProcessorInfo(TypedDict):
    SupportedArchitectures: list[str]
    SustainedClockSpeedInGhz: float
    SupportedFeatures: NotRequired[list[str]]


DEFAULT_VOLUME_DELETE_ON_TERMINATION = True
DEFAULT_VOLUME_ENCRYPTED = False
DEFAULT_VOLUME_TYPE: EBSVolumeTypeType = 'gp3'


# Type of container holding block device mappings.
#
# https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-ec2-instance.html
APIBlockDeviceMappingsType = list[APIBlockDeviceMappingType]


#: Device names allowed or recommended by AWS EC2.
#:
#: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/device_naming.html#available-ec2-device-names
EBS_DEVICE_NAMES = [f'/dev/sd{letter}' for letter in 'fghijklmnop']

AWS_DATETIME_FORMAT = '%Y-%m-%dT%H:%M:%S.%fZ'


# Type of container holding network interface info.
class APINetworkInterfaceType(TypedDict, total=True):
    DeviceIndex: int
    SubnetId: str
    DeleteOnTermination: bool
    Groups: list[str]
    AssociatePublicIpAddress: bool


APINetworkInterfacesType = list[APINetworkInterfaceType]


class APINetworkInfo(TypedDict, total=False):
    MaximumNetworkInterfaces: int
    MaximumNetworkCards: int
    DefaultNetworkCardIndex: int


class BackendImage(TypedDict):
    """
    A type of AWS image description as provided by the output of ``ec2 describe-images``.
    """

    Name: Optional[str]
    ImageId: str
    Architecture: str
    PlatformDetails: str
    BlockDeviceMappings: APIBlockDeviceMappingsType
    EnaSupport: Optional[bool]
    CreationDate: str


ConfigImageFilter = TypedDict(
    'ConfigImageFilter',
    {
        # From BaseConfigImageFilter
        'name-regex': str,
        # Additional filters
        'creation-date-regex': str,
        'max-age': int,
        'name-wildcard': str,
        'owner': str,
    },
    total=False,
)


#: A type of AWS instance type description as provided by the output of ``ec2 describe-instance-types``.
BackendFlavor: TypeAlias = dict[str, Any]

BackendInstance: TypeAlias = dict[str, Any]
BackendSpotInstance: TypeAlias = dict[str, Any]


AWS_VM_HYPERVISORS = ('nitro', 'xen')


class AWSErrorCauses(enum.Enum):
    # From CommonErrorCauses
    NONE = 'none'
    RESOURCE_METRICS_REFRESH_FAILED = 'resource-metrics-refresh-failed'
    FLAVOR_INFO_REFRESH_FAILED = 'flavor-info-refresh-failed'
    IMAGE_INFO_REFRESH_FAILED = 'image-info-refresh-failed'
    CLI_SESSION_FLOCK_FAILED = 'cli-session-flock-failed'

    # AWS specific
    MISSING_INSTANCE = 'missing-instance'
    MISSING_SPOT_INSTANCE_REQUEST = 'missing-spot-instance-request'
    MISSING_SECURITY_GROUP = 'missing-security-group'
    DUPLICATE_SECURITY_GROUP_RULE = 'duplicate-security-group-rule'
    REQUEST_LIMIT_EXCEEDED = 'request-limit-exceeded'
    SPOT_PRICE_NOT_DETECTED = 'spot-price-not-detected'
    INSTANCE_BUILDING_TOO_LONG = 'instance-building-too-long'
    INSTANCE_TERMINATED_PREMATURELY = 'instance-terminated-prematurely'
    SPOT_INSTANCE_TERMINATED_PREMATURELY = 'spot-instance-terminated-prematurely'
    SPOT_INSTANCE_TERMINATED_NO_CAPACITY = 'spot-instance-terminated-no-capacity'
    SPOT_INSTANCE_TERMINATED_UNEXPECTEDLY = 'spot-instance-terminated-unexpectedly'


error_cause_extractor = create_error_cause_extractor(
    AWSErrorCauses,
    patterns={
        AWSErrorCauses.MISSING_INSTANCE: re.compile(
            r'.+\(InvalidInstanceID\.NotFound\).+The instance ID \'.+\' does not exist'
        ),
        AWSErrorCauses.MISSING_SPOT_INSTANCE_REQUEST: re.compile(
            r'.+\(InvalidSpotInstanceRequestID\.NotFound\).+The spot instance request ID \'.+\' does not exist'
        ),
        AWSErrorCauses.MISSING_SECURITY_GROUP: re.compile(
            r'.+\(InvalidGroup\.NotFound\).+The security group \'.+\' does not exist'
        ),
        AWSErrorCauses.REQUEST_LIMIT_EXCEEDED: re.compile(r'.+\(RequestLimitExceeded\).+Request limit exceeded'),
        AWSErrorCauses.DUPLICATE_SECURITY_GROUP_RULE: re.compile(
            r'.+\(InvalidPermission\.Duplicate\).+specified rule ["\'].+["\']\s*already exists'
        ),
    },
)


# AWS limits tag name to 128 chars and value to 256 chars. Additionally, EC2 supposedly allows any UTF-8 value within
# tags but this is not necessarily true across all AWS services. Restrict keys to letters, digits and '+-=._:/@'.
# See https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html#tag-basics
# '<>' are allowed so TAG_FORBIDDEN_CHARS_MAPPING values (e.g. '<quote>') stay within the charset: StringSanitizer
# re-runs its rules when shortening a key, and a mapping replacement outside the charset would be re-replaced,
# making the output depend on the key's length. The value charset (printable) already permits '<>'.
TAG_KEY_ALLOWED_CHARACTERS = string.ascii_letters + string.digits + '+-=._:/@ <>'
# Quotes and backslashes in the value are replaced: values are double-quoted when passed to AWS CLI (see
# `_serialize_tags()`), and the shorthand parser would treat them as an end of the value or an escape sequence.
TAG_VALUE_ALLOWED_CHARACTERS = string.printable.replace('"', '').replace("'", '').replace('\\', '')
TAG_KEY_MAX_LENGTH = 128
TAG_VALUE_MAX_LENGTH = 256
TAG_FORBIDDEN_CHARS_MAPPING = {
    '"': '<quote>',
    "'": '<singlequote>',
    '\\': '<backslash>',
}


AWS_INSTANCE_SPECIFICATION = Template("""
{
  "ImageId": "{{ ami_id }}",
  "KeyName": "{{ key_name }}",
  "InstanceType": "{{ instance_type.id }}",
  "Placement": {
    "AvailabilityZone": "{{ availability_zone }}"
  },
  {% if network_interfaces -%}
  "NetworkInterfaces": {{ network_interfaces | tojson }},
  {% endif -%}
  {% if block_device_mappings -%}
  "BlockDeviceMappings": {{ block_device_mappings | tojson }},
  {% endif -%}
  "UserData": "{{ user_data }}"
}
""")


#: Flatten the output of ``describe-instances`` to a simple list of instances.
JQ_QUERY_POOL_INSTANCES = jq.compile('.Reservations | .[] | .Instances | .[]')

#: Extract CIDR block of a subnet, as available from ``describe-subnets``.
JQ_QUERY_SUBNET_CIDR = jq.compile('.Subnets | .[] | .CidrBlock')

#: Extract number of available IPs of a subnet, as available from ``describe-subnets``.
JQ_QUERY_SUBNET_AVAILABLE_IPS = jq.compile('.Subnets | .[] | .AvailableIpAddressCount')

#: Extract console output from ``get-console-output`` output.
JQ_QUERY_CONSOLE_OUTPUT = jq.compile('.Output')

#: Extract IDs of EBS volumes attached to instance, as available from ``describe-instances``.
#: Note the missing leading `.Reservations | ...` - this query is applied to one instance
#: only, after its description has been acquired from API.
JQ_QUERY_EBS_VOLUME_IDS = jq.compile('.BlockDeviceMappings | .[] | .Ebs.VolumeId')

#: Extract supported boot modes of an instance type, as available from ``describe-instance-types``.
JQ_QUERY_FLAVOR_SUPPORTED_BOOT_MODES = jq.compile('.SupportedBootModes | .[]')
#: Extract supported boot mode of an instance, as available from ``describe-images``.
JQ_QUERY_IMAGE_SUPPORTED_BOOT_MODE = jq.compile('.BootMode')

#: Canonical, comparable identity of a security group rule: (direction, protocol, port_min, port_max, cidr).
SecurityGroupRuleKey: TypeAlias = tuple[str, str, Optional[int], Optional[int], str]

#: Rules AWS attaches to every freshly created security group on its own: an allow-all egress rule (all protocols)
#: for each IP family the VPC carries - 0.0.0.0/0 always, and ::/0 as well in a dual-stack (IPv6-enabled) VPC. We
#: never request these, so they are stripped from both the expected and the actual rule sets before comparing,
#: letting a group be reused even though it carries them.
AWS_DEFAULT_SECURITY_GROUP_RULE_KEYS: set[SecurityGroupRuleKey] = {
    ('egress', '-1', None, None, '0.0.0.0/0'),
    ('egress', '-1', None, None, '::/0'),
}


KNOB_SPOT_OPEN_TIMEOUT: Knob[int] = Knob(
    'aws.spot-open-timeout',
    """
    How long, in seconds, is an spot instance request allowed to stay in `open` state
    until cancelled and reprovisioned.
    """,
    has_db=False,
    envvar='ARTEMIS_AWS_SPOT_OPEN_TIMEOUT',
    cast_from_str=int,
    default=60,
)

KNOB_PENDING_TIMEOUT: Knob[int] = Knob(
    'aws.pending-timeout',
    'How long, in seconds, is an instance allowed to stay in `pending` state until cancelled and reprovisioned.',
    has_db=False,
    envvar='ARTEMIS_AWS_PENDING_TIMEOUT',
    cast_from_str=int,
    default=600,
)

KNOB_CONSOLE_INTERACTIVE_URL: Knob[str] = Knob(
    'aws.logs.console.interactive.url',
    'Templated URL of serial console of an AWS EC2 instance.',
    has_db=False,
    envvar='ARTEMIS_AWS_LOGS_CONSOLE_INTERACTIVE_URL',
    cast_from_str=str,
    default='https://console.aws.amazon.com/ec2/v2/connect/ec2-user/{instance_id}?connection-type=isc&serial-port=0',  # noqa: E501
)

KNOB_ENVIRONMENT_TO_IMAGE_MAPPING_FILEPATH: Knob[str] = Knob(
    'aws.mapping.environment-to-image.pattern-map.filepath',
    'Path to a pattern map file with environment to image mapping.',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_AWS_ENVIRONMENT_TO_IMAGE_MAPPING_FILEPATH',
    cast_from_str=str,
    default='artemis-image-map-aws.yaml',
)

KNOB_ENVIRONMENT_TO_IMAGE_MAPPING_NEEDLE: Knob[str] = Knob(
    'aws.mapping.environment-to-image.pattern-map.needle',
    'A pattern for needle to match in environment to image mapping file.',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_AWS_ENVIRONMENT_TO_IMAGE_MAPPING_NEEDLE',
    cast_from_str=str,
    default='{{ os.compose }}',
)

KNOB_GUEST_SECURITY_GROUP_NAME_TEMPLATE: Knob[str] = Knob(
    'aws.mapping.guest-security-group-name.template',
    'A pattern for guest security group name.',
    has_db=False,
    per_entity=True,
    envvar='ARTEMIS_AWS_GUEST_SECURITY_GROUP_NAME_TEMPLATE',
    cast_from_str=str,
    default='artemis-guest-{{ GUESTNAME }}',
)

KNOB_REMOVE_SECURITY_GROUP_DELAY: Knob[int] = Knob(
    'aws.remove-security-group.delay',
    """
    A delay, in seconds, between scheduling the guest security group clean up
    task in aws and actual attempt to clean up the resource.
    """,
    has_db=False,
    envvar='ARTEMIS_AWS_REMOVE_SECURITY_GROUP_DELAY',
    cast_from_str=int,
    default=150,
)


class FailedSpotRequest(Failure):
    def __init__(self, message: str, spot_instance_id: str, **kwargs: Any) -> None:
        super().__init__(message, **kwargs)
        self.spot_instance_id = spot_instance_id


@dataclasses.dataclass(frozen=True)
class AWSPoolData(PoolData):
    instance_id: Optional[str] = None
    spot_instance_id: Optional[str] = None
    security_group: Optional[str] = None
    flavor_name: Optional[str] = None


@dataclasses.dataclass(repr=False)
class AWSPoolImageInfo(PoolImageInfo):
    #: Carries ``PlatformDetails`` field as provided by AWS image description.
    platform_details: str

    #: Carries ``BlockDeviceMappings`` field as provided by AWS image description.
    block_device_mappings: APIBlockDeviceMappingsType

    #: Carries `EnaSupport` field as provided by AWS image description.
    ena_support: bool

    #: Carries original `BootMode` image field.
    boot_mode: Optional[str]

    def serialize_scrubbed(self) -> dict[str, Any]:
        serialized = super().serialize_scrubbed()

        for bd_mapping in serialized['block_device_mappings']:
            if 'Ebs' in bd_mapping and 'SnapshotId' in bd_mapping['Ebs']:
                del bd_mapping['Ebs']['SnapshotId']

        return serialized


@dataclasses.dataclass(repr=False)
class AWSFlavor(Flavor):
    # TODO: when Flavor gains `network` object, move this there.
    ena_support: Literal['required', 'supported', 'unsupported'] = 'unsupported'

    #: Whether "nested virtualization" feature is supported or not.
    #:
    #: .. note::
    #:
    #:    Be aware that flavors may still support virtualization even when this flag is false. The flag tracks support
    #:    of particular AWS EC2 feature, and e.g. baremetal flavors may still allow virtualization in general.
    nested_virtualization_support: bool = False


@dataclasses.dataclass
class AWSPoolResourcesIDs(PoolResourcesIDs):
    instance_id: Optional[str] = None
    spot_instance_id: Optional[str] = None
    security_group: Optional[str] = None


@dataclasses.dataclass
class AWSInstance(Instance):
    """
    Represents an AWS backend instance.

    A single resource covers both on-demand instances and spot instances: for a spot instance,
    ``spot_instance_id`` is set, and ``id`` may be empty until the spot request gets fulfilled.
    """

    #: EC2 instance state (``pending``, ``running``, ``terminated``, ...) or spot request state.
    status: str
    spot_instance_id: Optional[str] = None
    #: Per-guest security group id, if one was created for this instance.
    security_group: Optional[str] = None
    #: Ids of the security groups actually attached to the instance (as reported by AWS). Used to detect drift when
    #: deciding whether the instance may be reused. Empty for a spot request not yet backed by an instance.
    attached_security_groups: list[str] = dataclasses.field(default_factory=list)
    flavor_name: Optional[str] = None

    def __post_init__(self) -> None:
        self.status = self.status.lower()

    @property
    def is_spot(self) -> bool:
        return self.spot_instance_id is not None

    @override
    @functools.cached_property
    def is_ready(self) -> bool:
        # A spot request is never "ready" on its own - once fulfilled it transitions to its instance in
        # :py:meth:`update_guest`. An on-demand instance is ready in the ``running`` state.
        return not self.is_spot and self.status == 'running'

    @override
    @functools.cached_property
    def is_error(self) -> bool:
        # Match the states the update code treats as a terminal error: for a spot request
        # (:py:meth:`_do_update_spot_instance`) ``cancelled``/``failed``/``closed``/``disabled``, for an on-demand
        # instance (:py:meth:`_do_update_instance`) ``terminated``/``shutting-down``.
        if self.is_spot:
            return self.status in (
                'cancelled',
                'failed',
                'closed',
                'disabled',
            )

        return self.status in (
            'terminated',
            'shutting-down',
        )

    @override
    @functools.cached_property
    def is_pending(self) -> bool:
        # States the update code keeps waiting on: for a spot request ``open``/``active`` (an ``active`` spot request
        # is fulfilled but still transitions to its instance in :py:meth:`update_guest`), for an on-demand instance
        # ``pending``.
        if self.is_spot:
            return self.status in (
                'open',
                'active',
            )

        return self.status == 'pending'

    @override
    def to_pool_resource_ids(self) -> AWSPoolResourcesIDs:
        return AWSPoolResourcesIDs(
            instance_id=self.id or None,
            spot_instance_id=self.spot_instance_id,
            security_group=self.security_group,
        )


@dataclasses.dataclass
class SecurityGroup(Resource):
    """
    Represents a per-guest security group.
    """

    id: str
    #: Security groups defined in the pool config are shared and must not be cleaned up on guest cancellation.
    is_shared: bool = False

    @override
    def to_pool_resource_ids(self) -> AWSPoolResourcesIDs:
        if self.is_shared:
            return AWSPoolResourcesIDs()

        return AWSPoolResourcesIDs(security_group=self.id)


@dataclasses.dataclass
class InstanceCreationRequest(ResourceCreationRequest):
    image: AWSPoolImageInfo
    flavor: AWSFlavor
    tags: Tags
    use_spot: bool
    #: All security group ids to attach to the instance (per-guest one first, if any, plus pool groups).
    security_group_ids: list[str]
    #: Id of the per-guest security group to clean up on cancellation, or ``None`` when only shared pool
    #: groups are used.
    guest_security_group: Optional[str] = None


@dataclasses.dataclass
class InstanceCreationOutcome(ResourceCreationOutcome[AWSInstance]):
    image: AWSPoolImageInfo
    flavor: AWSFlavor


@dataclasses.dataclass
class SecurityGroupCreationRequest(ResourceCreationRequest):
    vpc_id: str
    tags: Tags
    #: Full set of rules the per-guest security group is expected to carry (guest custom rules merged with any
    #: pool ``security-group-rules``). Used to decide whether an existing group may be reused.
    rules: SecurityGroupRules


@dataclasses.dataclass
class SecurityGroupCreationOutcome(ResourceCreationOutcome[SecurityGroup]):
    pass


def _base64_encode(data: str) -> str:
    """
    Encode a given string into Base64.

    Since standard library's :py:mod:`base64` works with bytes, we need to encode and decode
    the given string properly, therefore a helper to save us from errors by repetition.
    """

    return base64.b64encode(data.encode('utf-8')).decode('utf-8')


def is_old_enough(timestamp: str, threshold: int) -> bool:
    parsed_timestamp = AWSDriver.timestamp_to_datetime(timestamp)
    if not is_successful(parsed_timestamp):
        return False

    diff = datetime.datetime.utcnow() - parsed_timestamp.unwrap()

    return diff.total_seconds() >= threshold


class BlockDeviceMappings(SerializableContainer, MutableSequence[APIBlockDeviceMappingType]):
    """
    This wrapper over AWS EC2 API block device mappings. Its main purpose is to
    host helper methods we use for modifications of mappings.
    """

    def __init__(self, mappings: Optional[list[APIBlockDeviceMappingType]] = None) -> None:
        super().__init__()

        self.data = mappings[:] if mappings else []

    # Abstract methods we need to define to keep types happy, since MutableSequence leaves them to us.
    def __delitem__(self, index: int) -> None:  # type: ignore[override]  # does not match supertype, but it's correct
        del self.data[index]

    def __getitem__(  # type: ignore[override]  # does not match supertype, but it's correct
        self, index: int
    ) -> APIBlockDeviceMappingType:
        return self.data[index]

    def __len__(self) -> int:
        return len(self.data)

    def __setitem__(  # type: ignore[override]  # does not match supertype, but it's correct
        self, index: int, value: APIBlockDeviceMappingType
    ) -> None:
        self.data[index] = value

    def insert(self, index: int, value: APIBlockDeviceMappingType) -> None:
        self[index] = value

    # Override serialization - we're fine with quite a trivial approach.
    def serialize(self) -> dict[str, Any]:
        return cast(dict[str, Any], self.data)

    @classmethod
    def unserialize(cls, serialized: dict[str, Any]) -> 'BlockDeviceMappings':
        cast_serialized = cast(APIBlockDeviceMappingsType, serialized)

        return BlockDeviceMappings(cast_serialized)

    @staticmethod
    def mapping_size(mapping: APIBlockDeviceMappingType) -> Optional[SizeType]:
        size = mapping.get('Ebs', {}).get('VolumeSize', None)

        if size is None:
            return None

        return UNITS.Quantity(size, UNITS.gibibytes)

    # These two methods would deserve their own class, representing a single block device mapping, but, because
    # such mapping isn't plain str/str dictionary, we would have to write so many checks and types to deal with
    # the variants. It's more readable to have them here, namespaced, rather than top-level functions.
    @staticmethod
    def create_mapping(
        device_name: str,
        *,
        # common volume properties
        delete_on_termination: Optional[bool] = None,
        encrypted: Optional[bool] = None,
        size: Optional[SizeType] = None,
        volume_type: Optional[EBSVolumeTypeType] = None,
    ) -> Result[APIBlockDeviceMappingType, Failure]:
        """
        Create block device mapping.

        All parameters except ``device_name`` are optional, and when not specified, their value in the device mapping
        will remain unset.

        :param delete_on_termination: whether or not the volume should be removed automatically with the instance.
            If left unset, the setting would not be set for the new mapping.
        :param encrypted: whether or not the volume should be encrypted.
            If left unset, the setting would not be set for the new mapping.
        :param size: desired size of the volume.
            If left unset, the setting would not be set for the new mapping.
        :param volume_type: desired volume type.
            If left unset, the setting would not be set for the new mapping.
        :returns: newly created mapping.
        """

        mapping: APIBlockDeviceMappingType = {'DeviceName': device_name, 'Ebs': {}}

        return BlockDeviceMappings.update_mapping(
            mapping,
            delete_on_termination=delete_on_termination,
            encrypted=encrypted,
            size=size,
            volume_type=volume_type,
        )

    @staticmethod
    def update_mapping(
        mapping: APIBlockDeviceMappingType,
        *,
        device_name: Optional[str] = None,
        # common volume properties
        delete_on_termination: Optional[bool] = None,
        encrypted: Optional[bool] = None,
        size: Optional[SizeType] = None,
        volume_type: Optional[EBSVolumeTypeType] = None,
    ) -> Result[APIBlockDeviceMappingType, Failure]:
        """
        Update given block device mapping.

        All parameters are optional, and when not specified, the value currently set in the block device mapping
        will remain unchanged.

        :param delete_on_termination: whether or not the volume should be removed automatically with the instance.
            If left unset, the existing setting would not be modified.
        :param encrypted: whether or not the volume should be encrypted.
            If left unset, the existing setting would not be modified.
        :param size: desired size of the volume.
            If left unset, the existing setting would not be modified.
        :param volume_type: desired volume type.
            If left unset, the existing setting would not be modified.
        :returns: updated mapping.
        """

        if device_name is not None:
            mapping['DeviceName'] = device_name

        if delete_on_termination is not None:
            mapping['Ebs']['DeleteOnTermination'] = delete_on_termination

        if encrypted is not None:
            mapping['Ebs']['Encrypted'] = encrypted

        if size is not None:
            mapping['Ebs']['VolumeSize'] = int(size.to('GiB').magnitude)

        if volume_type is not None:
            mapping['Ebs']['VolumeType'] = volume_type

        return Ok(mapping)

    def _get_mapping(self, index: int) -> Optional[APIBlockDeviceMappingType]:
        """
        Return block device mapping with a given index if it exists.

        :returns: block device mapping on the given index in the list of block device mappings,
            or ``None`` if the position is undefined.
        """

        try:
            return self.data[index]

        except IndexError:
            return None

    def find_free_device_name(self) -> Result[str, Failure]:
        """
        Find a first free device name, a name not used by any mapping so far.
        """

        used_names = [mapping['DeviceName'] for mapping in self.data if 'DeviceName' in mapping]

        for name in EBS_DEVICE_NAMES:
            if name in used_names:
                continue

            return Ok(name)

        return Error(Failure('cannot find any free EBS device name'))

    def enlarge(
        self,
        count: int,
        *,
        # common volume properties
        delete_on_termination: Optional[bool] = None,
        encrypted: Optional[bool] = None,
        size: Optional[SizeType] = None,
        volume_type: Optional[EBSVolumeTypeType] = None,
    ) -> Result[None, Failure]:
        """
        Make sure mappings contain at least ``count`` items.

        :param delete_on_termination: whether or not the volume should be removed automatically with the instance.
            If left unset, the setting would not be set for the new mappings.
        :param encrypted: whether or not the volume should be encrypted.
            If left unset, the setting would not be set for the new mappings.
        :param size: desired size of the volume.
            If left unset, the setting would not be set for the new mappings.
        :param volume_type: desired volume type.
            If left unset, the setting would not be set for the new mappings.
        """

        current_count = len(self)

        if current_count >= count:
            return Ok(None)

        for _ in range(count - current_count):
            r_name = self.find_free_device_name()

            if r_name.is_error:
                return Error(r_name.unwrap_error())

            r_append = self.append_mapping(
                r_name.unwrap(),
                delete_on_termination=delete_on_termination,
                encrypted=encrypted,
                size=size,
                volume_type=volume_type,
            )

            if r_append.is_error:
                return Error(r_append.unwrap_error())

        return Ok(None)

    def append_mapping(
        self,
        device_name: str,
        *,
        # common volume properties
        delete_on_termination: Optional[bool] = None,
        encrypted: Optional[bool] = None,
        size: Optional[SizeType] = None,
        volume_type: Optional[EBSVolumeTypeType] = None,
    ) -> Result[APIBlockDeviceMappingType, Failure]:
        """
        Append new block device mapping.

        All parameters except ``device_name`` are optional, and when not specified, their value in the device mapping
        will remain unset.

        :param delete_on_termination: whether or not the volume should be removed automatically with the instance.
            If left unset, the setting would not be set for the new mapping.
        :param encrypted: whether or not the volume should be encrypted.
            If left unset, the setting would not be set for the new mapping.
        :param size: desired size of the volume.
            If left unset, the setting would not be set for the new mapping.
        :param volume_type: desired volume type.
            If left unset, the setting would not be set for the new mapping.
        :returns: newly created mapping.
        """

        r_create = BlockDeviceMappings.create_mapping(
            device_name,
            delete_on_termination=delete_on_termination,
            encrypted=encrypted,
            size=size,
            volume_type=volume_type,
        )

        if r_create.is_ok:
            self.data.append(r_create.unwrap())

        return r_create

    def update_root_volume(
        self,
        *,
        # common volume properties
        delete_on_termination: Optional[bool] = None,
        encrypted: Optional[bool] = None,
        size: Optional[SizeType] = None,
        volume_type: Optional[EBSVolumeTypeType] = None,
    ) -> Result[APIBlockDeviceMappingType, Failure]:
        """
        :param delete_on_termination: whether or not the volume should be removed automatically with the instance.
            If left unset, the existing setting would not be modified.
        :param encrypted: whether or not the volume should be encrypted.
            If left unset, the existing setting would not be modified.
        :param size: desired size of the volume.
            If left unset, the existing setting would not be modified.
        :param volume_type: desired volume type.
            If left unset, the existing setting would not be modified.
        """

        mapping = self._get_mapping(0)

        if mapping is None:
            return Error(
                Failure(
                    'block device mapping does not exist', block_device_mappings=self.data, block_device_mapping_index=0
                )
            )

        return self.update_mapping(
            mapping,
            delete_on_termination=delete_on_termination,
            encrypted=encrypted,
            size=size,
            volume_type=volume_type,
        )


def _honor_constraint_disk(
    logger: ContextAdapter,
    constraint: Constraint,
    mappings: BlockDeviceMappings,
    guest_request: GuestRequest,
    image: AWSPoolImageInfo,
    flavor: Flavor,
) -> Result[bool, Failure]:
    logger.debug(f'honor-constraint-disk: {constraint}')

    _, index, child_property_name, _ = constraint.expand_name()

    if child_property_name == 'size':
        log_dict_yaml(logger.debug, '  mappings before', mappings.serialize())

        assert index is not None

        r_enlarge = mappings.enlarge(
            index + 1,
            delete_on_termination=DEFAULT_VOLUME_DELETE_ON_TERMINATION,
            encrypted=DEFAULT_VOLUME_ENCRYPTED,
            volume_type=DEFAULT_VOLUME_TYPE,
        )

        if r_enlarge.is_error:
            return Error(r_enlarge.unwrap_error())

        mapping = mappings[index]

        current_size = mappings.mapping_size(mapping)
        desired_size = cast(SizeType, constraint.value)

        def _check_and_set(op: Callable[[float, float], bool], actual_desired_size: SizeType) -> Result[bool, Failure]:
            # Either the current size is undefined, or it does not pass the test. In such cases, force the desired size.
            if current_size is None or not op(current_size.to('GiB').magnitude, desired_size.to('GiB').magnitude):
                r_update = mappings.update_mapping(mapping, size=actual_desired_size)

                if r_update.is_error:
                    return Error(r_update.unwrap_error())

            # At this point, the size has been either already fine, or it's forced to be.
            return Ok(True)

        if constraint.operator is Operator.EQ:
            r_update = _check_and_set(operator.eq, desired_size)

        elif constraint.operator is Operator.GTE:
            r_update = _check_and_set(operator.ge, desired_size)

        elif constraint.operator is Operator.LTE:
            r_update = _check_and_set(operator.le, desired_size)

        elif constraint.operator is Operator.GT:
            r_update = _check_and_set(
                operator.gt, UNITS.Quantity(desired_size.to('GiB').magnitude + 1, UNITS.gibibytes)
            )

        elif constraint.operator is Operator.LT:
            r_update = _check_and_set(
                operator.lt, UNITS.Quantity(desired_size.to('GiB').magnitude - 1, UNITS.gibibytes)
            )

        else:
            return Error(Failure('cannot honor disk.size constraint', constraint=repr(constraint)))

        if r_update.is_error:
            Error(
                Failure.from_failure(
                    'cannot honor disk.size constraint', r_update.unwrap_error(), constraint=repr(constraint)
                )
            )

        log_dict_yaml(logger.debug, '  mappings after', mappings.serialize())

        return Ok(True)

    return Ok(False)


def _get_constraint_spans(
    logger: ContextAdapter, guest_request: GuestRequest, flavor: Flavor
) -> Result[list[list[Constraint]], Failure]:
    if not guest_request.environment.has_hw_constraints:
        return Ok([])

    r_constraints = guest_request.environment.get_hw_constraints()

    if r_constraints.is_error:
        return Error(r_constraints.unwrap_error())

    constraints = r_constraints.unwrap()

    logger.debug(f'constraints: {constraints}')

    assert constraints is not None

    r_pruned_constraints = constraints.prune_on_flavor(logger, flavor)

    if r_pruned_constraints.is_error:
        return Error(r_pruned_constraints.unwrap_error())

    pruned_constraints = r_pruned_constraints.unwrap()

    logger.debug(f'pruned constraints: {pruned_constraints}')

    if pruned_constraints is None:
        return Ok([])

    spans = list(pruned_constraints.spans(logger))

    for i, span in enumerate(spans):
        log_dict_yaml(logger.debug, f'span #{i}', [str(constraint) for constraint in span])

    return Ok(spans)


def _get_constraint_span(
    logger: ContextAdapter, guest_request: GuestRequest, flavor: Flavor
) -> Result[list[Constraint], Failure]:
    r_spans = _get_constraint_spans(logger, guest_request, flavor)

    if r_spans.is_error:
        return Error(r_spans.unwrap_error())

    spans = r_spans.unwrap()

    if not spans:
        return Ok([])

    # TODO: this could be a nice algorithm, picking the best span instead of the first one.
    span = spans[0]

    log_dict_yaml(logger.debug, 'selected span', [str(constraint) for constraint in span])

    return Ok(span)


def setup_extra_volumes(
    logger: ContextAdapter,
    mappings: BlockDeviceMappings,
    guest_request: GuestRequest,
    image: AWSPoolImageInfo,
    flavor: Flavor,
) -> Result[BlockDeviceMappings, Failure]:
    """
    Setup additional volumes, if required by HW constraints.

    :param logger: logger to use for logging.
    :param mappings: mappings to update.
    :param guest_request: a request the mappings belong to.
    :param image: an image that would be used to spin up the provisioned instance.
    :param flavor: a flavor that would serve as a basis for the provisioned instance.
    """

    r_span = _get_constraint_span(logger, guest_request, flavor)

    if r_span.is_error:
        return Error(r_span.unwrap_error())

    span = r_span.unwrap()

    if not span:
        return Ok(mappings)

    for constraint in span:
        logger.debug(f'  {constraint}')

        property_name, _, _, _ = (constraint.original_constraint or constraint).expand_name()

        if property_name != 'disk':
            logger.debug('    ignored')
            continue

        r_consumed = _honor_constraint_disk(
            logger, constraint.original_constraint or constraint, mappings, guest_request, image, flavor
        )

        if r_consumed.is_error:
            return Error(r_consumed.unwrap_error())

        if r_consumed.unwrap() is True:
            continue

        return Error(Failure('cannot honor disk constraint', constraint=repr(constraint)))

    return Ok(mappings)


def setup_root_volume(
    logger: ContextAdapter,
    mappings: BlockDeviceMappings,
    guest_request: GuestRequest,
    image: AWSPoolImageInfo,
    flavor: Flavor,
    default_root_disk_size: Optional[SizeType] = None,
    *,
    # common volume properties
    delete_on_termination: Optional[bool] = None,
    encrypted: Optional[bool] = None,
    size: Optional[SizeType] = None,
    volume_type: Optional[EBSVolumeTypeType] = None,
) -> Result[BlockDeviceMappings, Failure]:
    """
    Setup a root disk of given set of mappings.

    :param logger: logger to use for logging.
    :param mappings: mappings to update.
    :param guest_request: a request the mappings belong to.
    :param image: an image that would be used to spin up the provisioned instance.
    :param flavor: a flavor that would serve as a basis for the provisioned instance.
    :param default_root_disk_size: a default root disk size, if known. It would be used unless there's a better
        value.
    :param delete_on_termination: whether or not the volume should be removed automatically with the instance.
        If left unset, the existing setting would not be modified.
    :param encrypted: whether or not the volume should be encrypted.
        If left unset, the existing setting would not be modified.
    :param size: desired size of the volume.
        If left unset, the existing setting would not be modified.
    :param volume_type: desired volume type.
        If left unset, the existing setting would not be modified.
    """

    if size is None:
        if flavor.disk and flavor.disk[0].size is not None:
            size = flavor.disk[0].size

        elif default_root_disk_size is not None:
            size = default_root_disk_size

    r_bdms = mappings.update_root_volume(
        delete_on_termination=delete_on_termination, encrypted=encrypted, size=size, volume_type=volume_type
    )

    if r_bdms.is_error:
        return Error(r_bdms.unwrap_error())

    return Ok(mappings)


def create_block_device_mappings(
    logger: ContextAdapter,
    guest_request: GuestRequest,
    image: AWSPoolImageInfo,
    flavor: Flavor,
    default_root_disk_size: Optional[SizeType] = None,
) -> Result[BlockDeviceMappings, Failure]:
    """
    Prepare block device mapping according to match requested environment, image and flavor.

    .. note::

        If the flavor does not specify a desired disk space, then fall back to ``default-root-disk-size``
        configuration option. This will serve us until all flavors get their disk space.

    :param image: image that will be used to create the instance. It serves as a source of block device
        mapping data.
    :param flavor: flavor providing the disk space information.
    """

    mappings = BlockDeviceMappings(image.block_device_mappings)

    r_mappings = setup_root_volume(
        logger, mappings, guest_request, image, flavor, default_root_disk_size=default_root_disk_size
    )

    if r_mappings.is_error:
        return r_mappings

    mappings = r_mappings.unwrap()

    r_mappings = setup_extra_volumes(
        logger,
        mappings,
        guest_request,
        image,
        flavor,
    )

    if r_mappings.is_error:
        return r_mappings

    return Ok(r_mappings.unwrap())


class NetworkInterfaces(SerializableContainer, MutableSequence[APINetworkInterfaceType]):
    """
    This wrapper over AWS EC2 API network interfaces. Its main purpose is to
    host helper methods we use for modifications of network interface list.
    """

    def __init__(self, interfaces: Optional[list[APINetworkInterfaceType]] = None) -> None:
        super().__init__()

        self.data = interfaces[:] if interfaces else []

    # Abstract methods we need to define to keep types happy, since MutableSequence leaves them to us.
    def __delitem__(self, index: int) -> None:  # type: ignore[override]  # does not match supertype, but it's correct
        del self.data[index]

    def __getitem__(  # type: ignore[override]  # does not match supertype, but it's correct
        self, index: int
    ) -> APINetworkInterfaceType:
        return self.data[index]

    def __len__(self) -> int:
        return len(self.data)

    def __setitem__(  # type: ignore[override]  # does not match supertype, but it's correct
        self, index: int, value: APINetworkInterfaceType
    ) -> None:
        self.data[index] = value

    def insert(self, index: int, value: APINetworkInterfaceType) -> None:
        self[index] = value

    # Override serialization - we're fine with quite a trivial approach.
    def serialize(self) -> dict[str, Any]:
        return cast(dict[str, Any], self.data)

    @classmethod
    def unserialize(cls, serialized: dict[str, Any]) -> 'NetworkInterfaces':
        cast_serialized = cast(APINetworkInterfacesType, serialized)

        return NetworkInterfaces(cast_serialized)

    # These two methods would deserve their own class, representing a single block device mapping, but, because
    # such mapping isn't plain str/str dictionary, we would have to write so many checks and types to deal with
    # the variants. It's more readable to have them here, namespaced, rather than top-level functions.
    @staticmethod
    def create_nic(
        device_index: int,
        subnet_id: str,
        security_groups: list[str],
        *,
        delete_on_termination: bool = True,
        associate_public_ip_address: bool = False,
    ) -> Result[APINetworkInterfaceType, Failure]:
        nic: APINetworkInterfaceType = {
            'DeviceIndex': device_index,
            'SubnetId': subnet_id,
            'DeleteOnTermination': delete_on_termination,
            'Groups': security_groups,
            'AssociatePublicIpAddress': associate_public_ip_address,
        }

        return Ok(nic)

    @staticmethod
    def update_nic(
        nic: APINetworkInterfaceType,
        *,
        device_index: Optional[int] = None,
        subnet_id: Optional[str] = None,
        security_groups: Optional[list[str]] = None,
        delete_on_termination: Optional[bool] = None,
        associate_public_ip_address: Optional[bool] = None,
    ) -> Result[APINetworkInterfaceType, Failure]:
        if device_index is not None:
            nic['DeviceIndex'] = device_index

        if subnet_id is not None:
            nic['SubnetId'] = subnet_id

        if delete_on_termination is not None:
            nic['DeleteOnTermination'] = delete_on_termination

        if security_groups is not None:
            nic['Groups'] = security_groups

        if associate_public_ip_address is not None:
            nic['AssociatePublicIpAddress'] = associate_public_ip_address

        return Ok(nic)

    def _get_nic(self, index: int) -> Optional[APINetworkInterfaceType]:
        try:
            return self.data[index]

        except IndexError:
            return None

    def find_free_device_index(self) -> int:
        indices = list(range(len(self.data) + 1))

        for nic in self.data:
            if nic['DeviceIndex'] in indices:
                indices.remove(nic['DeviceIndex'])

        return indices[0]

    def enlarge(
        self,
        count: int,
        subnet_id: str,
        security_groups: list[str],
        *,
        delete_on_termination: bool = True,
        associate_public_ip_address: bool = False,
    ) -> Result[None, Failure]:
        current_count = len(self)

        for _ in range(count - current_count):
            device_index = self.find_free_device_index()

            r_append = self.append_nic(
                device_index,
                subnet_id,
                security_groups,
                delete_on_termination=delete_on_termination,
                associate_public_ip_address=associate_public_ip_address,
            )

            if r_append.is_error:
                return Error(r_append.unwrap_error())

        return Ok(None)

    def append_nic(
        self,
        device_index: int,
        subnet_id: str,
        security_groups: list[str],
        *,
        delete_on_termination: bool = True,
        associate_public_ip_address: bool = False,
    ) -> Result[APINetworkInterfaceType, Failure]:
        r_create = NetworkInterfaces.create_nic(
            device_index,
            subnet_id,
            security_groups,
            delete_on_termination=delete_on_termination,
            associate_public_ip_address=associate_public_ip_address,
        )

        if r_create.is_ok:
            self.data.append(r_create.unwrap())

        return r_create


def _honor_constraint_network(
    logger: ContextAdapter,
    pool: 'AWSDriver',
    constraint: Constraint,
    nics: NetworkInterfaces,
    guest_request: GuestRequest,
    image: AWSPoolImageInfo,
    flavor: Flavor,
    security_groups: list[str],
) -> Result[bool, Failure]:
    _, index, child_property_name, _ = constraint.expand_name()

    if child_property_name == 'type':
        assert index is not None

        r_enlarge = nics.enlarge(
            index + 1,
            pool.pool_config['subnet-id'],
            security_groups,
            delete_on_termination=True,
            associate_public_ip_address=pool.use_public_ip,
        )

        if r_enlarge.is_error:
            return Error(r_enlarge.unwrap_error())

        return Ok(True)

    return Ok(False)


def setup_extra_network_interfaces(
    logger: ContextAdapter,
    pool: 'AWSDriver',
    nics: NetworkInterfaces,
    guest_request: GuestRequest,
    image: AWSPoolImageInfo,
    flavor: Flavor,
    security_groups: list[str],
) -> Result[NetworkInterfaces, Failure]:
    r_spans = _get_constraint_spans(logger, guest_request, flavor)

    if r_spans.is_error:
        return Error(r_spans.unwrap_error())

    spans = r_spans.unwrap()

    if not spans:
        return Ok(nics)

    # TODO: this could be a nice algorithm, picking the best span instead of the first one.
    span = spans[0]

    log_dict_yaml(logger.debug, 'selected span', [str(constraint) for constraint in span])

    for constraint in span:
        logger.debug(f'  {constraint}')

        property_name, _, _, _ = (constraint.original_constraint or constraint).expand_name()

        if property_name != 'network':
            logger.debug('    ignored')
            continue

        r_consumed = _honor_constraint_network(
            logger,
            pool,
            constraint.original_constraint or constraint,
            nics,
            guest_request,
            image,
            flavor,
            security_groups,
        )

        if r_consumed.is_error:
            return Error(r_consumed.unwrap_error())

        if r_consumed.unwrap() is True:
            continue

        return Error(Failure('cannot honor network constraint', constraint=repr(constraint)))

    return Ok(nics)


def create_network_interfaces(
    logger: ContextAdapter,
    pool: 'AWSDriver',
    guest_request: GuestRequest,
    image: AWSPoolImageInfo,
    flavor: AWSFlavor,
    security_groups: list[str],
) -> Result[NetworkInterfaces, Failure]:
    nics = NetworkInterfaces()

    nics.append_nic(
        0,
        pool.pool_config['subnet-id'],
        security_groups,
        delete_on_termination=True,
        associate_public_ip_address=pool.use_public_ip,
    )

    r_nics = setup_extra_network_interfaces(logger, pool, nics, guest_request, image, flavor, security_groups)

    if r_nics.is_error:
        return r_nics

    return Ok(r_nics.unwrap())


_sanitize_tags = TagsSanitizer(
    key_sanitizer=StringSanitizer(
        allowed_charset=TAG_KEY_ALLOWED_CHARACTERS,
        max_length=TAG_KEY_MAX_LENGTH,
        chars_mapping=TAG_FORBIDDEN_CHARS_MAPPING,
    ),
    value_sanitizer=StringSanitizer(
        allowed_charset=TAG_VALUE_ALLOWED_CHARACTERS,
        max_length=TAG_VALUE_MAX_LENGTH,
        chars_mapping=TAG_FORBIDDEN_CHARS_MAPPING,
    ),
)


def _serialize_tags(tags: Tags) -> list[str]:
    """
    Serialize tags to make them acceptable for AWS CLI.

    AWS accepts tags in form of key/value lists, with field explicitly named:

    .. code-block:: python

       Key=foo,Value="bar" Key=baz,Value=""

    Values are always double-quoted, otherwise characters like ``,``, ``[`` or ``{`` would break the shorthand syntax.

    See https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html#create-tag-examples for more details.
    """

    return [f'Key={name},Value="{value}"' for name, value in _sanitize_tags(tags)]


def _tags_to_tag_specifications(tags: Tags, *resource_types: str) -> list[str]:
    """
    Serialize tags to make them acceptable for ``--tag-specifications`` CLI option.

    AWS accepts tags in form of a resource type plus a key/value list, with field explicitly named.

    .. code-block:: python

       ResourceType=foo,Tags=[{Key=foo,Value="bar"},...]

    See https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html#tag-on-create-examples for more details.
    """

    serialized_tags = ','.join([f'{{{tag}}}' for tag in _serialize_tags(tags)])

    return [f'ResourceType={resource_type},Tags=[{serialized_tags}]' for resource_type in resource_types]


def _aws_arch_to_arch(arch: str) -> str:
    """
    Convert processors architecture as known to AWS EC2 API to architecture as tracked by Artemis.

    There is at least one difference, AWS' ``arm64`` is usually called ``aarch64`` by other drivers
    supported by Artemis. This function serves as a small compatibility layer.

    :param str: architecture as known to AWS EC2. Usually retrieved from ``ProcessorInfo`` structure
        as described at https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ProcessorInfo.html.
    :returns: architecture name, or ``None`` when architecture is unsupported or unknown.
    """

    if arch == 'x86_64':
        return 'x86_64'

    if arch == 'arm64':
        return 'aarch64'

    return arch


def _aws_boot_mode_to_boot_method(boot_mode: str) -> FlavorBootMethodType:
    """
    Convert image/instance type boot mode as known to AWS EC2 API to boot method as tracked by Artemis.

    There is at least one difference, AWS' ``legacy-bios`` is usually called just ``bios`` by other
    drivers supported by Artemis. This function serves as a small compatibility layer.

    :param str: boot method as known to AWS EC2.
    :returns: boot method as known to Artemis.
    """

    if boot_mode == 'legacy-bios':
        return 'bios'

    if boot_mode == 'uefi':
        return 'uefi'

    if boot_mode == 'uefi-preferred':
        return 'uefi-preferred'

    return cast(FlavorBootMethodType, boot_mode)


def _aws_ami_boot_mode_to_boot_method(aws_boot_mode: str, arch: str) -> list[FlavorBootMethodType]:
    if aws_boot_mode:
        boot_method = _aws_boot_mode_to_boot_method(aws_boot_mode)

        if boot_method == 'uefi-preferred':
            return ['bios', 'uefi']

        return [boot_method]

    # When boot method is unset, default to `bios` for x86_64 and `uefi` for aarch64.
    # See https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/launch-instance-boot-mode.html
    return ['bios' if arch == 'x86_64' else 'uefi']


# Table at https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/launch-instance-boot-mode.html
# describes the following combinations:
#
# | Image         | OS      | Flavor        | Resulting |
# +---------------+---------+---------------+-----------+
# | UEFI          | UEFI    | UEFI          | UEFI      |
# | BIOS          | BIOS    | BIOS          | BIOS      |
# | BIOS, UEFI    | UEFI    | UEFI          | UEFI      |
# | BIOS, UEFI    | UEFI    | BIOS, UEFI    | UEFI      |
# | BIOS, UEFI    | BIOS    | BIOS          | BIOS      |
# | BIOS, UEFI    | BIOS    | BIOS, UEFI    | BIOS      |
#
# Let's assume that OS is not important as it always supports both BIOS and UEFI modes. A table without
# the OS column would look like this:
#
# | Image         | OS      | Flavor        | Resulting |
# +---------------+---------+---------------+-----------+
# | UEFI          |         | UEFI          | UEFI      |
# | UEFI          |         | BIOS          | ....      |
# | UEFI          |         | BIOS, UEFI    | UEFI      |
# | BIOS          |         | BIOS          | BIOS      |
# | BIOS          |         | UEFI          | ....      |
# | BIOS          |         | BIOS, UEFI    | BIOS      |
# | BIOS, UEFI    |         | UEFI          | UEFI      |
# | BIOS, UEFI    |         | BIOS, UEFI    | UEFI      |
# | BIOS, UEFI    |         | BIOS          | BIOS      |
# | BIOS, UEFI    |         | BIOS, UEFI    | UEFI      |
#
# Notice:
#
# * The change in the last row, it becomes equivalent to the third row as OS supports both UEFI and BIOS, and it is not
#   told to prefer any of the options.
# * Several new rows. The original table does not define these combinations, they are obviously incompatible, but we can
#   encounter such combinations, and we need to define their outcome.
#
# The table with constraint & expected outcome:
#
# | Image         | OS      | Flavor        | Resulting | Requested | Allowed |
# +---------------+---------+---------------+-----------+-----------+---------+
#
# | UEFI          |         | UEFI          | UEFI      | + BIOS    | No
# | UEFI          |         | BIOS          | ....      | + BIOS    | No
# | UEFI          |         | BIOS, UEFI    | UEFI      | + BIOS    | No
# | BIOS          |         | BIOS          | BIOS      | + BIOS    | Yes
# | BIOS          |         | UEFI          | ....      | + BIOS    | No
# | BIOS          |         | BIOS, UEFI    | BIOS      | + BIOS    | Yes
# | BIOS, UEFI    |         | UEFI          | UEFI      | + BIOS    | No
# | BIOS, UEFI    |         | BIOS, UEFI    | UEFI      | + BIOS    | No
# | BIOS, UEFI    |         | BIOS          | BIOS      | + BIOS    | Yes
#
# | UEFI          |         | UEFI          | UEFI      | - BIOS    | Yes
# | UEFI          |         | BIOS          | ....      | - BIOS    | No
# | UEFI          |         | BIOS, UEFI    | UEFI      | - BIOS    | Yes
# | BIOS          |         | BIOS          | BIOS      | - BIOS    | No
# | BIOS          |         | UEFI          | ....      | - BIOS    | No
# | BIOS          |         | BIOS, UEFI    | BIOS      | - BIOS    | No
# | BIOS, UEFI    |         | UEFI          | UEFI      | - BIOS    | Yes
# | BIOS, UEFI    |         | BIOS, UEFI    | UEFI      | - BIOS    | Yes
# | BIOS, UEFI    |         | BIOS          | BIOS      | - BIOS    | No
#
# | UEFI          |         | UEFI          | UEFI      | + UEFI    | Yes
# | UEFI          |         | BIOS          | ....      | + UEFI    | No
# | UEFI          |         | BIOS, UEFI    | UEFI      | + UEFI    | Yes
# | BIOS          |         | BIOS          | BIOS      | + UEFI    | No
# | BIOS          |         | UEFI          | ....      | + UEFI    | No
# | BIOS          |         | BIOS, UEFI    | BIOS      | + UEFI    | No
# | BIOS, UEFI    |         | UEFI          | UEFI      | + UEFI    | Yes
# | BIOS, UEFI    |         | BIOS, UEFI    | UEFI      | + UEFI    | Yes
# | BIOS, UEFI    |         | BIOS          | BIOS      | + UEFI    | No
#
# | UEFI          |         | UEFI          | UEFI      | - UEFI    | No
# | UEFI          |         | BIOS          | ....      | - UEFI    | No
# | UEFI          |         | BIOS, UEFI    | UEFI      | - UEFI    | No
# | BIOS          |         | BIOS          | BIOS      | - UEFI    | Yes
# | BIOS          |         | UEFI          | ....      | - UEFI    | No
# | BIOS          |         | BIOS, UEFI    | BIOS      | - UEFI    | Yes
# | BIOS, UEFI    |         | UEFI          | UEFI      | - UEFI    | No
# | BIOS, UEFI    |         | BIOS, UEFI    | UEFI      | - UEFI    | No
# | BIOS, UEFI    |         | BIOS          | BIOS      | - UEFI    | Yes

#: Matrix of supported boot modes: (image boot mode, flavor boot mode, constraint, supported)
_AWS_BOOT_MODE_MATRIX = [
    ('uefi', 'uefi', 'contains bios', False),
    ('uefi', 'bios', 'contains bios', False),
    ('uefi', 'bios, uefi', 'contains bios', False),
    ('bios', 'bios', 'contains bios', True),
    ('bios', 'uefi', 'contains bios', False),
    ('bios', 'bios, uefi', 'contains bios', True),
    ('bios, uefi', 'uefi', 'contains bios', False),
    ('bios, uefi', 'bios, uefi', 'contains bios', False),
    ('bios, uefi', 'bios', 'contains bios', True),
    ('uefi', 'uefi', 'not contains exclusive bios', True),
    ('uefi', 'bios', 'not contains exclusive bios', False),
    ('uefi', 'bios, uefi', 'not contains exclusive bios', True),
    ('bios', 'bios', 'not contains exclusive bios', False),
    ('bios', 'uefi', 'not contains exclusive bios', False),
    ('bios', 'bios, uefi', 'not contains exclusive bios', False),
    ('bios, uefi', 'uefi', 'not contains exclusive bios', True),
    ('bios, uefi', 'bios, uefi', 'not contains exclusive bios', True),
    ('bios, uefi', 'bios', 'not contains exclusive bios', False),
    ('uefi', 'uefi', 'contains uefi', True),
    ('uefi', 'bios', 'contains uefi', False),
    ('uefi', 'bios, uefi', 'contains uefi', True),
    ('bios', 'bios', 'contains uefi', False),
    ('bios', 'uefi', 'contains uefi', False),
    ('bios', 'bios, uefi', 'contains uefi', False),
    ('bios, uefi', 'uefi', 'contains uefi', True),
    ('bios, uefi', 'bios, uefi', 'contains uefi', True),
    ('bios, uefi', 'bios', 'contains uefi', False),
    ('uefi', 'uefi', 'not contains exclusive uefi', False),
    ('uefi', 'bios', 'not contains exclusive uefi', False),
    ('uefi', 'bios, uefi', 'not contains exclusive uefi', False),
    ('bios', 'bios', 'not contains exclusive uefi', True),
    ('bios', 'uefi', 'not contains exclusive uefi', False),
    ('bios', 'bios, uefi', 'not contains exclusive uefi', True),
    ('bios, uefi', 'uefi', 'not contains exclusive uefi', False),
    ('bios, uefi', 'bios, uefi', 'not contains exclusive uefi', False),
    ('bios, uefi', 'bios', 'not contains exclusive uefi', True),
]


@image_flavor_filter
def filter_flavors_console_url_support(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pool: 'AWSDriver',
    guest_request: GuestRequest,
    image: PoolImageInfo,
    flavors: Sequence[AWSFlavor],
) -> FilterReturnType[AWSFlavor]:
    """
    Console/URL logs require ENA support
    """

    if not guest_request.requests_guest_log('console:interactive', GuestLogContentType.URL):
        return Ok(FilterRuling.from_flavors(image, flavors))

    return Ok(
        FilterRuling.from_flavors(
            image,
            flavors,
            matcher=lambda flavor: flavor.ena_support in ('required', 'supported'),
        )
    )


@image_flavor_filter
def filter_flavors_image_ena_support(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pool: 'AWSDriver',
    guest_request: GuestRequest,
    image: AWSPoolImageInfo,
    flavors: Sequence[AWSFlavor],
) -> FilterReturnType[AWSFlavor]:
    """
    Make sure that, if image does not support ENA, we drop all flavors that require the support
    """

    if image.ena_support is True:
        return Ok(FilterRuling.from_flavors(image, flavors))

    return Ok(
        FilterRuling.from_flavors(
            image,
            flavors,
            matcher=lambda flavor: flavor.ena_support != 'required',
        )
    )


@image_flavor_filter
def filter_flavors_image_boot_method(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pool: 'AWSDriver',
    guest_request: GuestRequest,
    image: AWSPoolImageInfo,
    flavors: Sequence[AWSFlavor],
) -> FilterReturnType[AWSFlavor]:
    """
    Make sure that, if image supports a particular boot method only, we drop all flavors that do not support it
    """

    # When image does not specify its boot methods, allow all flavors. This should be increasingly rare condition,
    # but the property is a list and it may be empty.
    if not image.boot.method:
        return Ok(FilterRuling.from_flavors(image, flavors))

    # This is the basic filter: allow only flavors that support any of the image boot methods. When we are not
    # needed to be picky, we will just make sure image and flavors can work together, nothing more.
    def _basic_filter() -> FilterReturnType[AWSFlavor]:
        return Ok(
            FilterRuling.from_flavors(
                image,
                flavors,
                matcher=lambda flavor: any(method in flavor.boot.method for method in image.boot.method),
            )
        )

    # When the guest request has no HW requirement at all, use the basic filter.
    if not guest_request.environment.has_hw_constraints:
        return _basic_filter()

    r_constraints = guest_request.environment.get_hw_constraints()

    if r_constraints.is_error:
        return Error(r_constraints.unwrap_error())

    constraints = r_constraints.unwrap()

    # When the guest request has no HW requirement at all, use the basic filter.
    if constraints is None:
        return _basic_filter()

    # When the guest has HW requirements, but no boot.method ones, use the basic filter.
    r_has_boot_constraint = constraints.uses_constraint(logger, 'boot.method')

    if r_has_boot_constraint.is_error:
        return Error(r_has_boot_constraint.unwrap_error())

    if not r_has_boot_constraint.unwrap():
        return _basic_filter()

    def _boot_method_requested(flavor: AWSFlavor) -> bool:
        # Focus on the default, selected span of constraints.
        r_span = _get_constraint_span(logger, guest_request, flavor)

        if r_span.is_error:
            r_span.unwrap_error().handle(logger)

            return False

        span = r_span.unwrap()

        # Collect boot.method constraints - it's pointless to consider other constraints.
        boot_method_constraints = [
            constraint
            for constraint in span
            if constraint.expand_name().property == 'boot' and constraint.expand_name().child_property == 'method'
        ]

        # This may still happen: we did check whether HW requirements contain any boot.method requirement, and they
        # did, otherwise we wouldn't be here. Finding no such constraint in the span means these constraints are not
        # compatible with the flavor, and therefore the flavor is not suitable at all.
        if not boot_method_constraints:
            return False

        # Construct the "needle", and peek into our master table whether it's there. Note that the needle contains
        # the "allowed" flag as the last item. Master table contains all combinations, even disallowed ones.
        needle = (
            ', '.join(sorted(image.boot.method)),
            ', '.join(sorted(flavor.boot.method)),
            f'{boot_method_constraints[0].operator.value} {boot_method_constraints[0].value}',
            # The combination must be marked as allowed.
            True,
        )

        logger.debug(f'boot method needle: {needle}')

        return needle in _AWS_BOOT_MODE_MATRIX

    return Ok(FilterRuling.from_flavors(image, flavors, matcher=_boot_method_requested))


class AWSDriver(
    FlavorBasedPoolDriver[
        AWSErrorCauses,
        AWSPoolImageInfo,
        BackendImage,
        ConfigImageFilter,
        AWSFlavor,
        BackendFlavor,
        AWSInstance,
        BackendInstance,
        BackendSpotInstance,
    ]
):
    drivername = 'aws'

    image_info_class = AWSPoolImageInfo
    flavor_info_class = AWSFlavor
    pool_data_class = AWSPoolData

    error_cause_extractor = staticmethod(error_cause_extractor)

    datetime_format = AWS_DATETIME_FORMAT

    _image_map_hook_name = 'AWS_ENVIRONMENT_TO_IMAGE'

    _flavor_filter_hook_name = 'AWS_FLAVOR_FILTERS'

    def __init__(self, logger: gluetool.log.ContextAdapter, poolname: str, pool_config: dict[str, Any]) -> None:
        super().__init__(logger, poolname, pool_config)
        self.environ = {
            **os.environ,
            'AWS_ACCESS_KEY_ID': self.pool_config['access-key-id'],
            'AWS_SECRET_ACCESS_KEY': self.pool_config['secret-access-key'],
            'AWS_DEFAULT_REGION': self.pool_config['default-region'],
            'AWS_DEFAULT_OUTPUT': 'json',
        }

        self.instance_resource_manager: ResourceManager[
            AWSInstance, InstanceCreationRequest, InstanceCreationOutcome
        ] = ResourceManager(
            logger=logger,
            pool=self,
            resource_type='instance',
            list_resources=self._query_instances_by_guest_request,
            resource_name=self._render_instance_name,
            create_resource_request=self._create_instance_request,
            create_resource=self._create_instance,
            reuse_resource=self._reuse_instance,
            can_reuse_resource=self._can_reuse_instance,
        )

        self.security_group_resource_manager: ResourceManager[
            SecurityGroup, SecurityGroupCreationRequest, SecurityGroupCreationOutcome
        ] = ResourceManager(
            logger=logger,
            pool=self,
            resource_type='security_group',
            list_resources=self._query_security_groups_by_guest_request,
            resource_name=self._render_security_group_name,
            create_resource_request=self._create_security_group_request,
            create_resource=self._create_security_group,
            reuse_resource=self._reuse_security_group,
            can_reuse_resource=self._can_reuse_security_group,
        )

    @property
    def _image_owners(self) -> list[str]:
        return cast(list[str], self.pool_config.get('image-owners', ['self']))

    @property
    def _pool_security_groups(self) -> list[str]:
        """Get security groups from pool config as a list."""
        security_group_config = self.pool_config.get('security-group', [])

        if isinstance(security_group_config, list):
            return security_group_config

        return [security_group_config]

    @property
    def use_public_ip(self) -> bool:
        return normalize_bool_option(self.pool_config.get('use-public-ip', False))

    @classmethod
    def timestamp_to_datetime(cls, timestamp: str) -> _Result[datetime.datetime, Failure]:
        try:
            return _Ok(datetime.datetime.strptime(timestamp, AWS_DATETIME_FORMAT))
        except Exception as exc:
            return _Error(
                Failure.from_exc(
                    'failed to parse timestamp', exc, timestamp=timestamp, strptime_format=AWS_DATETIME_FORMAT
                )
            )

    @override
    def _query_backend_flavors(self, logger: gluetool.log.ContextAdapter) -> _Result[list[BackendFlavor], Failure]:
        r_raw_flavors = self._aws_command(
            ['ec2', 'describe-instance-types'], key='InstanceTypes', commandname='aws.ec2-describe-instance-types'
        )

        if r_raw_flavors.is_error:
            return _Error(r_raw_flavors.unwrap_error())

        return _Ok(cast(list[BackendFlavor], r_raw_flavors.unwrap()))

    def _guest_request_to_image_or_none(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> Result[list[AWSPoolImageInfo], Failure]:
        r_images: Result[list[AWSPoolImageInfo], Failure] = super()._guest_request_to_image_or_none(
            logger, session, guest_request
        )

        if r_images.is_error:
            return r_images

        images = r_images.unwrap()

        # console/URL logs require ENA support
        if guest_request.requests_guest_log('console:interactive', GuestLogContentType.URL):
            images = list(
                logging_filter(
                    logger,
                    images,
                    'console.interactive requires image ENA support',
                    lambda logger, image: image.ena_support,
                )
            )

        return Ok(images)

    def adjust_capabilities(self, capabilities: PoolCapabilities) -> _Result[PoolCapabilities, Failure]:
        capabilities.supports_hostnames = False
        capabilities.supports_native_post_install_script = True
        capabilities.supported_guest_logs = [
            ('console:dump', GuestLogContentType.BLOB),
            ('console:interactive', GuestLogContentType.URL),
        ]

        return _Ok(capabilities)

    @override
    def _query_backend_images(
        self, logger: gluetool.log.ContextAdapter, filters: Optional[ConfigImageFilter] = None
    ) -> _Result[list[BackendImage], Failure]:
        filters = filters or {}

        cli_options: list[str] = ['ec2', 'describe-images']

        if 'owner' in filters:
            cli_options += ['--owners', filters['owner']]

        else:
            cli_options += ['--owners', 'self']

        if 'name-wildcard' in filters:
            cli_options += ['--filter', f'Name=name,Values={filters["name-wildcard"]}']

        r_raw_images = self._aws_command(cli_options, key='Images', commandname='aws.ec2-describe-images')

        if r_raw_images.is_error:
            return _Error(Failure.from_failure('failed to fetch image information', r_raw_images.unwrap_error()))

        return _Ok(cast(list[BackendImage], r_raw_images.unwrap()))

    @override
    def release_pool_resources(
        self, logger: gluetool.log.ContextAdapter, raw_resource_ids: SerializedPoolResourcesIDs
    ) -> Result[ReleasePoolResourcesState, Failure]:
        resource_ids = AWSPoolResourcesIDs.unserialize_from_json(raw_resource_ids)

        if resource_ids.spot_instance_id is not None:
            r_output = self._aws_command(
                [
                    'ec2',
                    'cancel-spot-instance-requests',
                    f'--spot-instance-request-ids={resource_ids.spot_instance_id}',
                ],
                commandname='aws.ec2-cancel-spot-instance-requests',
            )

            if r_output.is_error:
                return Error(Failure.from_failure('failed to cancel spot instance request', r_output.unwrap_error()))

            self.inc_costs(logger, ResourceType.VIRTUAL_MACHINE, resource_ids.ctime)

        if resource_ids.instance_id is not None:
            r_output = self._aws_command(
                ['ec2', 'terminate-instances', f'--instance-ids={resource_ids.instance_id}'],
                commandname='aws.ec2-terminate-instances',
            )

            if r_output.is_error:
                return Error(Failure.from_failure('failed to terminate instance', r_output.unwrap_error()))

            self.inc_costs(logger, ResourceType.VIRTUAL_MACHINE, resource_ids.ctime)

        if resource_ids.security_group is not None:
            r_check = self._aws_command(
                [
                    'ec2',
                    'describe-network-interfaces',
                    '--filter',
                    f'Name=group-id,Values={resource_ids.security_group}',
                    '--query',
                    'NetworkInterfaces[*].[NetworkInterfaceId]',
                ],
                commandname='aws.ec2-check-security-group-attached',
            )

            if r_check.is_error:
                return Error(
                    Failure.from_failure(
                        'failed to check if security group is attached to a NIC', r_check.unwrap_error()
                    )
                )

            if cast(list[Any], r_check.unwrap()):
                # We have a VNIC still attached to the security group and have to wait for the VM to terminate fully
                return Ok(ReleasePoolResourcesState.BLOCKED)

            r_output = self._aws_command(
                ['ec2', 'delete-security-group', '--group-id', resource_ids.security_group],
                json_output=False,
                commandname='aws.ec2-delete-security-group',
            )

            if r_output.is_error:
                return Error(Failure.from_failure('failed to delete a guest security group', r_output.unwrap_error()))

            self.inc_costs(logger, ResourceType.SECURITY_GROUP, resource_ids.ctime)

        return Ok(ReleasePoolResourcesState.RELEASED)

    def _do_construct_instance_from_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_instance: BackendInstance,
    ) -> _Result[AWSInstance, Failure]:
        return _Result.do(
            AWSInstance(
                id=backend_instance['InstanceId'],
                name=tags.get('ArtemisGuestLabel', ''),
                status=backend_instance['State']['Name'],
                created_at=created_at,
                attached_security_groups=[
                    group['GroupId'] for group in backend_instance.get('SecurityGroups', []) if group.get('GroupId')
                ],
                flavor_name=tags.get(flavor_tag),
            )
            for tags in self._tags_from_raw(backend_instance.get('Tags', []))
            for created_at in self.timestamp_to_datetime(backend_instance['LaunchTime'])
            for flavor_tag in self._instance_flavor_tag
        )

    def _do_construct_instance_from_backend_spot_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        backend_spot_instance: BackendSpotInstance,
    ) -> _Result[AWSInstance, Failure]:
        launch_specification = backend_spot_instance.get('LaunchSpecification', {})

        attached_security_groups = [
            group['GroupId'] for group in launch_specification.get('SecurityGroups', []) if group.get('GroupId')
        ] + [
            group['GroupId']
            for nic in launch_specification.get('NetworkInterfaces', [])
            for group in nic.get('Groups', [])
            if group.get('GroupId')
        ]

        return _Result.do(
            AWSInstance(
                id=backend_spot_instance.get('InstanceId', ''),
                name=tags.get('ArtemisGuestLabel', ''),
                status=backend_spot_instance['State'],
                created_at=created_at,
                spot_instance_id=backend_spot_instance['SpotInstanceRequestId'],
                attached_security_groups=attached_security_groups,
                flavor_name=tags.get(flavor_tag),
            )
            for tags in self._tags_from_raw(backend_spot_instance.get('Tags', []))
            for created_at in self.timestamp_to_datetime(backend_spot_instance['CreateTime'])
            for flavor_tag in self._instance_flavor_tag
        )

    def _do_query_backend_reserved_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[BackendInstance, Failure]:
        r_output = self._aws_command(
            [
                'ec2',
                'describe-instances',
                f'--instance-id={instance_id}',
            ],
            commandname='aws.ec2-describe-instances',
        )

        if r_output.is_error:
            return _Error(r_output.unwrap_error())

        backend_instances = list(JQ_QUERY_POOL_INSTANCES.input(r_output.unwrap()).all())

        return _Ok(backend_instances[0])

    def _do_query_backend_reserved_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[BackendInstance], Failure]:
        r_output = self._aws_command(
            [
                'ec2',
                'describe-instances',
            ],
            commandname='aws.ec2-describe-instances',
        )

        if r_output.is_error:
            return _Error(r_output.unwrap_error())

        return _Ok(list(JQ_QUERY_POOL_INSTANCES.input(r_output.unwrap()).all()))

    def _do_query_backend_spot_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        spot_instance_id: str,
        *,
        include_tags: bool = False,
    ) -> _Result[BackendSpotInstance, Failure]:
        r_output = self._aws_command(
            [
                'ec2',
                'describe-spot-instance-requests',
                f'--spot-instance-request-ids={spot_instance_id}',
            ],
            commandname='aws.ec2-describe-spot-instance-requests',
        )

        if r_output.is_error:
            return _Error(r_output.unwrap_error())

        return _Ok(
            cast(BackendSpotInstance, r_output.unwrap()['SpotInstanceRequests'][0]),  # type: ignore[index,call-overload]
        )

    def _do_query_backend_spot_instances(
        self,
        logger: gluetool.log.ContextAdapter,
        *,
        include_tags: bool = False,
    ) -> _Result[list[BackendSpotInstance], Failure]:
        r_output = self._aws_command(
            [
                'ec2',
                'describe-spot-instance-requests',
            ],
            commandname='aws.ec2-describe-spot-instance-requests',
        )

        if r_output.is_error:
            return _Error(r_output.unwrap_error())

        return _Ok(
            cast(
                list[BackendSpotInstance],
                r_output.unwrap()['SpotInstanceRequests'],  # type: ignore[index,call-overload]
            )
        )

    def _aws_command(
        self,
        args: list[str],
        *,
        json_output: bool = True,
        key: Optional[str] = None,
        guestname: Optional[str] = None,
        commandname: Optional[str] = None,
    ) -> Result[JSONType, Failure]:
        """
        Runs command via aws cli and returns a dictionary with command reply.

        :param list(str) args: Arguments for aws.
        :param str key: Optional key to return.
        """

        command = [self.pool_config['command'], *args]

        r_run = run_cli_tool(
            self.logger,
            command,
            json_output=json_output,
            env=self.environ,
            guestname=guestname,
            poolname=self.poolname,
            commandname=commandname,
            cause_extractor=self.error_cause_extractor,
        )

        if r_run.is_error:
            failure = r_run.unwrap_error()

            # Detect "instance does not exist" - these errors are clearly irrecoverable. No matter how often we would
            # run these CLI commands, we would never ever made them work with instances that don't exist.
            if failure.command_output:
                cause = self.error_cause_extractor(output=failure.command_output)

                if cause in (
                    AWSErrorCauses.MISSING_INSTANCE,
                    AWSErrorCauses.MISSING_SPOT_INSTANCE_REQUEST,
                    AWSErrorCauses.MISSING_SECURITY_GROUP,
                ):
                    failure.recoverable = False

                    PoolMetrics.inc_error(self.poolname, cause)

            return Error(failure)

        output = r_run.unwrap()

        if json_output is False:
            return Ok(output.stdout)

        if key is None:
            return Ok(output.json)

        try:
            return Ok(cast(dict[str, Any], output.json)[key])

        except KeyError as exc:
            return Error(
                Failure.from_exc(
                    f"key '{key}' not found in CLI output",
                    exc,
                    command_output=output.process_output,
                    scrubbed_command=command,
                )
            )

    def _get_spot_price(
        self, logger: gluetool.log.ContextAdapter, instance_type: Flavor, image: AWSPoolImageInfo
    ) -> Result[float, Failure]:
        availability_zone = self.pool_config['availability-zone']

        r_spot_price = self._aws_command(
            [
                'ec2',
                'describe-spot-price-history',
                f'--instance-types={instance_type.id}',
                f'--availability-zone={availability_zone}',
                f'--product-descriptions={image.platform_details}',
                '--max-items=1',
            ],
            key='SpotPriceHistory',
            commandname='aws.ec2-describe-spot-price-history',
        )

        if r_spot_price.is_error:
            return Error(Failure.from_failure('failed to fetch spot price history', r_spot_price.unwrap_error()))

        prices = cast(list[dict[str, str]], r_spot_price.unwrap())

        log_dict_yaml(logger.debug, 'spot prices', prices)

        try:
            current_price = float(prices[0]['SpotPrice'])

        except (KeyError, IndexError) as exc:
            PoolMetrics.inc_error(self.poolname, AWSErrorCauses.SPOT_PRICE_NOT_DETECTED)

            return Error(Failure.from_exc('failed to detect spot price', exc))

        # we bid some % to the price
        price = current_price + current_price * (float(self.pool_config['spot-price-bid-percentage']) / 100.0)

        spot_price_bid_percentage = self.pool_config['spot-price-bid-percentage']

        log_dict_yaml(
            logger.info,
            'using spot price',
            {
                'availability zone': self.pool_config['availability-zone'],
                'current price': current_price,
                'instance type': instance_type.serialize(),
                'product description': image.platform_details,
                'bid': f'{spot_price_bid_percentage}%',
                'print': price,
            },
        )

        return Ok(price)

    def _create_block_device_mappings(
        self, logger: ContextAdapter, guest_request: GuestRequest, image: AWSPoolImageInfo, flavor: Flavor
    ) -> Result[BlockDeviceMappings, Failure]:
        """
        Prepare block device mapping according to given flavor.

        .. note::

           If the flavor does not specify a desired disk space, then fall back to ``default-root-disk-size``
           configuration option. This will serve us until all flavors get their disk space.

        :param image: image that will be used to create the instance. It serves as a source of block device
            mapping data.
        :param flavor: flavor providing the disk space information.
        """

        default_root_disk_size: Optional[SizeType] = None

        if 'default-root-disk-size' in self.pool_config:
            default_root_disk_size = UNITS.Quantity(self.pool_config['default-root-disk-size'], UNITS.gibibytes)

        return create_block_device_mappings(
            logger, guest_request, image, flavor, default_root_disk_size=default_root_disk_size
        )

    def _create_network_interfaces(
        self,
        logger: ContextAdapter,
        guest_request: GuestRequest,
        image: AWSPoolImageInfo,
        flavor: AWSFlavor,
        security_groups: list[str],
    ) -> Result[NetworkInterfaces, Failure]:
        return create_network_interfaces(logger, self, guest_request, image, flavor, security_groups)

    def _create_user_data(
        self,
        logger: ContextAdapter,
        guest_request: GuestRequest,
    ) -> Optional[str]:
        r_post_install_script = self.generate_post_install_script(guest_request)
        if r_post_install_script.is_error:
            return None

        return r_post_install_script.unwrap()

    def _expected_guest_security_group_rules(self, guest_request: GuestRequest) -> Result[SecurityGroupRules, Failure]:
        """
        Compute the full set of rules a per-guest security group is expected to carry: the guest's custom rules
        merged with any ``security-group-rules`` defined in the pool config. A fresh ``SecurityGroupRules`` is
        returned so the guest request's own rules are never mutated.
        """
        rules = SecurityGroupRules(
            ingress=list(guest_request.security_group_rules.ingress),
            egress=list(guest_request.security_group_rules.egress),
        )

        if self.pool_config.get('security-group-rules'):
            r_rules_from_config = SecurityGroupRules.load_from_pool_config(self.pool_config['security-group-rules'])
            if r_rules_from_config.is_error:
                return Error(
                    Failure.from_failure(
                        'failed to load security group rules from pool config', r_rules_from_config.unwrap_error()
                    )
                )

            rules.extend(r_rules_from_config.unwrap())

        return Ok(rules)

    def _can_reuse_security_group(
        self, security_group_request: SecurityGroupCreationRequest, security_group: SecurityGroup
    ) -> _Result[bool, Failure]:
        """
        A leftover per-guest security group may only be reused if its rules match exactly what the request expects.
        A group that is missing an expected rule, or carries an unexpected extra one, is stale (e.g. left over after
        the pool rules or the guest request changed) and must be cleaned up and recreated rather than silently
        topped up or reused with drift.

        The sole tolerated difference is the set of rules AWS attaches on its own to every fresh group
        (:py:data:`AWS_DEFAULT_SECURITY_GROUP_RULE_KEYS`): they are stripped from both sides before comparing, so a
        group that only differs by those is still reusable.
        """
        r_actual_rules = self._aws_command(
            [
                'ec2',
                'describe-security-group-rules',
                '--filters',
                f'Name=group-id,Values={security_group.id}',
            ],
            key='SecurityGroupRules',
            commandname='aws.ec2-describe-security-group-rules',
        )

        if r_actual_rules.is_error:
            # The reuse check could not be carried out. Surface it as a failure so the acquire is retried, rather than
            # silently treating the group as non-reusable: recreating it would strand a reused instance on the old
            # group while pool data points at a new, unattached one.
            return _Error(
                Failure.from_failure(
                    'failed to list security group rules, cannot verify reuse',
                    r_actual_rules.unwrap_error(),
                    security_group_id=security_group.id,
                )
            )

        def _rule_key(
            direction: str, protocol: str, port_min: Optional[int], port_max: Optional[int], cidr: str
        ) -> Optional[SecurityGroupRuleKey]:
            try:
                normalized_cidr = SecurityGroupRule.validate_cidr(cidr)
            except ValueError:
                return None

            # For the "all protocols" rule ports are meaningless - AWS reports them as -1 while our config models
            # the same rule as the full 0-65535 range. Drop the ports from the key so the two representations match.
            if str(protocol) == '-1':
                port_min = port_max = None

            return (direction, str(protocol), port_min, port_max, normalized_cidr)

        actual_keys: set[SecurityGroupRuleKey] = set()
        for raw in cast(list[dict[str, Any]], r_actual_rules.unwrap()):
            cidr = raw.get('CidrIpv4') or raw.get('CidrIpv6')
            # A rule with no CIDR references another security group (ReferencedGroupInfo) or a prefix list
            # (PrefixListId). Artemis only ever creates CIDR rules, so any such rule is drift that widens access -
            # refuse to reuse the group (it will be recreated), exactly as an unexpected extra CIDR rule would.
            if cidr is None:
                return _Ok(False)

            key = _rule_key(
                'egress' if raw.get('IsEgress') else 'ingress',
                raw['IpProtocol'],
                raw.get('FromPort'),
                raw.get('ToPort'),
                cidr,
            )
            if key is not None:
                actual_keys.add(key)

        expected_keys: set[SecurityGroupRuleKey] = set()
        for rule in [*security_group_request.rules.ingress, *security_group_request.rules.egress]:
            key = _rule_key(rule.type, rule.protocol, rule.port_min, rule.port_max, rule.cidr)
            # Config rules carry an already-validated CIDR (SecurityGroupRule.__post_init__), so _rule_key can never
            # fail here. A None means a genuinely broken expected rule - surface it loudly rather than silently drop it.
            assert key is not None, f'unexpected invalid security group rule: {rule}'
            expected_keys.add(key)

        # AWS adds its default rules on its own; ignore them on both sides so they never force a recreate.
        defaults = AWS_DEFAULT_SECURITY_GROUP_RULE_KEYS
        return _Ok(expected_keys - defaults == actual_keys - defaults)

    def _guest_security_group_ids(self, guest_security_group_id: str) -> list[str]:
        """
        Build the list of security group ids to attach to the instance, the created-per-guest group first.

        Ideally there should be a dedicated stage in the artemis lifecycle, when upon startup the artemis config's
        security-group-rules are matched against existing rules in the security-group (with correction
        applied if something doesn't match). Then this security group is attached to the guest and another one
        is created to hold any custom rules from the guest request.

        At the moment we are not there yet, so this dynamic rules adjustment is out of the picture.
        For the interim period let's have it the following way:

        * if there is a security-group defined in the config, then it will be attached as is to the guest instance.
          All custom rules go to a separate security group that is precreated for each guest. The guest will have 2
          security groups attached to it. In the event of cancellation only custom security group will be cleaned up.

        * if there is security-group-rules section defined, then all the rules from it together with any custom ones
          from guest request will go into a created-per-guest security group. The guest will end up with just 1
          custom security group. In the event of cancellation this group will be cleaned up.

        The actual rules are applied once, when the per-guest group is created (see
        :py:meth:`_apply_security_group_rules`); a reused group already carries the expected rules, verified by
        :py:meth:`_can_reuse_security_group`, so nothing is applied here.
        """
        res_security_groups = [guest_security_group_id]

        if not self.pool_config.get('security-group-rules') and self.pool_config.get('security-group'):
            # 2 security groups per guest case
            res_security_groups.extend(self._pool_security_groups)

        return res_security_groups

    def _apply_security_group_rules(
        self, logger: ContextAdapter, guest_request: GuestRequest, group_id: str, rules: SecurityGroupRules
    ) -> Result[None, Failure]:
        """
        Apply the full expected rule set to a freshly created per-guest security group.

        Only ever called on creation. A reused group has already been confirmed by
        :py:meth:`_can_reuse_security_group` to carry exactly these rules, so re-applying them would only produce a
        storm of ``InvalidPermission.Duplicate`` rejections (and bogus duplicate-rule metric increments) on every
        acquire. A group whose rules were applied only partway (e.g. a crash mid-apply) fails that exact-match check
        on the next attempt and gets recreated rather than silently topped up.
        """

        def _create_ip_permissions_payload(rules: list[SecurityGroupRule]) -> str:
            ip_permissions = []
            for rule in rules:
                ip_permissions.append(
                    {
                        'IpProtocol': rule.protocol,
                        'FromPort': rule.port_min,
                        'ToPort': rule.port_max,
                        'Ipv6Ranges' if rule.is_ipv6 else 'IpRanges': [
                            {'CidrIpv6' if rule.is_ipv6 else 'CidrIp': rule.cidr}
                        ],
                    }
                )
            return json.dumps(ip_permissions)

        def _apply_sg_rules(rule_type: str, rules: list[SecurityGroupRule]) -> Result[bool, Failure]:
            """Apply rules in one call. True if applied, False if AWS rejected the batch as duplicate."""
            # NOTE(ivasilev) As we have to support both ipv4 and ipv6 can't use the comfort of --cidr passing as this
            # argument supports only ipv4 addresses, need to form --ip-permissions payload manually.
            r_apply = self._aws_command(
                [
                    'ec2',
                    f'authorize-security-group-{rule_type}',
                    '--group-id',
                    group_id,
                    '--ip-permissions',
                    _create_ip_permissions_payload(rules),
                ],
                guestname=guest_request.guestname,
                commandname=f'aws.ec2-authorize-security-group-{rule_type}',
            )

            if r_apply.is_error:
                failure = r_apply.unwrap_error()

                if (
                    failure.command_output
                    and self.error_cause_extractor(output=failure.command_output)
                    == AWSErrorCauses.DUPLICATE_SECURITY_GROUP_RULE
                ):
                    return Ok(False)

                return Error(Failure.from_failure('failed to update security group', failure))

            return Ok(True)

        def _dedup(rules: list[SecurityGroupRule]) -> list[SecurityGroupRule]:
            # AWS rejects a payload that lists the same permission twice ("The same permission must not appear multiple
            # times"), so drop duplicates before applying while preserving order.
            seen: set[tuple[str, int, int, str]] = set()
            deduped = []
            for rule in rules:
                key = (rule.protocol, rule.port_min, rule.port_max, rule.cidr)
                if key in seen:
                    continue
                seen.add(key)
                deduped.append(rule)
            return deduped

        # Apply the rules in bulk (two calls, one per direction). AWS authorize-security-group-* is atomic, so a single
        # duplicate rejects the whole batch - in that case reapply the batch rule by rule, skipping the duplicates.
        rules_map = {
            'ingress': _dedup(rules.ingress),
            'egress': _dedup(rules.egress),
        }

        for rule_type, direction_rules in rules_map.items():
            if not direction_rules:
                continue

            r_bulk = _apply_sg_rules(rule_type, direction_rules)

            if r_bulk.is_error:
                return Error(Failure.from_failure('security group rules update failed', r_bulk.unwrap_error()))

            if r_bulk.unwrap():
                continue

            # Something in the batch already exists - reapply rule by rule, skipping duplicates.
            for rule in direction_rules:
                r_rule = _apply_sg_rules(rule_type, [rule])

                if r_rule.is_error:
                    return Error(
                        Failure.from_failure(
                            'security group rules update failed', r_rule.unwrap_error(), rule=rule.serialize()
                        )
                    )

                if not r_rule.unwrap():
                    # This runs only on freshly created groups (rules are never re-applied to a reused group), where
                    # the sole pre-existing rules are the AWS defaults. A duplicate here just means a requested rule
                    # coincides with a default (intra-request duplicates are already removed by _dedup) - harmless and
                    # expected, so log it but do not raise the duplicate-rule error metric.
                    logger.info(f'security group rule already exists, skipping: {rule.serialize()}')

        return Ok(None)

    def _render_security_group_name(
        self, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> _Result[str, Failure]:
        r_security_group_template = KNOB_GUEST_SECURITY_GROUP_NAME_TEMPLATE.get_value(entityname=self.poolname)
        if r_security_group_template.is_error:
            return _Error(
                Failure.from_failure(
                    'Could not get guest security group name template', r_security_group_template.unwrap_error()
                )
            )

        template = r_security_group_template.unwrap()

        # The name template may reference tags (TAGS.<key>). Building the tags costs a couple of DB reads and this
        # renders on every acquire (both to name a new group and to match existing ones), so only pay that cost when
        # the template actually uses TAGS - the default template does not.
        tags: Tags = {}
        if 'TAGS' in template:
            r_tags = self.get_guest_tags(self.logger, session, guest_request)
            if r_tags.is_error:
                return _Error(Failure.from_failure('Could not get guest tags', r_tags.unwrap_error()))
            tags = r_tags.unwrap()

        return render_template(
            template,
            GUESTNAME=guest_request.guestname,
            ENVIRONMENT=guest_request.environment,
            TAGS=tags,
        ).alt(lambda failure: Failure.from_failure('Could not render guest security group name template', failure))

    def _query_security_groups_by_guest_request(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> _Result[list[SecurityGroup], Failure]:
        r_expected_name = self._render_security_group_name(session, guest_request)
        if not is_successful(r_expected_name):
            return _Error(Failure.from_failure('failed to get expected security group name', r_expected_name.failure()))
        expected_name = r_expected_name.unwrap()

        r_security_groups = self._aws_command(
            [
                'ec2',
                'describe-security-groups',
                '--filters',
                f'Name=group-name,Values={expected_name}*',
                f'Name=vpc-id,Values={self.pool_config["vpc-id"]}',
            ],
            key='SecurityGroups',
            commandname='aws.ec2-describe-security-groups',
        )
        if r_security_groups.is_error:
            return _Error(Failure.from_failure('failed to list security groups', r_security_groups.unwrap_error()))

        return _Ok(
            [
                SecurityGroup(
                    name=sg['GroupName'], id=sg['GroupId'], is_shared=sg['GroupId'] in self._pool_security_groups
                )
                for sg in cast(list[dict[str, str]], r_security_groups.unwrap())
                if sg['GroupName'].startswith(expected_name)
            ]
        )

    def _create_security_group_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        transaction: Transaction,
        guest_request: GuestRequest,
    ) -> _Result[SecurityGroupCreationRequest, Failure]:
        r_base_tags = self.get_guest_tags(logger, session, guest_request)
        if r_base_tags.is_error:
            return _Error(r_base_tags.unwrap_error())

        r_expected_rules = self._expected_guest_security_group_rules(guest_request)
        if r_expected_rules.is_error:
            return _Error(r_expected_rules.unwrap_error())

        return _Ok(
            SecurityGroupCreationRequest(
                vpc_id=self.pool_config['vpc-id'], tags=r_base_tags.unwrap(), rules=r_expected_rules.unwrap()
            )
        )

    def _create_security_group(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        security_group_name: str,
        security_group_request: SecurityGroupCreationRequest,
    ) -> _Result[SecurityGroupCreationOutcome, Failure]:
        command = [
            'ec2',
            'create-security-group',
            '--group-name',
            security_group_name,
            '--description',
            'Autocreated artemis guest security group',
            '--vpc-id',
            security_group_request.vpc_id,
        ]

        if security_group_request.tags:
            command += [
                '--tag-specifications',
                *_tags_to_tag_specifications(security_group_request.tags, 'security-group'),
            ]

        r_create_sg = self._aws_command(command, key='GroupId', commandname='aws.ec2-create-security-group')
        if r_create_sg.is_error:
            return _Error(Failure.from_failure('failed to create a security group', r_create_sg.unwrap_error()))

        group_id = cast(str, r_create_sg.unwrap())

        r_apply = self._apply_security_group_rules(logger, guest_request, group_id, security_group_request.rules)
        if r_apply.is_error:
            return _Error(Failure.from_failure('failed to apply security group rules', r_apply.unwrap_error()))

        return _Ok(
            SecurityGroupCreationOutcome(resource=SecurityGroup(name=security_group_name, id=group_id, is_shared=False))
        )

    def _reuse_security_group(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        security_group_request: SecurityGroupCreationRequest,
        security_group: SecurityGroup,
    ) -> _Result[SecurityGroupCreationOutcome, Failure]:
        # Refresh the tags on the reused group so it carries the current request's tags (e.g. the guest name/label),
        # which may differ from whatever it was tagged with when first created. create-tags overwrites by key, so we
        # just apply the expected set without inspecting the existing one.
        if security_group_request.tags:
            r_tag = self._tag_resources([security_group.id], security_group_request.tags)
            if r_tag.is_error:
                return _Error(Failure.from_failure('failed to tag reused security group', r_tag.unwrap_error()))

        return _Ok(SecurityGroupCreationOutcome(resource=security_group))

    @staticmethod
    def _tags_from_raw(raw_tags: list[dict[str, str]]) -> _Result[dict[str, str], Failure]:
        """Convert AWS ``Tags`` list of ``Key``/``Value`` mappings into a plain dict."""
        return _Ok({tag['Key']: tag['Value'] for tag in raw_tags})

    @override
    def _do_query_backend_reserved_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[BackendInstance], Failure]:
        # On-demand (and fulfilled spot) instances.
        r_reservations = self._aws_command(
            [
                'ec2',
                'describe-instances',
                '--filters',
                f'Name=tag:ArtemisGuestName,Values={guest_request.guestname}',
                'Name=instance-state-name,Values=pending,running,shutting-down',
            ],
            commandname='aws.ec2-describe-instances',
        )

        if r_reservations.is_error:
            return _Error(r_reservations.unwrap_error())

        return _Ok(list(JQ_QUERY_POOL_INSTANCES.input(r_reservations.unwrap()).all()))

    @override
    def _do_query_backend_spot_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[BackendSpotInstance], Failure]:
        # Spot instance requests still tied to this guest request.
        r_backend_spot_instances = self._aws_command(
            [
                'ec2',
                'describe-spot-instance-requests',
                '--filters',
                f'Name=tag:ArtemisGuestName,Values={guest_request.guestname}',
                'Name=state,Values=open,active',
            ],
            commandname='aws.ec2-describe-spot-instance-requests',
        )

        if r_backend_spot_instances.is_error:
            return _Error(r_backend_spot_instances.unwrap_error())

        return _Ok(
            cast(
                list[BackendSpotInstance],
                r_backend_spot_instances.unwrap()['SpotInstanceRequests'],  # type: ignore[index,call-overload]
            )
        )

    @override
    def _query_instances_by_guest_request(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> _Result[list[AWSInstance], Failure]:
        r_backend_reserved_instances = self._query_backend_reserved_instances_by_guest_request(
            logger, session, guest_request
        )

        if not is_successful(r_backend_reserved_instances):
            return _Error(r_backend_reserved_instances.failure())

        r_backend_spot_instances = self._query_backend_spot_instances_by_guest_request(logger, session, guest_request)

        if not is_successful(r_backend_spot_instances):
            return _Error(r_backend_spot_instances.failure())

        instances: dict[str, AWSInstance] = {}
        spot_instances_without_instance: list[AWSInstance] = []

        # Spot requests first so that a fulfilled spot request carries its spot_instance_id needed for cleanup.
        for backend_spot_instance in r_backend_spot_instances.unwrap():
            r_spot_instance = self._construct_instance_from_backend_spot_instance(logger, backend_spot_instance)

            if not is_successful(r_spot_instance):
                return _Error(r_spot_instance.failure())

            spot_instance = r_spot_instance.unwrap()

            if spot_instance.id:
                instances[spot_instance.id] = spot_instance

            else:
                spot_instances_without_instance.append(spot_instance)

        for backend_reserved_instance in r_backend_reserved_instances.unwrap():
            instance_id = backend_reserved_instance['InstanceId']

            if instance_id in instances:
                continue

            r_reserved_instance = self._construct_instance_from_backend_reserved_instance(
                logger, backend_reserved_instance
            )

            if not is_successful(r_reserved_instance):
                return _Error(r_reserved_instance.failure())

            reserved_instance = r_reserved_instance.unwrap()

            instances[reserved_instance.id] = reserved_instance

        return _Ok(
            sorted(
                [*instances.values(), *spot_instances_without_instance],
                key=lambda instance: instance.created_at,
            )
        )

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

        image, flavor = pairs[0]

        r_flavor_tag = self._instance_flavor_tag
        if not is_successful(r_flavor_tag):
            return _Error(r_flavor_tag.failure())

        r_base_tags = self.get_guest_tags(
            logger,
            session,
            guest_request,
            extra_tags={r_flavor_tag.unwrap(): flavor.name},
        )
        if r_base_tags.is_error:
            return _Error(r_base_tags.unwrap_error())

        tags = r_base_tags.unwrap()

        # If create-security-group-per-guest is defined in the config then acquire a security group for each guest,
        # otherwise use the one(s) from the security-group pool configuration.
        guest_security_group: Optional[str] = None
        if normalize_bool_option(self.pool_config.get('create-security-group-per-guest', False)):
            r_guest_sg = self.security_group_resource_manager.acquire(logger, guest_request, session, transaction)
            if not is_successful(r_guest_sg):
                return _Error(Failure.from_failure('Could not acquire guest security group', r_guest_sg.failure()))

            guest_security_group = r_guest_sg.unwrap().resource.id

            # The ResourceManager has already created (with rules applied) or reused a rule-matching group; here we
            # only assemble the full list of security groups to attach to the instance.
            security_group_ids = self._guest_security_group_ids(guest_security_group)
        else:
            security_group_ids = self._pool_security_groups

        logger.info(f'Using security groups {security_group_ids}')

        return _Ok(
            InstanceCreationRequest(
                image=image,
                flavor=flavor,
                tags=tags,
                use_spot=self._should_use_spot_request(guest_request),
                security_group_ids=security_group_ids,
                guest_security_group=guest_security_group,
            )
        )

    def _create_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        instance_name: str,
        instance_request: InstanceCreationRequest,
    ) -> _Result[InstanceCreationOutcome, Failure]:
        image = instance_request.image
        instance_type = instance_request.flavor
        security_group_ids = instance_request.security_group_ids

        # Override the guest label so that the instance is tracked under the name the ResourceManager chose for it.
        # NOTE: the ``ArtemisGuestLabel`` tag name is hardcoded; it should be generalized (e.g. into a knob) in a
        # separate patch.
        tags = {**instance_request.tags, 'ArtemisGuestLabel': instance_name}

        r_block_device_mappings = self._create_block_device_mappings(logger, guest_request, image, instance_type)
        if r_block_device_mappings.is_error:
            return _Error(r_block_device_mappings.unwrap_error())

        r_network_interfaces = self._create_network_interfaces(
            logger, guest_request, image, instance_type, security_group_ids
        )
        if r_network_interfaces.is_error:
            return _Error(r_network_interfaces.unwrap_error())

        user_data = self._create_user_data(logger, guest_request)

        if instance_request.use_spot:
            return self._launch_spot_instance(
                logger,
                guest_request,
                instance_name,
                instance_request,
                tags,
                r_block_device_mappings.unwrap(),
                r_network_interfaces.unwrap(),
                user_data,
            )

        return self._launch_instance(
            logger,
            guest_request,
            instance_name,
            instance_request,
            tags,
            r_block_device_mappings.unwrap(),
            r_network_interfaces.unwrap(),
            user_data,
        )

    def _launch_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        guest_request: GuestRequest,
        instance_name: str,
        instance_request: InstanceCreationRequest,
        tags: Tags,
        block_device_mappings: 'BlockDeviceMappings',
        network_interfaces: 'NetworkInterfaces',
        user_data: Optional[str],
    ) -> _Result[InstanceCreationOutcome, Failure]:
        image = instance_request.image
        instance_type = instance_request.flavor
        security_group_ids = instance_request.security_group_ids

        command = [
            'ec2',
            'run-instances',
            '--image-id',
            image.id,
            '--key-name',
            self.pool_config['master-key-name'],
            '--instance-type',
            instance_type.id,
        ]

        if self.pool_config.get('expose-instance-tags-in-metadata', False):
            command += ['--metadata-options', 'InstanceMetadataTags=enabled']

        # Build CPU options from requested virtualization features
        r_span = _get_constraint_span(logger, guest_request, instance_type)

        if r_span.is_error:
            return _Error(r_span.unwrap_error())

        span = r_span.unwrap()

        cpu_options: set[str] = set()

        for constraint in span:
            property_name, _, child_property, _ = (constraint.original_constraint or constraint).expand_name()

            if property_name == 'virtualization' and child_property == 'confidential' and constraint.value is True:
                cpu_options.add('AmdSevSnp=enabled')

            elif (
                property_name == 'virtualization'
                and child_property == 'is_supported'
                and constraint.value is True
                and instance_request.flavor.nested_virtualization_support
            ):
                cpu_options.add('NestedVirtualization=enabled')

        if cpu_options:
            command += ['--cpu-options', ','.join(cpu_options)]

        if 'subnet-id' in self.pool_config:
            command.extend(['--subnet-id', self.pool_config['subnet-id']])

        command.extend(['--block-device-mappings', block_device_mappings.serialize_to_json()])
        command.extend(['--network-interfaces', network_interfaces.serialize_to_json()])

        if user_data:
            command.extend(['--user-data', user_data])

        if 'additional-options' in self.pool_config:
            command.extend(self.pool_config['additional-options'])

        if tags:
            command += [
                '--tag-specifications',
                *_tags_to_tag_specifications(tags, 'instance', 'volume', 'network-interface'),
            ]

        # Note: this is actually not used for anything but logging alone. We re-use the spot template, the fields are
        # pretty much the same.
        specification = AWS_INSTANCE_SPECIFICATION.render(
            ami_id=image.id,
            key_name=self.pool_config['master-key-name'],
            instance_type=instance_type,
            availability_zone=self.pool_config['availability-zone'],
            subnet_id=self.pool_config['subnet-id'],
            security_groups=security_group_ids,
            user_data=_base64_encode(user_data) if user_data else '',
            network_interfaces=network_interfaces.serialize(),
            block_device_mappings=block_device_mappings.serialize(),
        )

        log_dict_yaml(logger.info, 'non-spot request launch specification', json.loads(specification))

        r_instance_request = self._aws_command(command, key='Instances', commandname='aws.ec2-run-instances')

        if r_instance_request.is_error:
            return _Error(Failure.from_failure('failed to start instance', r_instance_request.unwrap_error()))

        instance_request_output = cast(list[dict[str, str]], r_instance_request.unwrap())

        try:
            instance_id = instance_request_output[0]['InstanceId']
        except (KeyError, IndexError) as exc:
            return _Error(
                Failure.from_exc('Failed to find InstanceID in aws output', exc, output=instance_request_output)
            )

        # instance state is "pending" after launch
        # https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-lifecycle.html
        logger.info(f'current instance state {instance_id}:pending')

        return _Ok(
            InstanceCreationOutcome(
                resource=AWSInstance(
                    id=instance_id,
                    name=instance_name,
                    status='pending',
                    created_at=datetime.datetime.utcnow(),
                    security_group=instance_request.guest_security_group,
                    flavor_name=instance_type.name,
                ),
                image=image,
                flavor=instance_type,
            )
        )

    def _launch_spot_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        guest_request: GuestRequest,
        instance_name: str,
        instance_request: InstanceCreationRequest,
        tags: Tags,
        block_device_mappings: 'BlockDeviceMappings',
        network_interfaces: 'NetworkInterfaces',
        user_data: Optional[str],
    ) -> _Result[InstanceCreationOutcome, Failure]:
        image = instance_request.image
        instance_type = instance_request.flavor
        security_group_ids = instance_request.security_group_ids

        # find our spot instance prices for the instance_type in our availability zone
        r_price = self._get_spot_price(logger, instance_type, image)
        if r_price.is_error:
            # _get_spot_price has different return value, we cannot return it as it is
            return _Error(r_price.unwrap_error())

        spot_price = r_price.unwrap()

        specification = AWS_INSTANCE_SPECIFICATION.render(
            ami_id=image.id,
            key_name=self.pool_config['master-key-name'],
            instance_type=instance_type,
            availability_zone=self.pool_config['availability-zone'],
            subnet_id=self.pool_config['subnet-id'],
            security_group=security_group_ids,
            user_data=_base64_encode(user_data) if user_data else '',
            network_interfaces=network_interfaces.serialize(),
            block_device_mappings=block_device_mappings.serialize(),
        )

        log_dict_yaml(logger.info, 'spot request launch specification', json.loads(specification))

        command = [
            'ec2',
            'request-spot-instances',
            f'--spot-price={spot_price}',
            f'--launch-specification={" ".join(specification.split())}',
        ]

        if tags:
            command += ['--tag-specifications', *_tags_to_tag_specifications(tags, 'spot-instances-request')]

        r_spot_request = self._aws_command(
            command, key='SpotInstanceRequests', commandname='aws.ec2-request-spot-instances'
        )

        if r_spot_request.is_error:
            return _Error(Failure.from_failure('failed to request spot instance', r_spot_request.unwrap_error()))

        spot_instance_id = cast(list[dict[str, str]], r_spot_request.unwrap())[0]['SpotInstanceRequestId']

        # https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/spot-request-status.html
        logger.info(f'current spot instance request state {spot_instance_id}:open:pending-evaluation')

        return _Ok(
            InstanceCreationOutcome(
                resource=AWSInstance(
                    id='',
                    name=instance_name,
                    status='open',
                    created_at=datetime.datetime.utcnow(),
                    spot_instance_id=spot_instance_id,
                    security_group=instance_request.guest_security_group,
                    flavor_name=instance_type.name,
                ),
                image=image,
                flavor=instance_type,
            )
        )

    def _can_reuse_instance(
        self, instance_request: InstanceCreationRequest, instance: AWSInstance
    ) -> _Result[bool, Failure]:
        # A leftover instance whose spot lifecycle no longer matches the request must not be reused - e.g. a spot
        # instance provisioned before the pool was reconfigured to non-spot (or vice versa).
        if instance.is_spot != instance_request.use_spot:
            return _Ok(False)

        # The per-guest security group may have been recreated since this instance was launched (its rules were edited,
        # or a previous reuse check forced a recreate). A reused instance keeps whatever groups are attached to its NIC
        # - we do not re-attach on a running instance - so if the expected per-guest group is not among them, the
        # instance is carrying stale rules and must be recreated rather than reused. Only meaningful for an instance
        # that actually exists; a spot request not yet backed by an instance has nothing attached yet.
        guest_security_group = instance_request.guest_security_group
        if guest_security_group and instance.id and guest_security_group not in instance.attached_security_groups:
            return _Ok(False)

        return _Ok(True)

    def _reuse_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
        instance_request: InstanceCreationRequest,
        instance: AWSInstance,
    ) -> _Result[InstanceCreationOutcome, Failure]:
        # Make sure the reused instance carries the per-guest security group so cleanup targets it later.
        instance.security_group = instance_request.guest_security_group

        return _Ok(
            InstanceCreationOutcome(
                resource=instance,
                image=instance_request.image,
                flavor=instance_request.flavor,
            )
        )

    def _do_update_spot_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        guest_request: GuestRequest,
    ) -> Result[ProvisioningProgress, Failure]:
        pool_data = guest_request.pool_data.mine(self, AWSPoolData)

        assert pool_data.spot_instance_id is not None

        r_backed_spot_instance = self._query_backend_spot_instance(logger, pool_data.spot_instance_id)

        if not is_successful(r_backed_spot_instance):
            return Error(r_backed_spot_instance.failure())

        backend_spot_instance = r_backed_spot_instance.unwrap()

        state = backend_spot_instance['State']
        status = backend_spot_instance['Status']['Code']

        logger.info(f'current spot instance request state {pool_data.spot_instance_id}:{state}:{status}')

        if status == 'fulfilled' and state == 'active':
            return Ok(
                ProvisioningProgress(
                    state=ProvisioningState.PENDING,
                    pool_data=AWSPoolData(
                        instance_id=backend_spot_instance['InstanceId'],
                        spot_instance_id=pool_data.spot_instance_id,
                        security_group=pool_data.security_group,
                        flavor_name=pool_data.flavor_name,
                    ),
                )
            )

        if state == 'open':  # noqa: SIM102
            if is_old_enough(backend_spot_instance['CreateTime'], KNOB_SPOT_OPEN_TIMEOUT.value):
                PoolMetrics.inc_error(self.poolname, AWSErrorCauses.INSTANCE_BUILDING_TOO_LONG)

                return Ok(
                    ProvisioningProgress(
                        state=ProvisioningState.CANCEL,
                        pool_data=guest_request.pool_data.mine(self, AWSPoolData),
                        pool_failures=[Failure('spot instance stuck in "open" for too long')],
                    )
                )

        if state in ('cancelled', 'failed', 'closed', 'disabled'):
            PoolMetrics.inc_error(self.poolname, AWSErrorCauses.SPOT_INSTANCE_TERMINATED_PREMATURELY)

            spot_instance_fault = backend_spot_instance.get('Fault', {})

            return Ok(
                ProvisioningProgress(
                    state=ProvisioningState.CANCEL,
                    pool_data=guest_request.pool_data.mine(self, AWSPoolData),
                    pool_failures=[
                        Failure(
                            'spot instance terminated prematurely',
                            spot_instance_state=state,
                            spot_instance_status=status,
                            spot_instance_error=backend_spot_instance['Status']['Message'],
                            spot_instance_error_code=spot_instance_fault.get('Code'),
                            spot_instance_error_detail=spot_instance_fault.get('Message'),
                        )
                    ],
                )
            )

        return Ok(ProvisioningProgress(state=ProvisioningState.PENDING, pool_data=pool_data))

    def _do_update_instance(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        guest_request: GuestRequest,
    ) -> Result[ProvisioningProgress, Failure]:
        pool_data = guest_request.pool_data.mine(self, AWSPoolData)

        assert pool_data.instance_id is not None

        r_backend_instance = self._query_backend_reserved_instance(logger, pool_data.instance_id)

        if not is_successful(r_backend_instance):
            return Error(r_backend_instance.failure())

        backend_instance = r_backend_instance.unwrap()

        state = backend_instance['State']['Name']

        logger.info(f'current instance state {pool_data.instance_id}:{state}')

        # EC2 instance lifecycle documentation
        # https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-lifecycle.html

        if state == 'terminated' or state == 'shutting-down':
            PoolMetrics.inc_error(self.poolname, AWSErrorCauses.INSTANCE_TERMINATED_PREMATURELY)

            return Ok(
                ProvisioningProgress(
                    state=ProvisioningState.CANCEL,
                    pool_data=guest_request.pool_data.mine(self, AWSPoolData),
                    pool_failures=[Failure('instance terminated prematurely')],
                )
            )

        if state == 'pending':
            if is_old_enough(backend_instance['LaunchTime'], KNOB_PENDING_TIMEOUT.value):
                PoolMetrics.inc_error(self.poolname, AWSErrorCauses.INSTANCE_BUILDING_TOO_LONG)

                return Ok(
                    ProvisioningProgress(
                        state=ProvisioningState.CANCEL,
                        pool_data=guest_request.pool_data.mine(self, AWSPoolData),
                        pool_failures=[Failure('instance stuck in "pending" for too long')],
                    )
                )

            return Ok(ProvisioningProgress(state=ProvisioningState.PENDING, pool_data=pool_data))

        # Once we have a working instance, we need to apply tags, because:
        #
        # * tags applied to spot request are not propagated to instance, and
        # * tags applied to instance are not applied to volumes and other attached resources.
        #
        # Therefore we need to apply tags explicitly here, even for non-spot instances - those
        # are already tagged, but let's make sure their volumes are tagged as well.
        r_flavor_tag = self._instance_flavor_tag
        if not is_successful(r_flavor_tag):
            return Error(r_flavor_tag.failure())

        r_base_tags = self.get_guest_tags(
            logger,
            session,
            guest_request,
            extra_tags={r_flavor_tag.unwrap(): pool_data.flavor_name or backend_instance['InstanceType']},
        )

        if r_base_tags.is_error:
            return Error(r_base_tags.unwrap_error())

        tags = r_base_tags.unwrap()

        if pool_data.spot_instance_id is not None:
            tags['SpotRequestId'] = pool_data.spot_instance_id

        try:
            volume_ids = JQ_QUERY_EBS_VOLUME_IDS.input(backend_instance).all()

        except Exception as exc:
            return Error(Failure.from_exc('failed to parse AWS output', exc))

        eni_ids = [eni['NetworkInterfaceId'] for eni in backend_instance.get('NetworkInterfaces', [])]

        taggable_resource_ids = [pool_data.instance_id, *volume_ids, *eni_ids]

        r_tag = self._tag_resources(taggable_resource_ids, tags)

        if r_tag.is_error:
            return Error(
                Failure.from_failure(
                    'failed to tag resource', r_tag.unwrap_error().update(tags=tags, resource_ids=taggable_resource_ids)
                )
            )

        if self.pool_config.get('expose-instance-tags-in-metadata', False):
            r_enable_metadata = self._aws_command(
                [
                    'ec2',
                    'modify-instance-metadata-options',
                    '--instance-id',
                    pool_data.instance_id,
                    '--instance-metadata-tags',
                    'enabled',
                ],
                json_output=False,
                commandname='aws.enable-instance-tags-in-metadata',
            )

            if r_enable_metadata.is_error:
                return Error(
                    Failure.from_failure('failed to enable instance tags in metadata', r_enable_metadata.unwrap_error())
                )

        address = backend_instance['PrivateIpAddress']
        if self.use_public_ip:
            address = backend_instance['PublicIpAddress']

        return Ok(ProvisioningProgress(state=ProvisioningState.COMPLETE, pool_data=pool_data, address=address))

    @override
    def update_guest(
        self, logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, guest_request: GuestRequest
    ) -> Result[ProvisioningProgress, Failure]:
        pool_data = guest_request.pool_data.mine(self, AWSPoolData)

        # If there is a spot instance request, check its state. If it's complete, the pool data would be updated
        # with freshly known instance ID - next time we're asked for update, we would proceed to check the state
        # of this instance, no longer checking the spot request since `pool_data.instance_id` would be set by then.

        if pool_data.instance_id is None:
            return self._do_update_spot_instance(logger, guest_request)

        return self._do_update_instance(logger, session, guest_request)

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
        spot_instance_id = guest_request.pool_data.mine(self, AWSPoolData).spot_instance_id
        if spot_instance_id is None:
            # We are dealing with a non-spot instance that can't be terminated on demand by AWS
            return Ok(WatchdogState.COMPLETE)

        # Query specifically the state of the spot instance request to get more detailed data
        r_backend_spot_instance = self._query_backend_spot_instance(logger, spot_instance_id)

        if not is_successful(r_backend_spot_instance):
            return Error(r_backend_spot_instance.failure())

        backend_spot_instance = r_backend_spot_instance.unwrap()
        status = backend_spot_instance['Status']['Code']
        state = backend_spot_instance['State']

        if state in ('open', 'active'):
            # Guest is fine, nothing to report (yet?)
            return Ok(WatchdogState.CONTINUE)

        if state == 'cancelled' and status == 'instance-terminated-by-user':
            # This should be the expected final state of normal provisioning.
            return Ok(WatchdogState.COMPLETE)

        if status == 'instance-terminated-no-capacity':
            PoolMetrics.inc_error(self.poolname, AWSErrorCauses.SPOT_INSTANCE_TERMINATED_NO_CAPACITY)
        else:
            # All other transitions go here, including weird unexpected ones like
            # cancelled / request-canceled-and-instance-running)
            PoolMetrics.inc_error(self.poolname, AWSErrorCauses.SPOT_INSTANCE_TERMINATED_UNEXPECTEDLY)

        msg = 'spot instance terminated prematurely'
        guest_request.log_error_event(
            logger,
            transaction,
            msg,
            Failure(
                msg,
                guestname=guest_request.guestname,
                spot_instance_id=spot_instance_id,
                spot_instance_state=state,
                spot_instance_status=status,
                spot_instance_error=backend_spot_instance['Status']['Message'],
            ),
        )

        # Nothing else to watch here, termination reported, we're done
        return Ok(WatchdogState.COMPLETE)

    def _tag_resources(self, resource_ids: list[str], tags: Tags) -> Result[JSONType, Failure]:
        return self._aws_command(
            ['ec2', 'create-tags', '--resources', *resource_ids, '--tags', *_serialize_tags(tags)],
            json_output=False,
            commandname='aws.tag-resources',
        )

    def _should_use_spot_request(self, guest_request: GuestRequest) -> bool:
        spot_label_value = guest_request.user_data.get(KNOB_USE_SPOT_LABEL.value)

        if spot_label_value is not None:
            return normalize_bool_option(spot_label_value)

        return normalize_bool_option(self.pool_config.get('use-spot-request', False))

    @override
    @rewrap_to_gluetool
    def acquire_guest(
        self,
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        transaction: Transaction,
        guest_request: GuestRequest,
    ) -> _Result[ProvisioningProgress, Failure]:
        # Both spot and on-demand provisioning go through a single instance ResourceManager. For a spot request,
        # the resulting resource carries a spot_instance_id and no instance ID yet - update_guest then transitions
        # from the spot request to the actual instance, exactly as before.
        return (
            self.instance_resource_manager.acquire(logger, guest_request, session, transaction)
            .bind(
                lambda instance_outcome: _Ok(
                    ProvisioningProgress(
                        state=ProvisioningState.PENDING,
                        pool_data=AWSPoolData(
                            instance_id=instance_outcome.resource.id or None,
                            spot_instance_id=instance_outcome.resource.spot_instance_id,
                            security_group=instance_outcome.resource.security_group,
                            flavor_name=instance_outcome.resource.flavor_name,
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
                            pool_data=guest_request.pool_data.mine_or_none(self, AWSPoolData) or AWSPoolData(),
                            pool_failures=[failure],
                        )
                    )
                )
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

        pool_data = guest_request.pool_data.mine_or_none(self, AWSPoolData)

        if not pool_data:
            return Ok(None)

        resource_ids: list[AWSPoolResourcesIDs] = []

        # Prevent "double free" error by using a sequence: if we succeed freeing the instance,
        # we no longer try to free it in the case of retries, we'd focus on spot request only.
        if pool_data.instance_id is not None:
            resource_ids.append(AWSPoolResourcesIDs(instance_id=pool_data.instance_id))

        if pool_data.spot_instance_id is not None:
            resource_ids.append(AWSPoolResourcesIDs(spot_instance_id=pool_data.spot_instance_id))

        if pool_data.security_group is not None:
            resource_ids.append(AWSPoolResourcesIDs(security_group=pool_data.security_group))

        return self.dispatch_resource_cleanup(logger, transaction, *resource_ids, guest_request=guest_request)

    @override
    def fetch_pool_image_info(self) -> Result[list[AWSPoolImageInfo], Failure]:
        def _constructor(
            logger: gluetool.log.ContextAdapter, raw_image: BackendImage
        ) -> Iterator[Result[AWSPoolImageInfo, Failure]]:
            aws_boot_mode = cast(Optional[str], JQ_QUERY_IMAGE_SUPPORTED_BOOT_MODE.input(raw_image).first())

            arch = _aws_arch_to_arch(raw_image['Architecture'])

            created_at = self.timestamp_to_datetime(raw_image['CreationDate'])

            if not is_successful(created_at):
                yield Error(
                    Failure.from_failure(
                        'Could not convert timestamp', created_at.failure(), image=raw_image['ImageId']
                    )
                )

                return

            yield Ok(
                AWSPoolImageInfo(
                    # .Name is optional and may be undefined or missing - use .ImageId in such a case
                    name=raw_image.get('Name') or raw_image['ImageId'],
                    id=raw_image['ImageId'],
                    arch=arch,
                    boot=FlavorBoot(method=_aws_ami_boot_mode_to_boot_method(aws_boot_mode, arch))
                    if aws_boot_mode is not None
                    else FlavorBoot(),
                    ssh=PoolImageSSHInfo(),
                    supports_kickstart=False,
                    compatible=PoolImageCompatible(),
                    platform_details=raw_image['PlatformDetails'],
                    block_device_mappings=raw_image['BlockDeviceMappings'],
                    # some AMI lack this field, and we need to make sure it's really a boolean, not `null` or
                    # `None`
                    ena_support=raw_image.get('EnaSupport', False) or False,
                    boot_mode=aws_boot_mode,
                    created_at=created_at.unwrap(),
                )
            )

        return self._construct_pool_image_infos(self.logger, self._query_backend_images, _constructor)

    @override
    def fetch_pool_flavor_info(self) -> Result[list[AWSFlavor], Failure]:
        # See AWS docs: https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-instance-types.html

        r_capabilities = self.capabilities()

        if not is_successful(r_capabilities):
            return Error(r_capabilities.failure())

        capabilities = r_capabilities.unwrap()

        # Here we covert instance types retrieved from API into flavors. We take a look at architectures
        # supported by instance type, and create distinct flavors for each architecture. That way, we can
        # have pools supporting more than one architecture, and let Artemis match flavors and requestes
        # based on their attributes, not because maintainers "hide" the instance types with wrong parameters.
        def _constructor(
            logger: gluetool.log.ContextAdapter, raw_flavor: dict[str, Any]
        ) -> Iterator[Result[AWSFlavor, Failure]]:
            for arch in cast(APIInstanceTypeProcessorInfo, raw_flavor['ProcessorInfo'])['SupportedArchitectures']:
                artemis_arch = _aws_arch_to_arch(arch)

                if not capabilities.supports_arch(artemis_arch):
                    continue

                try:
                    boot_methods: list[FlavorBootMethodType] = [
                        _aws_boot_mode_to_boot_method(boot_method)
                        for boot_method in JQ_QUERY_FLAVOR_SUPPORTED_BOOT_MODES.input(raw_flavor).all()
                    ]

                except Exception as exc:
                    yield Error(Failure.from_exc('malformed flavor description', exc))

                    return

                vcpus = int(raw_flavor['VCpuInfo']['DefaultVCpus'])
                cores = int(raw_flavor['VCpuInfo']['DefaultCores'])
                threads_per_core = int(raw_flavor['VCpuInfo']['DefaultThreadsPerCore'])

                network = FlavorNetworks([FlavorNetwork(type='eth')])

                nic_limit = raw_flavor['NetworkInfo']['MaximumNetworkInterfaces']

                if nic_limit > 1:
                    network.items += [FlavorNetwork(type='eth', is_expansion=True, max_additional_items=nic_limit - 1)]

                nested_virtualization_support = 'nested-virtualization' in (
                    raw_flavor.get('ProcessorInfo', {}).get('SupportedFeatures') or []
                )

                yield Ok(
                    AWSFlavor(
                        name=raw_flavor['InstanceType'],
                        id=raw_flavor['InstanceType'],
                        arch=artemis_arch,
                        boot=FlavorBoot(method=boot_methods),
                        cpu=FlavorCpu(
                            cores=cores,
                            threads=cores * threads_per_core,
                            processors=vcpus,
                            threads_per_core=threads_per_core,
                        ),
                        network=network,
                        # memory is reported in MB
                        memory=UNITS.Quantity(int(raw_flavor['MemoryInfo']['SizeInMiB']), UNITS.mebibytes),
                        virtualization=FlavorVirtualization(
                            hypervisor=raw_flavor.get('Hypervisor'),
                            is_virtualized=bool(raw_flavor.get('Hypervisor', '').lower() in AWS_VM_HYPERVISORS),
                            is_supported=True if nested_virtualization_support else None,
                        ),
                        ena_support=raw_flavor.get('NetworkInfo', {}).get('EnaSupport', 'unsupported'),
                        nested_virtualization_support=nested_virtualization_support,
                    )
                )

        return self._construct_pool_flavor_infos(
            self.logger, self._query_backend_flavors, lambda raw_flavor: raw_flavor['InstanceType'], _constructor
        )

    def fetch_pool_resources_metrics(
        self, logger: gluetool.log.ContextAdapter
    ) -> Result[PoolResourcesMetrics, Failure]:
        subnet_id = self.pool_config['subnet-id']

        r_resources = super().fetch_pool_resources_metrics(logger)

        if r_resources.is_error:
            return Error(r_resources.unwrap_error())

        resources = r_resources.unwrap()

        # Resource usage - instances and flavors
        def _fetch_instances(logger: gluetool.log.ContextAdapter) -> Result[list[dict[str, Any]], Failure]:
            # Count only instance using our subnet
            r = self._aws_command(
                ['ec2', 'describe-instances', '--filter', f'Name=subnet-id,Values={subnet_id}'],
                commandname='aws.ec2-describe-instances',
            )

            if r.is_error:
                return Error(Failure.from_failure('failed to fetch instance information', r.unwrap_error()))

            return Ok(list(JQ_QUERY_POOL_INSTANCES.input(r.unwrap()).all()))

        def _update_instance_usage(
            logger: gluetool.log.ContextAdapter,
            usage: PoolResourcesUsage,
            raw_instance: dict[str, Any],
            flavor: Optional[Flavor],
        ) -> Result[None, Failure]:
            assert usage.cores is not None  # narrow type
            assert usage.memory is not None  # narrow type

            usage.inc_instances(raw_instance.get('State', {}).get('Name'))

            if flavor is not None:
                usage.cores += flavor.cpu.cores or 0
                usage.memory += flavor.memory.to('bytes').magnitude if flavor.memory is not None else 0

                if flavor.name not in usage.flavors:
                    usage.flavors[flavor.name] = 0

                usage.flavors[flavor.name] += 1

            return Ok(None)

        r_instances_usage = self.do_fetch_pool_resources_metrics_flavor_usage(
            logger,
            resources.usage,
            _fetch_instances,
            lambda raw_instance: raw_instance['InstanceType'],
            _update_instance_usage,
        )

        if r_instances_usage.is_error:
            return Error(r_instances_usage.unwrap_error())

        # Inspect the subnet
        r_subnet = self._aws_command(
            ['ec2', 'describe-subnets', '--filter', f'Name=subnet-id,Values={subnet_id}'],
            commandname='aws.ec2-describe-subnets',
        )

        if r_subnet.is_error:
            return Error(Failure.from_failure('failed to fetch subnet information', r_subnet.unwrap_error()))

        # Extract the total number of IPs...
        cidr = JQ_QUERY_SUBNET_CIDR.input(r_subnet.unwrap()).first()
        network = ipaddress.ip_network(cidr)

        # drop network address and broadcast
        resources.limits.networks[subnet_id] = PoolNetworkResources(addresses=network.num_addresses - 2)

        # .. and usage - AWS reports "available", but we want "usage", really.
        available_ips = JQ_QUERY_SUBNET_AVAILABLE_IPS.input(r_subnet.unwrap()).first()

        resources.usage.networks[subnet_id] = PoolNetworkResources(
            addresses=resources.limits.networks[subnet_id].addresses - available_ips
        )

        return Ok(resources)

    def _fetch_guest_console_blob(
        self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest
    ) -> Result[Union[tuple[None, None], tuple[datetime.datetime, Optional[str]]], Failure]:
        pool_data = guest_request.pool_data.mine(self, AWSPoolData)

        # This can actually happen, spot instances may take some time to get the instance ID.
        if pool_data.instance_id is None:
            return Ok((None, None))

        r_output = self._aws_command(
            ['ec2', 'get-console-output', '--instance-id', pool_data.instance_id, '--latest'],
            commandname='aws.ec2-get-console-output',
        )

        if r_output.is_error:
            # Try once again without `--latest` which is supported with Nitro only. We do not track which which flavor
            # or hypervisor we're using.
            r_output = self._aws_command(
                ['ec2', 'get-console-output', '--instance-id', pool_data.instance_id],
                commandname='aws.ec2-get-console-output',
            )

            if r_output.is_error:
                return Error(Failure.from_failure('failed to fetch console output', r_output.unwrap_error()))

        output = cast(dict[str, str], r_output.unwrap())

        timestamp = self.timestamp_to_datetime(output['Timestamp'])
        if not is_successful(timestamp):
            return Error(
                Failure.from_failure(
                    'Could not parse timestamp while fetching console blob',
                    timestamp.failure(),
                    instance=pool_data.instance_id,
                )
            )

        console_output = output.get('Output')

        return Ok((timestamp.unwrap(), console_output))

    @guest_log_updater('aws', 'console:dump', GuestLogContentType.BLOB)  # type: ignore[arg-type]
    def _update_guest_log_console_dump_blob(
        self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest, guest_log: GuestLog
    ) -> Result[GuestLogUpdateProgress, Failure]:
        """
        Update console.dump/blob guest log.

        See [1] for console access details.

        [1] https://docs.aws.amazon.com/cli/latest/reference/ec2/get-console-output.html
        """

        r_output = self._fetch_guest_console_blob(logger, guest_request)

        if r_output.is_error:
            return Error(r_output.unwrap_error())

        timestamp, output = r_output.unwrap()

        progress = GuestLogUpdateProgress.from_snapshot(
            logger,
            guest_log,
            timestamp,
            output,
            lambda guest_log, timestamp, content, content_hash: timestamp in guest_log.blob_timestamps,
        )

        return Ok(progress)

    @guest_log_updater('aws', 'console:interactive', GuestLogContentType.URL)  # type: ignore[arg-type]
    def _update_guest_log_console_url(
        self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest, guest_log: GuestLog
    ) -> Result[GuestLogUpdateProgress, Failure]:
        """
        Update console.interactive/url guest log.
        """

        pool_data = guest_request.pool_data.mine(self, AWSPoolData)

        # This can actually happen, spot instances may take some time to get the instance ID.
        if pool_data.instance_id is None:
            return Ok(GuestLogUpdateProgress(state=GuestLogState.PENDING))

        # In AWS case only logged in users can access the console (1 session a time). The url has fixed format
        # depending on instance_id only, let's just generate it for every instance.
        output = KNOB_CONSOLE_INTERACTIVE_URL.value.format(instance_id=pool_data.instance_id)  # noqa: FS002

        return Ok(GuestLogUpdateProgress(state=GuestLogState.COMPLETE, url=output))

    @override
    def trigger_reboot(self, logger: gluetool.log.ContextAdapter, guest_request: GuestRequest) -> Result[None, Failure]:
        pool_data = guest_request.pool_data.mine_or_none(self, AWSPoolData)

        if not pool_data:
            return Ok(None)

        if pool_data.instance_id is None:
            return Error(Failure('failed to trigger instance reboot without instance ID'))

        r = self._aws_command(
            ['ec2', 'reboot-instances', '--instance-ids', pool_data.instance_id],
            json_output=False,
            commandname='awc.ec2-reboot-instance',
        )

        if r.is_error:
            return Error(Failure.from_failure('failed to trigger instance reboot', r.unwrap_error()))

        return Ok(None)

    # The following are necessary implementations of abstract methods the driver does not have use for. They are
    # required, but we will remove them in the future.
    @override
    def acquire_console_url(
        self, logger: gluetool.log.ContextAdapter, guest: GuestRequest
    ) -> Result[ConsoleUrlData, Failure]:
        return Error(Failure('unsupported driver method', poolname=self.poolname, method='acquire_console_url'))


PoolDriver._drivers_registry['aws'] = AWSDriver
