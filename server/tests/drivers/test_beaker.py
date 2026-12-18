# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import datetime
import pathlib
import textwrap
from typing import Any, Optional
from unittest.mock import MagicMock

import bs4
import gluetool.utils
import jinja2.sandbox
import pytest
import sqlalchemy.orm.session
from gluetool.log import ContextAdapter
from gluetool.result import Ok

import tft.artemis
import tft.artemis.db
import tft.artemis.drivers
import tft.artemis.drivers.beaker
import tft.artemis.environment
import tft.artemis.guest
import tft.artemis.tasks

from .. import MockPatcher


def parse_spec(text: str) -> Any:
    return gluetool.utils.from_yaml(textwrap.dedent(text))


def parse_env(text: str) -> tft.artemis.environment.Environment:
    return tft.artemis.environment.Environment.unserialize(gluetool.utils.from_yaml(textwrap.dedent(text)))


def parse_hw(text: str) -> tft.artemis.environment.ConstraintBase:
    r_constraint = tft.artemis.environment.constraints_from_environment_requirements(
        gluetool.utils.from_yaml(textwrap.dedent(text))
    )

    assert r_constraint.is_ok

    return r_constraint.unwrap()


@pytest.fixture(name='dummy_guest_request')
def fixture_dummy_guest_request(name: str = 'dummy_guest_request') -> MagicMock:
    environment = tft.artemis.environment.Environment(
        hw=tft.artemis.environment.HWRequirements(arch='x86_64'),
        os=tft.artemis.environment.OsRequirements(compose='dummy-compose'),
        kickstart=tft.artemis.environment.Kickstart(),
    )

    return MagicMock(
        name=name,
        guestname='dummy_guest',
        environment=environment,
        serialize=lambda: {
            'name': name,
            'guestname': 'dummy_guest',
            'environment': environment.serialize(),
        },
    )


@pytest.fixture(name='dummy_image_info')
def fixture_dummy_image_info(name: str = 'dummy-compose', variant: str = 'dummy-variant') -> MagicMock:
    return MagicMock(
        name=name,
        id=name,
        arch=None,
        boot=tft.artemis.environment.FlavorBoot(),
        ssh=tft.artemis.drivers.PoolImageSSHInfo(),
        supports_kickstart=True,
        variant=variant,
        bootc_image=None,
        serialize=lambda: {
            'name': name,
            'id': name,
            'arch': None,
            'supports_kickstart': True,
            'variant': variant,
            'bootc_image': None,
        },
    )


@pytest.fixture(name='pool')
def fixture_pool(logger: ContextAdapter) -> tft.artemis.drivers.beaker.BeakerDriver:
    pool_config = """
    ---

    hw-constraints:
      boot:
        method:
          translations:
            - operator: contains
              value: bios
              element: |
                <key_value key="NETBOOT_METHOD" op="!=" value="efigrub"/>

            - operator: not contains
              value: bios
              element: |
                <key_value key="NETBOOT_METHOD" op="=" value="efigrub"/>

            - operator: contains
              value: uefi
              element: |
                <key_value key="NETBOOT_METHOD" op="=" value="efigrub"/>

            - operator: not contains
              value: uefi
              element: |
                <key_value key="NETBOOT_METHOD" op="!=" value="efigrub"/>
      compatible:
        distro:
          translations:
            - operator: contains
              value: rhel-6
              element: |
                <compatible_with_distro arch="{{ ENVIRONMENT.hw.arch }}" osmajor="RedHatEnterpriseLinux6"/>

            - operator: contains
              value: rhel-7
              element: |
                <compatible_with_distro arch="{{ ENVIRONMENT.hw.arch }}" osmajor="RedHatEnterpriseLinux7"/>

            - operator: contains
              value: rhel-8
              element: |
                <compatible_with_distro arch="{{ ENVIRONMENT.hw.arch }}" osmajor="RedHatEnterpriseLinux8"/>

            - operator: contains
              value: rhel-9
              element: |
                <compatible_with_distro arch="{{ ENVIRONMENT.hw.arch }}" osmajor="RedHatEnterpriseLinux9"/>
      virtualization:
        is_supported:
          translations:
              - operator: '=='
                value: false
                element: '<not><and><key_value key="HVM" op="=" value="1"/><system_type value="Machine"/></and></not>'

              - operator: '=='
                value: true
                element: '<and><key_value key="HVM" op="=" value="1"/><system_type value="Machine"/></and>'
        is_virtualized:
          translations:
              - operator: '=='
                value: false
                element: '<system><hypervisor op="==" value="" /></system>'

              - operator: '=='
                value: true
                element: '<system><hypervisor op="!=" value="" /></system>'
        hypervisor:
          translations:
              - operator: '=='
                value: kvm
                element: '<system><hypervisor op="==" value="KVM" /></system>'

              - operator: '!='
                value: kvm
                element: '<system><hypervisor op="!=" value="KVM" /></system>'

              - operator: '=='
                value: xen
                element: '<system><hypervisor op="==" value="XEN" /></system>'

              - operator: '!='
                value: xen
                element: '<system><hypervisor op="!=" value="XEN" /></system>'

              - operator: '=='
                value: powerkvm
                element: '<system><hypervisor op="==" value="PowerKVM" /></system>'

              - operator: '!='
                value: powerkvm
                element: '<system><hypervisor op="!=" value="PowerKVM" /></system>'

              - operator: '=='
                value: powervm
                element: '<system><hypervisor op="==" value="PowerVM" /></system>'

              - operator: '!='
                value: powervm
                element: '<system><hypervisor op="!=" value="PowerVM" /></system>'

              - operator: '=='
                value: hyperv
                element: '<system><hypervisor op="==" value="HyperV" /></system>'

              - operator: '!='
                value: hyperv
                element: '<system><hypervisor op="!=" value="HyperV" /></system>'

              - operator: '=='
                value: vmware
                element: '<system><hypervisor op="==" value="VMWare" /></system>'

              - operator: '!='
                value: vmware
                element: '<system><hypervisor op="!=" value="VMWare" /></system>'
      iommu:
        model_name:
          translations:
            - operator: '=='
              value: intel
              element: |
                <and>
                 <system><hypervisor op="==" value="" /></system>
                 <cpu><vendor op="==" value="GenuineIntel" /></cpu>
                </and>

            - operator: '=='
              value: amd
              element: |
                <and>
                 <system><hypervisor op="==" value="" /></system>
                 <cpu><vendor op="==" value="AuthenticAMD" /></cpu>
                </and>
    """

    return tft.artemis.drivers.beaker.BeakerDriver(logger, 'beaker', parse_spec(pool_config))


@pytest.mark.parametrize(
    ('env', 'expected'),
    [
        (
            """
        ---

        hw:
          arch: x86_64

        os:
          compose: dummy-compose

        kickstart: {}
        """,
            """
        <system>
         <arch op="==" value="x86_64"/>
        </system>
        """,
        ),
        (
            """
        ---

        hw:
          arch: x86_64
          constraints:
            cpu:
              processors: 8

        os:
          compose: dummy-compose
        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <cpu>
          <processors op="==" value="8"/>
         </cpu>
        </and>
        """,
        ),
        (
            """
        ---
        hw:
          arch: x86_64
          constraints:
            network:
              - type: eth
              - type: eth
              - type: eth
        os:
          compose: dummy-compose
        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <key_value key="NR_ETH" op="&gt;=" value="3"/>
        </and>
        """,
        ),
        (
            """
        ---
        hw:
          arch: x86_64
          constraints:
            network:
              - type: eth
              - type: nosuchinterface
        os:
          compose: dummy-compose
        kickstart: {}
        """,
            'failure\n\n'
            "constraint: '[network[1].type == nosuchinterface]'\n"
            'constraint_name: network[1].type\nmessage: only eth networks are supported for beaker constraints\n'
            'recoverable: true\n'
            'fail_guest_request: true',
        ),
        (
            """
        ---

        hw:
            arch: x86_64
            constraints:
                tpm:
                    version: "2.0"
        os:
          compose: dummy-compose
        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <key_value key="TPM" op="==" value="2.0"/>
        </and>
        """,
        ),
        (
            """
        ---

        hw:
            arch: x86_64
            constraints:
                tpm:
                    version: ">= 2"
        os:
          compose: dummy-compose
        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <key_value key="TPM" op="&gt;=" value="2"/>
        </and>
        """,
        ),
        (
            """
        ---
        hw:
          arch: x86_64
          constraints:
            compatible:
                distro:
                    - rhel-9
        os:
          compose: dummy-compose
        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <system>
          <compatible_with_distro arch="x86_64" osmajor="RedHatEnterpriseLinux9"/>
         </system>
        </and>
        """,
        ),
        (
            """
        ---
        hw:
          arch: x86_64
          constraints:
            compatible:
                distro:
                    - rhel-8
                    - rhel-9
        os:
          compose: dummy-compose
        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <and>
          <system>
           <compatible_with_distro arch="x86_64" osmajor="RedHatEnterpriseLinux8"/>
          </system>
          <system>
           <compatible_with_distro arch="x86_64" osmajor="RedHatEnterpriseLinux9"/>
          </system>
         </and>
        </and>
        """,
        ),
        (
            """
        ---
        hw:
          arch: x86_64
          constraints:
            boot:
              method: bios
            network:
              - type: eth
              - type: eth
        os:
          compose: dummy-compose

        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <and>
          <key_value key="NETBOOT_METHOD" op="!=" value="efigrub"/>
          <key_value key="NR_ETH" op="&gt;=" value="2"/>
         </and>
        </and>
        """,
        ),
        (
            """
        ---
        hw:
          arch: x86_64
          constraints:
            system:
              model-name: "Power9"
        os:
          compose: dummy-compose
        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <system>
          <model op="==" value="Power9"/>
         </system>
        </and>
        """,
        ),
        (
            """
        hw:
            arch: "x86_64"
            constraints:
                boot:
                    method: bios
                compatible:
                    distro:
                        - rhel-7
                        - rhel-8
                cpu:
                    # sockets: 1
                    cores: 2
                    # threads: 8
                    cores-per-thread: 2
                    # threads-per-core: 4
                    processors: 8
                    model: 62
                    model-name: "Haswell"
                    family: 6
                    # family-name: Skylake
                    flag:
                      - avx
                      - avx2
                      - "!= smep"
                    vendor-name: GenuineIntel
                disk:
                    - size: 40 GiB
                    - size: 120 GiB
                memory: 8 GiB
                network:
                    - type: eth
                    - type: eth
                tpm:
                    version: "2.0"
                beaker:
                    pool: "kernel-hw"
                    panic-watchdog: true
                virtualization:
                    is-supported: true
                    is-virtualized: false
                    hypervisor: xen
                iommu:
                    is-supported: true
                    model-name: intel
        os:
          compose: dummy-compose

        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <and>
          <key_value key="NETBOOT_METHOD" op="!=" value="efigrub"/>
          <and>
           <system>
            <compatible_with_distro arch="x86_64" osmajor="RedHatEnterpriseLinux7"/>
           </system>
           <system>
            <compatible_with_distro arch="x86_64" osmajor="RedHatEnterpriseLinux8"/>
           </system>
          </and>
          <and>
           <cpu>
            <processors op="==" value="8"/>
           </cpu>
           <cpu>
            <cores op="==" value="2"/>
           </cpu>
           <cpu>
            <model op="==" value="62"/>
           </cpu>
           <cpu>
            <family op="==" value="6"/>
           </cpu>
           <cpu>
            <model_name op="==" value="Haswell"/>
           </cpu>
           <cpu>
            <vendor op="==" value="GenuineIntel"/>
           </cpu>
           <and>
            <cpu>
             <flag op="==" value="avx"/>
            </cpu>
            <cpu>
             <flag op="==" value="avx2"/>
            </cpu>
            <cpu>
             <flag op="!=" value="smep"/>
            </cpu>
           </and>
          </and>
          <system>
           <memory op="==" value="8192"/>
          </system>
          <and>
           <and>
            <disk>
             <size op="==" value="42949672960"/>
            </disk>
            <key_value key="NR_DISKS" op="&gt;=" value="2"/>
           </and>
           <and>
            <disk>
             <size op="==" value="128849018880"/>
            </disk>
            <key_value key="NR_DISKS" op="&gt;=" value="2"/>
           </and>
          </and>
          <and>
           <and>
            <system>
             <hypervisor op="==" value=""/>
            </system>
            <cpu>
             <vendor op="==" value="GenuineIntel"/>
            </cpu>
           </and>
           <key_value key="VIRT_IOMMU" op="==" value="1"/>
          </and>
          <key_value key="NR_ETH" op="&gt;=" value="2"/>
          <key_value key="TPM" op="==" value="2.0"/>
          <and>
           <system>
            <hypervisor op="==" value=""/>
           </system>
           <and>
            <key_value key="HVM" op="=" value="1"/>
            <system_type value="Machine"/>
           </and>
           <system>
            <hypervisor op="==" value="XEN"/>
           </system>
          </and>
          <pool value="kernel-hw"/>
         </and>
        </and>
        """,
        ),
        (
            """
        ---
        hw:
          arch: x86_64
          constraints:
            device:
              driver: ahci
        os:
          compose: dummy-compose

        kickstart: {}
        """,
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <key_value key="MODULE" op="==" value="ahci"/>
        </and>
        """,
        ),
    ],
    ids=[
        'simple-arch',
        'cpu.processors',
        'multiple-nics',
        'multiple-nics-bad-interface',
        'tpm-2.0',
        'tpm-at-least-2',
        'compatible-single',
        'compatible-multiple',
        'multiple-nics-and-bios',
        'system.model-name',
        'maximal-constraint',
        'device-driver',
    ],
)
def test_environment_to_beaker_filter(
    dummy_guest_request: MagicMock, pool: tft.artemis.drivers.beaker.BeakerDriver, env: str, expected: str
) -> None:
    environment = parse_env(env)

    r_beaker_filter = tft.artemis.drivers.beaker.environment_to_beaker_filter(environment, dummy_guest_request, pool)

    should_fail = expected.startswith('failure')
    if not should_fail:
        assert r_beaker_filter.is_ok

        assert r_beaker_filter.unwrap().prettify().strip() == textwrap.dedent(expected).strip()

    else:
        assert r_beaker_filter.is_error

        assert str(r_beaker_filter.unwrap_error()) == expected


@pytest.mark.parametrize(
    ('avoid_groups', 'expected'),
    [
        ([], '<and/>'),
        (
            ['dummy-group-1', 'dummy-group-2', 'dummy-group-3'],
            '<and><group op="!=" value="dummy-group-1"/><group op="!=" value="dummy-group-2"/><group op="!=" value="dummy-group-3"/></and>',  # noqa: E501
        ),
    ],
    ids=['no-avoid-group', 'avoid-groups'],
)
def test_groups_to_beaker_filter(avoid_groups: list[str], expected: str) -> None:
    r_beaker_filter = tft.artemis.drivers.beaker.groups_to_beaker_filter(avoid_groups)

    assert r_beaker_filter.is_ok

    beaker_filter = r_beaker_filter.unwrap()

    assert str(beaker_filter) == expected


@pytest.mark.parametrize(
    ('avoid_hostnames', 'expected'),
    [
        ([], '<and/>'),
        (
            ['dummy-hostname-1', 'dummy-hostname-2', 'dummy-hostname-3'],
            '<and><hostname op="!=" value="dummy-hostname-1"/><hostname op="!=" value="dummy-hostname-2"/><hostname op="!=" value="dummy-hostname-3"/></and>',  # noqa: E501
        ),
    ],
    ids=['no-hostnames', 'with-avoid-hostnames'],
)
def test_hostnames_to_beaker_filter(avoid_hostnames: list[str], expected: str) -> None:
    r_beaker_filter = tft.artemis.drivers.beaker.hostnames_to_beaker_filter(avoid_hostnames)

    assert r_beaker_filter.is_ok

    beaker_filter = r_beaker_filter.unwrap()

    assert str(beaker_filter) == expected


@pytest.mark.parametrize(
    ('filters', 'expected'),
    [
        ([], '<and/>'),
        (
            ['<A/>', '<B/>', '<C/>', '<and><D/><E/></and>', '<or><F/><G/></or>'],
            '<and><A/><B/><C/><D/><E/><or><F/><G/></or></and>',
        ),
        (
            ['<and><A/><B/></and>', '<C/>', '<and><D/><E/></and>', '<or><F/><G/></or>'],
            '<and><A/><B/><C/><D/><E/><or><F/><G/></or></and>',
        ),
        (
            ['<or><A/><B/></or>', '<C/>', '<and><D/><E/></and>', '<or><F/><G/></or>'],
            '<and><or><A/><B/></or><C/><D/><E/><or><F/><G/></or></and>',
        ),
    ],
    ids=['no-filters', 'filters', 'filter-with-and', 'filter-with-or'],
)
def test_merge_beaker_filters(filters: list[str], expected: str) -> None:
    r_final_filter = tft.artemis.drivers.beaker.merge_beaker_filters(
        [bs4.BeautifulSoup(a_filter, 'xml').contents[0] for a_filter in filters]  # type: ignore[misc]
    )

    assert r_final_filter.is_ok

    final_filter = r_final_filter.unwrap()

    assert str(final_filter) == expected


def test_create_kickstart_template(
    mockpatch: MockPatcher,
    tmp_path: pathlib.Path,
    dummy_image_info: MagicMock,
    pool: tft.artemis.drivers.beaker.BeakerDriver,
) -> None:
    # TFT-4430: Beaker ignores `<ks_append/>` snippets of a recipe with a custom `<kickstart/>` template.
    snippets = [
        'part / --fstype=xfs --grow --ondisk="mpatha"',
        '%pre --log=/dev/console\necho "{{ not rendered }}" \'%}\'\n%end',
        'rootpw \\ünicode',
    ]

    kickstart = tft.artemis.environment.Kickstart(
        **{'script': snippets[0], 'pre-install': snippets[1], 'post-install': snippets[2]}
    )

    template_filepath = tmp_path / 'kickstart.ks'
    template_filepath.write_text("text\n{{ ks_appends|join('\\n') }}\nreboot\n", encoding='utf-8')

    mockpatch(tft.artemis.drivers.beaker.KNOB_KICKSTART_TEMPLATE_BOOTC_FILEPATH, 'get_value').return_value = Ok(
        str(template_filepath)
    )

    dummy_image_info.bootc_image = 'registry.example.com/rhel-bootc:dummy'

    r_template = pool._create_kickstart_template(kickstart, dummy_image_info)

    assert r_template.is_ok

    template = r_template.unwrap()

    assert template is not None

    # Beaker renders custom templates with a sandboxed environment, passing an empty `ks_appends` list.
    rendered = jinja2.sandbox.SandboxedEnvironment(trim_blocks=True).from_string(template).render(ks_appends=[])

    assert rendered.strip() == '\n'.join(['text', *snippets, 'reboot'])


def test_create_kickstart_template_not_bootc(
    dummy_image_info: MagicMock,
    pool: tft.artemis.drivers.beaker.BeakerDriver,
) -> None:
    r_template = pool._create_kickstart_template(
        tft.artemis.environment.Kickstart(script='part / --grow'), dummy_image_info
    )

    assert r_template.is_ok
    assert r_template.unwrap() is None


@pytest.mark.parametrize(
    ('env', 'avoid_groups', 'avoid_hostnames', 'expected'),
    [
        (
            """
        ---

        hw:
          arch: x86_64

        os:
          compose: dummy-compose

        kickstart: {}
        """,
            [],
            [],
            None,
        ),
        (
            """
        ---

        hw:
          arch: x86_64
          constraints:
            memory: ">= 8 GiB"

        os:
          compose: dummy-compose

        kickstart: {}
        """,
            [],
            [],
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <system>
          <memory op="&gt;=" value="8192"/>
         </system>
        </and>
        """,
        ),
        (
            """
        ---

        hw:
          arch: x86_64
          constraints:
            memory: ">= 8 GiB"

        os:
          compose: dummy-compose

        kickstart: {}
        """,
            ['dummy-group-1', 'dummy-group-2'],
            ['dummy-hostname-1', 'dummy-hostname-2'],
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <system>
          <memory op="&gt;=" value="8192"/>
         </system>
         <group op="!=" value="dummy-group-1"/>
         <group op="!=" value="dummy-group-2"/>
         <hostname op="!=" value="dummy-hostname-1"/>
         <hostname op="!=" value="dummy-hostname-2"/>
        </and>
        """,
        ),
        (
            """
        ---

        hw:
          arch: x86_64
          constraints:
            hostname: dummy.host.com

        os:
          compose: dummy-compose

        kickstart: {}
        """,
            [],
            [],
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <hostname op="==" value="dummy.host.com"/>
        </and>
        """,
        ),
        (
            """
        ---

        hw:
          arch: x86_64
          constraints:
            hostname: '~ dummy..*.com'

        os:
          compose: dummy-compose

        kickstart: {}
        """,
            [],
            [],
            """
        <and>
         <system>
          <arch op="==" value="x86_64"/>
         </system>
         <hostname op="like" value="dummy.%.com"/>
        </and>
        """,
        ),
    ],
    ids=[
        'simple-arch',
        'arch-and-constraints',
        'arch-and-constraints-and-avoid-groups-and-hostnames',
        'hostname',
        'hostname-match',
    ],
)
def test_create_beaker_filter(
    dummy_guest_request: MagicMock,
    pool: tft.artemis.drivers.beaker.BeakerDriver,
    env: str,
    avoid_groups: list[str],
    avoid_hostnames: list[str],
    expected: Optional[str],
) -> None:
    environment = parse_env(env)

    r_filter = tft.artemis.drivers.beaker.create_beaker_filter(
        environment, dummy_guest_request, pool, avoid_groups, avoid_hostnames
    )

    assert r_filter.is_ok

    filter_ = r_filter.unwrap()

    if filter_ is None:
        assert filter_ is expected

    else:
        assert expected

        assert filter_.prettify().strip() == textwrap.dedent(expected).strip()


@pytest.mark.parametrize(
    ('pool_config', 'expected'),
    [({}, []), ({'avoid-groups': ['dummy-group-1', 'dummy-group-2']}, ['dummy-group-1', 'dummy-group-2'])],
    ids=['no-groups', 'with-groups'],
)
def test_avoid_groups(logger: ContextAdapter, pool_config: dict[str, Any], expected: list[str]) -> None:
    pool = tft.artemis.drivers.beaker.BeakerDriver(logger, 'beaker', pool_config)

    r_avoid_groups = pool.avoid_groups

    assert r_avoid_groups.is_ok
    assert r_avoid_groups.unwrap() == expected


@pytest.mark.parametrize(
    ('cached_data', 'expected'),
    [
        ({}, []),
        (
            {
                'group-1': tft.artemis.drivers.beaker.AvoidGroupHostnames(
                    'group-1', ['dummy-hostname-1', 'dummy-hostname-2']
                ),
                'group-2': tft.artemis.drivers.beaker.AvoidGroupHostnames('group-2', ['dummy-hostname-2']),
            },
            ['dummy-hostname-1', 'dummy-hostname-2', 'dummy-hostname-2'],
        ),
    ],
    ids=['no-groups', 'with-groups'],
)
def test_avoid_hostnames(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    cached_data: dict[str, tft.artemis.drivers.beaker.AvoidGroupHostnames],
    expected: list[str],
) -> None:
    pool = tft.artemis.drivers.beaker.BeakerDriver(logger, 'beaker', cached_data)
    mockpatch(pool, 'get_avoid_groups_hostnames').return_value = Ok(cached_data)

    r_avoid_hostnames = pool.avoid_hostnames

    if r_avoid_hostnames.is_error:
        r_avoid_hostnames.unwrap_error().handle(logger)

    assert r_avoid_hostnames.is_ok
    assert r_avoid_hostnames.unwrap() == expected


@pytest.mark.parametrize(
    ('env', 'expected'),
    [
        (
            """
        ---

        hw:
          arch: x86_64

        os:
          compose: dummy-compose

        kickstart:
          kernel-options: "ksdevice=eth1"
          kernel-options-post: quiet
          script: |
            lang en_US.UTF-8
            keyboard us
          metadata: |
            "no-autopart harness=restraint"
          pre-install: |
            %pre --log=/tmp/kickstart_pre.log
            echo "Pre-install ks script"
            %end
          post-install: |
            %post --nochroot
            umount --recursive /mnt/sysimage
            %end
        """,
            [
                '--kernel-options',
                'ksdevice=eth1',
                '--kernel-options-post',
                'quiet',
                '--ks-meta',
                '"no-autopart harness=restraint"\n',
                '--ks-append',
                'lang en_US.UTF-8\nkeyboard us\n',
                '--ks-append',
                '%pre --log=/tmp/kickstart_pre.log\necho "Pre-install ks script"\n%end\n',
                '--ks-append',
                '%post --nochroot\numount --recursive /mnt/sysimage\n%end\n',
            ],
        ),
    ],
    ids=[
        'full-ks',
    ],
)
def test_bkr_ks_options(pool: tft.artemis.drivers.beaker.BeakerDriver, env: str, expected: list[str]) -> None:
    environment = parse_env(env)

    r_wow_options = tft.artemis.drivers.beaker.BeakerDriver._create_bkr_kickstart_options(pool, environment.kickstart)

    assert r_wow_options == expected

    # With a custom kickstart template, the snippets are part of the template instead.
    r_wow_options = tft.artemis.drivers.beaker.BeakerDriver._create_bkr_kickstart_options(
        pool, environment.kickstart, ks_appends=False
    )

    assert r_wow_options == expected[: expected.index('--ks-append')]


@pytest.mark.parametrize(
    ('env', 'expected'),
    [
        (
            """
        ---

        hw:
          arch: x86_64

          constraints: {}

        os:
          compose: dummy-compose

        kickstart: {}
        """,
            [
                'workflow-simple',
                '--dry-run',
                '--prettyxml',
                '--distro',
                'dummy-compose',
                '--arch',
                'x86_64',
                '--task',
                '/distribution/reservesys',
                '--taskparam',
                'RESERVETIME=86400',
                '--variant',
                'dummy-variant',
                '--ignore-panic',
                '--whiteboard',
                '[artemis] [undefined-deployment] dummy_guest',
            ],
        ),
        (
            """
        ---

        hw:
          arch: x86_64

          constraints:
            beaker:
              panic-watchdog: true

        os:
          compose: dummy-compose

        kickstart: {}
        """,
            [
                'workflow-simple',
                '--dry-run',
                '--prettyxml',
                '--distro',
                'dummy-compose',
                '--arch',
                'x86_64',
                '--task',
                '/distribution/reservesys',
                '--taskparam',
                'RESERVETIME=86400',
                '--variant',
                'dummy-variant',
                '--whiteboard',
                '[artemis] [undefined-deployment] dummy_guest',
            ],
        ),
    ],
    ids=[
        'default',
        'enable-panic-watchdog',
    ],
)
def test_bkr_wow_options(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    session: sqlalchemy.orm.session.Session,
    dummy_guest_request: MagicMock,
    dummy_image_info: MagicMock,
    pool: tft.artemis.drivers.beaker.BeakerDriver,
    env: str,
    expected: list[str],
) -> None:
    environment = parse_env(env)
    dummy_guest_request.environment = environment
    mockpatch(tft.artemis.drivers.beaker.BeakerDriver, 'get_guest_tags').return_value = Ok({})

    r_wow_options = tft.artemis.drivers.beaker.BeakerDriver._create_wow_options(
        pool, logger, session, dummy_guest_request, dummy_image_info
    )

    assert not r_wow_options.is_error

    assert r_wow_options.unwrap() == expected


def test_bkr_wow_options_bootc_merges_user_kickstart_metadata(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    session: sqlalchemy.orm.session.Session,
    dummy_image_info: MagicMock,
    pool: tft.artemis.drivers.beaker.BeakerDriver,
) -> None:
    # TFT-4779: for a bootc compose the driver-generated `ostree_container_url` must be merged into
    # the same `--ks-meta` as the user's kickstart metadata - otherwise Beaker keeps only the last
    # `--ks-meta` and the bootc URL is dropped. `GuestRequest.environment` returns a fresh object on
    # every access, so the merge must use a single captured environment; this mock reproduces that.
    env = """
    ---
    hw:
      arch: x86_64
      constraints: {}
    os:
      compose: dummy-compose
    kickstart:
      metadata: autopart_type=plain ignoredisk=--only-use=nvme0n1
    """

    class GuestRequestMock(MagicMock):
        @property
        def environment(self) -> tft.artemis.environment.Environment:
            return parse_env(env)

    guest_request = GuestRequestMock(guestname='dummy_guest')
    guest_request.serialize = lambda: {'guestname': 'dummy_guest', 'environment': parse_env(env).serialize()}

    dummy_image_info.bootc_image = 'registry.example.com/rhel-bootc:dummy'
    mockpatch(tft.artemis.drivers.beaker.BeakerDriver, 'get_guest_tags').return_value = Ok({})

    r_wow_options = tft.artemis.drivers.beaker.BeakerDriver._create_wow_options(
        pool, logger, session, guest_request, dummy_image_info
    )

    assert not r_wow_options.is_error

    options = r_wow_options.unwrap()
    ks_meta_values = [options[index + 1] for index, option in enumerate(options) if option == '--ks-meta']

    assert any(
        'ostree_container_url=registry.example.com/rhel-bootc:dummy' in value
        and 'autopart_type=plain ignoredisk=--only-use=nvme0n1' in value
        for value in ks_meta_values
    ), ks_meta_values


@pytest.mark.parametrize(
    ('pool_config', 'expected_command'),
    [
        (
            {},
            ['bkr', 'job-results', 'J:123'],
        ),
        (
            {'hub': 'https://beaker.example.com'},
            ['bkr', 'job-results', '--hub', 'https://beaker.example.com', 'J:123'],
        ),
        (
            {'username': 'a-username', 'password': 'a-password'},
            ['bkr', 'job-results', '--username', 'a-username', '--password', 'a-password', 'J:123'],
        ),
        (
            {'hub': 'https://beaker.example.com', 'username': 'a-username', 'password': 'a-password'},
            [
                'bkr',
                'job-results',
                '--hub',
                'https://beaker.example.com',
                '--username',
                'a-username',
                '--password',
                'a-password',
                'J:123',
            ],
        ),
    ],
    ids=[
        'no-hub-no-credentials',
        'hub',
        'credentials',
        'hub-and-credentials',
    ],
)
def test_run_bkr(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    pool_config: dict[str, Any],
    expected_command: list[str],
) -> None:
    pool = tft.artemis.drivers.beaker.BeakerDriver(logger, 'beaker', pool_config)

    mock_run_cli_tool = mockpatch(tft.artemis.drivers.beaker, 'run_cli_tool')
    mock_run_cli_tool.return_value = Ok(MagicMock())

    r_output = pool._run_bkr(logger, ['job-results', 'J:123'])

    assert r_output.is_ok

    assert mock_run_cli_tool.call_args.args[1] == expected_command

    # `bkr` commands are bounded by the `cli.command.timeout.patterns` budget instead of an explicit deadline.
    assert mock_run_cli_tool.call_args.kwargs.get('deadline') is None


@pytest.mark.usefixtures('_schema_initialized_actual')
def test_guest_watchdog_extend_reservation_deadline(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    pool: tft.artemis.drivers.beaker.BeakerDriver,
    session: sqlalchemy.orm.session.Session,
    transaction: tft.artemis.db.Transaction,
) -> None:
    """
    The reservation-extension command, e.g. `extendtesttime.sh`, talks to the Beaker API from the guest -
    during a Beaker outage, when the guest itself is fine, the command may block the watchdog task until
    the generic SSH budget runs out. The watchdog must bound it with the
    `beaker.reservation.extension.command-timeout` deadline.
    """

    environment = tft.artemis.environment.Environment(
        hw=tft.artemis.environment.HWRequirements(arch='x86_64'),
        os=tft.artemis.environment.OsRequirements(compose='dummy-compose'),
        kickstart=tft.artemis.environment.Kickstart(),
    )

    guest_request = tft.artemis.db.GuestRequest(
        guestname='dummy-guest',
        _environment=environment.serialize(),
        ownername='dummy-user',
        priorityname='dummy-priority-group',
        poolname='beaker',
        ctime=datetime.datetime.utcnow(),
        state=tft.artemis.guest.GuestState.READY,
        address='127.0.0.1',
        ssh_keyname='dummy-key',
        ssh_port=22,
        ssh_username='root',
        _pool_data={'beaker': {}},
        _user_data={},
    )

    mock_get_master_key = mockpatch(tft.artemis.tasks, '_get_master_key')
    mock_get_master_key.return_value = Ok(MagicMock())

    mock_render_template = mockpatch(tft.artemis.drivers.beaker, 'render_template')
    mock_render_template.return_value = Ok('echo 8 | extendtesttime.sh')

    mock_run_remote = mockpatch(tft.artemis.drivers.beaker, 'run_remote')
    mock_run_remote.return_value = Ok(MagicMock())

    r_state = pool.guest_watchdog(logger=logger, session=session, transaction=transaction, guest_request=guest_request)

    assert r_state.is_ok

    r_timeout = tft.artemis.drivers.beaker.KNOB_RESERVATION_EXTENSION_COMMAND_TIMEOUT.get_value(entityname='beaker')

    assert r_timeout.is_ok

    assert mock_run_remote.call_args.kwargs['deadline'] == datetime.timedelta(seconds=r_timeout.unwrap())


JOB_XML_WITH_TASKS = """
<job>
  <recipeSet>
    <recipe>
      <task name="/distribution/check-install" role="STANDALONE"/>
      <task name="/distribution/reservesys" role="STANDALONE">
        <params>
          <param name="RESERVETIME" value="86400"/>
        </params>
      </task>
      <task name="/distribution/dummy" role="STANDALONE">
        <fetch url="https://example.com/already-fetched.tar.gz#dummy"/>
      </task>
    </recipe>
  </recipeSet>
</job>
"""


@pytest.mark.parametrize(
    ('pool_config', 'expected'),
    [
        ({}, [None, None, 'https://example.com/already-fetched.tar.gz#dummy']),
        (
            {
                'task-fetch-urls': {
                    '/distribution/check-install': 'https://example.com/tasks.tar.gz#check-install',
                    '/distribution/reservesys': 'https://example.com/tasks.tar.gz#reservesys',
                    '/distribution/dummy': 'https://example.com/tasks.tar.gz#dummy',
                }
            },
            [
                'https://example.com/tasks.tar.gz#check-install',
                'https://example.com/tasks.tar.gz#reservesys',
                'https://example.com/already-fetched.tar.gz#dummy',
            ],
        ),
    ],
    ids=['no-urls', 'with-urls'],
)
def test_apply_task_fetch_urls(
    logger: ContextAdapter, pool_config: dict[str, Any], expected: list[Optional[str]]
) -> None:
    pool = tft.artemis.drivers.beaker.BeakerDriver(logger, 'beaker', pool_config)

    job_xml = bs4.BeautifulSoup(JOB_XML_WITH_TASKS, 'xml')

    pool._apply_task_fetch_urls(logger, job_xml)

    tasks = job_xml.find_all('task')
    fetches = [task.find('fetch') for task in tasks]

    assert [fetch['url'] if fetch else None for fetch in fetches] == expected

    # `fetch` must precede `params`, Beaker's job schema requires that order.
    reservesys = tasks[1]
    assert [child.name for child in reservesys.find_all(recursive=False)] == (
        ['fetch', 'params'] if expected[1] else ['params']
    )


def test_update_guest_log_blob(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    pool: tft.artemis.drivers.beaker.BeakerDriver,
    dummy_guest_request: MagicMock,
) -> None:
    url = 'https://beaker.example.com/recipes/1200665440/logs/anaconda.log'
    guest_log = MagicMock(name='guest_log')

    mockpatch(pool, '_update_guest_log_url').return_value = Ok(
        tft.artemis.drivers.GuestLogUpdateProgress(state=tft.artemis.db.GuestLogState.COMPLETE, url=url)
    )

    mock_fetch = mockpatch(tft.artemis.drivers.beaker, 'fetch_guest_log_blob')
    mock_fetch.return_value = Ok(MagicMock(name='progress'))

    r_progress = pool._update_guest_log_blob(logger, dummy_guest_request, guest_log, 'anaconda.log')

    assert r_progress.is_ok
    assert r_progress.unwrap() is mock_fetch.return_value.unwrap()

    mock_fetch.assert_called_once()

    args = mock_fetch.call_args.args

    assert args[:4] == (logger, pool.poolname, guest_log, url)

    failure = args[4](MagicMock(name='response', status_code=404))

    assert failure.message == 'failed to fetch Beaker log URL'
    assert failure.details['url'] == url
    assert failure.details['status_code'] == 404
