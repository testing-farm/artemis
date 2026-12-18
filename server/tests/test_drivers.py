# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

from re import Pattern
from typing import Any, Optional, cast
from unittest.mock import MagicMock

import gluetool
import gluetool.log
import pytest
import sqlalchemy
import yaml
from gluetool.result import Error, Ok, Result

import tft.artemis
import tft.artemis.drivers
import tft.artemis.drivers.localhost
from tft.artemis.drivers import vm_info_to_ip

from . import MockPatcher
from .tasks import DummyPool

POST_INSTALL_SCRIPT_TEMPLATE_CLOUD_INIT = """
#cloud-config
bootcmd:
  - ip route add 10.0.0.8/0 via 10.130.68.1 dev env3
{% if GUEST_REQUEST.post_install_script %}
  - mkdir -m 0755 -p /run/artemis
write_files:
  - path: /run/artemis/user_post_install.sh
    content:
{% filter indent(6, first=True, blank=True) -%}
{{ GUEST_REQUEST.post_install_script }}
{%- endfilter %}
    permissions: '0755'
runcmd:
  - sh "/run/artemis/user_post_install.sh"
{% endif %}
"""


@pytest.mark.parametrize(
    ('output', 'key', 'regex', 'expected'),
    [
        ({'address': '127.0.0.1'}, 'address', None, Ok('127.0.0.1')),
        ({'address': 'IPv4=127.0.0.1, IPv6=2001:db8::8a2e:370:7334'}, 'address', None, Ok('127.0.0.1')),
        ({'address': None}, 'address', None, Ok(None)),
        ({'address': '127.0.0'}, 'address', None, Error(tft.artemis.Failure('failed to parse an IP address'))),
    ],
)
def test_vm_info_to_ip(
    output: dict[str, Any], key: str, regex: Optional[Pattern[str]], expected: Result[str, tft.artemis.Failure]
) -> None:
    r_ip = vm_info_to_ip(output, key, regex=regex)

    if expected.is_ok:
        assert r_ip.is_ok
        assert r_ip.unwrap() == expected.unwrap()

    else:
        assert r_ip.is_error
        assert isinstance(r_ip.unwrap_error(), tft.artemis.Failure)


def test_driver_instantiate(logger: gluetool.log.ContextAdapter) -> None:
    r_pool = tft.artemis.drivers.PoolDriver._instantiate(logger, 'localhost', 'dummy-localhost', {})

    assert r_pool.is_ok

    pool = r_pool.unwrap()

    assert isinstance(pool, tft.artemis.drivers.localhost.LocalhostDriver)


def test_driver_instantiate_unknown_driver(logger: gluetool.log.ContextAdapter) -> None:
    r_pool = tft.artemis.drivers.PoolDriver._instantiate(logger, 'unknown-driver', 'dummy-pool', {})

    assert r_pool.is_error

    failure = r_pool.unwrap_error()

    assert failure.message == 'cannot find pool driver'
    assert failure.details['drivername'] == 'unknown-driver'


def test_driver_instantiate_failed_sanity(logger: gluetool.log.ContextAdapter, mockpatch: MockPatcher) -> None:
    mockpatch(tft.artemis.drivers.localhost.LocalhostDriver, 'sanity').return_value = Error(
        tft.artemis.Failure('failed sanity')
    )

    r_pool = tft.artemis.drivers.PoolDriver._instantiate(logger, 'localhost', 'dummy-localhost', {})

    assert r_pool.is_error

    failure = r_pool.unwrap_error()

    assert failure.message == 'failed sanity'


def test_driver_load_or_none(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, mockpatch: MockPatcher
) -> None:
    mock_record = MagicMock(name='Pool()<M>', driver='dummy-driver', parameters={})

    mock_pool = MagicMock(name='pool<M>')

    mockpatch(tft.artemis.drivers.SafeQuery, 'one_or_none').return_value = Ok(mock_record)  # type: ignore[attr-defined]
    mockpatch(tft.artemis.drivers.PoolDriver, '_instantiate').return_value = Ok(mock_pool)

    r_pool = tft.artemis.drivers.PoolDriver.load_or_none(logger, session, 'dummy-pool')

    assert r_pool.is_ok

    pool = r_pool.unwrap()

    cast(MagicMock, tft.artemis.drivers.PoolDriver._instantiate).assert_called_once_with(
        logger, 'dummy-driver', 'dummy-pool', mock_record.parameters
    )

    assert pool is mock_pool


def test_driver_load_or_none_no_such_pool(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, mockpatch: MockPatcher
) -> None:
    mockpatch(tft.artemis.drivers.SafeQuery, 'one_or_none').return_value = Ok(None)  # type: ignore[attr-defined]

    r_pool = tft.artemis.drivers.PoolDriver.load_or_none(logger, session, 'dummy-pool-that-does-not-exist')

    assert r_pool.is_ok

    assert r_pool.unwrap() is None


def test_driver_load_or_none_db_error(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, mockpatch: MockPatcher
) -> None:
    mock_failure = tft.artemis.Failure('dummy failure')
    mockpatch(
        tft.artemis.drivers.SafeQuery,  # type: ignore[attr-defined]
        'one_or_none',
    ).return_value = Error(mock_failure)

    r_pool = tft.artemis.drivers.PoolDriver.load_or_none(logger, session, 'dummy-pool-that-does-not-exist')

    assert r_pool.is_error
    assert r_pool.unwrap_error() is mock_failure


def test_driver_load_or_none_instantiate_error(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, mockpatch: MockPatcher
) -> None:
    mockpatch(
        tft.artemis.drivers.SafeQuery,  # type: ignore[attr-defined]
        'one_or_none',
    ).return_value = Ok(MagicMock(name='Pool<M>'))

    mock_failure = tft.artemis.Failure('dummy failure')
    mockpatch(tft.artemis.drivers.PoolDriver, '_instantiate').return_value = Error(mock_failure)

    r_pool = tft.artemis.drivers.PoolDriver.load_or_none(logger, session, 'dummy-pool')

    assert r_pool.is_error
    assert r_pool.unwrap_error() is mock_failure


def test_driver_load(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, mockpatch: MockPatcher
) -> None:
    mock_pool = MagicMock(name='pool<M>')
    mockpatch(tft.artemis.drivers.PoolDriver, 'load_or_none').return_value = Ok(mock_pool)

    r = tft.artemis.drivers.PoolDriver.load(logger, session, 'dummy-pool')

    assert r.is_ok

    pool = r.unwrap()

    assert pool is mock_pool

    cast(MagicMock, tft.artemis.drivers.PoolDriver.load_or_none).assert_called_once_with(logger, session, 'dummy-pool')


def test_driver_load_no_such_pool(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, mockpatch: MockPatcher
) -> None:
    mockpatch(tft.artemis.drivers.PoolDriver, 'load_or_none').return_value = Ok(None)

    r = tft.artemis.drivers.PoolDriver.load(logger, session, 'dummy-pool')

    assert r.is_error

    failure = r.unwrap_error()

    assert failure.message == 'no such pool'
    assert failure.details['poolname'] == 'dummy-pool'

    _ = """
        if r_pool.is_error:
            return Error(r_pool.unwrap_error())
    """


def test_driver_load_error(
    logger: gluetool.log.ContextAdapter, session: sqlalchemy.orm.session.Session, mockpatch: MockPatcher
) -> None:
    mockpatch(tft.artemis.drivers.PoolDriver, 'load_or_none').return_value = Error(tft.artemis.Failure('dummy failure'))

    r = tft.artemis.drivers.PoolDriver.load(logger, session, 'dummy-pool')

    assert r.is_error

    failure = r.unwrap_error()

    assert failure.message == 'dummy failure'


@pytest.mark.parametrize(
    ('user_data',),
    [
        ('#!/bin/sh\n echo Something > 42',),
        ('',),
        (None,),
    ],
)
def test_generate_post_install_script_from_template_cloud_init(
    user_data: Optional[str],
    logger: gluetool.log.ContextAdapter,
) -> None:
    guest_request = MagicMock(post_install_script=user_data)
    pool: tft.artemis.drivers.PoolDriver[Any, Any] = DummyPool(
        logger,
        'dummy-driver-with-post-install-script',
        {'post-install-template': POST_INSTALL_SCRIPT_TEMPLATE_CLOUD_INIT},
    )
    r_script = pool.generate_post_install_script(guest_request)
    assert r_script.is_ok
    script = r_script.unwrap()
    assert script
    # Make sure that resulting post-install-script is at least valid yaml
    print(script)
    yaml.safe_load(script)


@pytest.mark.parametrize(
    ('user_data',),
    [
        ('#!/bin/sh\n echo Something > 42',),
        ('',),
        (None,),
    ],
)
def test_generate_post_install_script_from_template_default(
    user_data: Optional[str],
    logger: gluetool.log.ContextAdapter,
) -> None:
    guest_request = MagicMock(post_install_script=user_data, serialize=lambda: {'post_install_script': user_data})
    pool: tft.artemis.drivers.PoolDriver[Any, Any] = DummyPool(logger, 'dummy-driver-with-post-install-script', {})
    r_script = pool.generate_post_install_script(guest_request)
    assert r_script.is_ok
    script = r_script.unwrap()
    # Make sure that resulting post-install-script is matches passed user-data
    assert script == (user_data or '')


def _run_cli_tool_captured_command(
    logger: gluetool.log.ContextAdapter,
    mockpatch: MockPatcher,
    command: list[str],
    poolname: Optional[str] = None,
) -> list[str]:
    """
    Run ``run_cli_tool`` with the given command, mocking the actual execution, and return the command
    ``gluetool.utils.Command`` was asked to run - including the ``timeout`` wrapper, if applied.
    """

    import gluetool.utils

    mock_command = mockpatch(gluetool.utils, 'Command')
    mock_command.return_value.run.return_value = gluetool.utils.ProcessOutput(
        cmd=[], stdout='', stderr='', exit_code=0, kwargs={}
    )

    r_output = tft.artemis.drivers.run_cli_tool(logger, command, poolname=poolname)

    assert r_output.is_ok

    return cast(list[str], mock_command.call_args.args[0])


@pytest.mark.parametrize(
    ('command', 'timeout'),
    [
        (['aws', 'ec2', 'describe-instances'], 300),
        (['az', 'vm', 'show', '-d', '--ids', 'dummy-instance'], 300),
        (['ibmcloud', 'pi', 'instance', 'list'], 300),
        (['openstack', '--os-auth-url', 'https://example.com', 'server', 'list'], 300),
        # A pool may configure its CLI command as an absolute path.
        (['/usr/bin/aws', 'ec2', 'run-instances'], 300),
        (['/usr/bin/az', 'vm', 'create', '--name', 'dummy-instance'], 900),
        (['az', 'vm', 'create', '--name', 'dummy-instance'], 900),
        (['az', 'vm', 'restart', '--force', '--ids', 'dummy-instance'], 900),
        (['az', 'vm', 'image', 'list', '--all'], 900),
        (['az', 'group', 'delete', '--name', 'dummy-group'], 900),
        (['az', 'resource', 'delete', '--verbose', '--ids', 'dummy-resource'], 900),
        (['ibmcloud', 'is', 'instance-create', 'dummy-name'], 900),
        (['ibmcloud', 'pi', 'instance', 'create', 'dummy-name'], 900),
        (['ibmcloud', 'pi', 'instance', 'delete', 'dummy-name'], 900),
        (['ibmcloud', 'pi', 'instance', 'action', '-o', 'hard-reboot', 'dummy-name'], 900),
        # The OpenStack command line starts with the auth options, `server delete` matches later in the command.
        (
            [
                'openstack',
                '--os-auth-url',
                'https://example.com',
                'server',
                'delete',
                '--wait',
                'dummy-instance',
            ],
            900,
        ),
        # Commands with no explicit budget keep the generic one.
        (['ssh', 'dummy-user@dummy-host', 'true'], 3600),
        (['scp', 'dummy-file', 'dummy-user@dummy-host:'], 3600),
        # `bkr` commands are no longer given an explicit deadline - they are bounded by their own pattern entries.
        # Listing commands may return a lot of data, and are given a larger budget.
        (['bkr', 'job-submit', 'dummy.xml'], 120),
        (['bkr', 'job-cancel', 'J:123'], 120),
        (['bkr', 'job-results', 'J:123'], 300),
        (['bkr', 'system-list', '--mine'], 300),
        (['/usr/bin/bkr', 'system-list', '--pool', 'dummy-group'], 300),
    ],
)
def test_run_cli_tool_default_timeout_patterns(
    command: list[str],
    timeout: int,
    logger: gluetool.log.ContextAdapter,
    mockpatch: MockPatcher,
) -> None:
    wrapped_command = _run_cli_tool_captured_command(logger, mockpatch, command)

    # `run_cli_tool` wraps commands matching one of `cli.command.timeout.patterns` in a `timeout` invocation -
    # the timeout value is the first non-option argument of the wrapper.
    assert wrapped_command[:7] == [
        'timeout',
        '--preserve-status',
        '--kill-after',
        str(tft.artemis.drivers.KNOB_CLI_COMMAND_TIMEOUT_KILL_DELAY.value),
        '--signal',
        'SIGTERM',
        '--verbose',
    ]
    assert wrapped_command[7] == str(timeout)
    assert wrapped_command[8:] == command


def test_run_cli_tool_pool_overrides(
    logger: gluetool.log.ContextAdapter,
    mockpatch: MockPatcher,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A pool may give its commands a budget different from the global one via `cli.command.timeout.overrides`:
    the pool's patterns are checked before the global ones, and commands matching none of them fall back
    to the global patterns - the global catch-all budget remains in effect.
    """

    # Dashes in the pool name are replaced by underscores in the environment variable name.
    monkeypatch.setenv('ARTEMIS_CLI_COMMAND_TIMEOUT_OVERRIDES_dummy_pool', '666:aws .*')

    # The pool's own budget applies to commands matching the pool's patterns.
    wrapped_command = _run_cli_tool_captured_command(
        logger, mockpatch, ['aws', 'ec2', 'describe-instances'], poolname='dummy-pool'
    )

    assert wrapped_command[7] == '666'

    # Commands matching none of the pool's patterns fall back to the global patterns.
    wrapped_command = _run_cli_tool_captured_command(
        logger, mockpatch, ['az', 'vm', 'show', '-d', '--ids', 'dummy-instance'], poolname='dummy-pool'
    )

    assert wrapped_command[7] == '300'

    # Other pools are not affected by the overrides.
    wrapped_command = _run_cli_tool_captured_command(
        logger, mockpatch, ['aws', 'ec2', 'describe-instances'], poolname='some-other-pool'
    )

    assert wrapped_command[7] == '300'


def test_run_cli_tool_pool_overrides_zero_and_invalid_entries(
    logger: gluetool.log.ContextAdapter,
    mockpatch: MockPatcher,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Entries with zero or negative timeout are ignored, and so are entries that cannot be compiled -
    matching falls through to the next entry, and then to the global patterns. A broken pool-specific
    list must not disable the timeouts, nor leave commands unbounded.
    """

    monkeypatch.setenv(
        'ARTEMIS_CLI_COMMAND_TIMEOUT_OVERRIDES_dummy_pool', '666:aws .*;0:ssh .*;broken-entry;(pattern-without-timeout'
    )

    # The valid entry still applies.
    wrapped_command = _run_cli_tool_captured_command(
        logger, mockpatch, ['aws', 'ec2', 'describe-instances'], poolname='dummy-pool'
    )

    assert wrapped_command[7] == '666'

    # The ignored `ssh` entry falls through to the global patterns: the generic budget applies.
    wrapped_command = _run_cli_tool_captured_command(
        logger, mockpatch, ['ssh', 'dummy-user@dummy-host', 'true'], poolname='dummy-pool'
    )

    assert wrapped_command[7] == '3600'
