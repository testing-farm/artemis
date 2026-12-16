# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import io
from collections.abc import Callable
from typing import Any, Optional, Union
from unittest.mock import MagicMock

import pint
import pytest
import requests
import requests.structures
import urllib3.exceptions
from gluetool.log import ContextAdapter
from gluetool.result import Error, Ok
from tmt.hardware import UNITS

import tft.artemis.drivers
import tft.artemis.drivers._guest_log_http
from tft.artemis import Failure
from tft.artemis.db import GuestLog, GuestLogContentType, GuestLogState

from .. import MockPatcher

URL = 'https://beaker.example.com/recipes/1200665440/logs/anaconda.log'

MAX_SIZE = 10

TAIL_SEARCH_FACTOR = 8

TAIL_SEARCH_LIMIT = TAIL_SEARCH_FACTOR * MAX_SIZE


class CountingBytesIO(io.BytesIO):
    """
    A response body which remembers how many bytes were read from it.
    """

    bytes_read = 0

    def read(self, size: Optional[int] = -1, decode_content: Optional[bool] = None) -> bytes:
        data = super().read(size)

        self.bytes_read += len(data)

        return data


class BrokenBytesIO(io.BytesIO):
    """
    A response body whose connection breaks before the body ends.
    """

    def read(self, size: Optional[int] = -1, decode_content: Optional[bool] = None) -> bytes:
        raise urllib3.exceptions.ProtocolError('Connection broken: IncompleteRead(100 bytes read, 100 more expected)')


def make_response(
    status_code: int,
    body: bytes = b'',
    headers: Optional[dict[str, str]] = None,
    raw_class: type[io.BytesIO] = CountingBytesIO,
) -> requests.Response:
    response = requests.Response()
    response.status_code = status_code
    response.headers = requests.structures.CaseInsensitiveDict(headers or {})
    response.raw = raw_class(body)
    response.encoding = 'utf-8'
    response.url = URL

    return response


def note(part: str, complete: str) -> str:
    return f'[Artemis: log truncated, showing the {part} {MAX_SIZE} bytes of {complete}. Full log: {URL}]\n'


@pytest.fixture(name='guest_log')
def fixture_guest_log() -> MagicMock:
    guest_log = MagicMock(spec=GuestLog)
    guest_log.logname = 'anaconda.log:dump'
    guest_log.contenttype = GuestLogContentType.BLOB
    guest_log.blobs = []

    return guest_log


@pytest.fixture(name='max_size')
def fixture_max_size(mockpatch: MockPatcher) -> MagicMock:
    return mockpatch(
        tft.artemis.drivers.KNOB_UPDATE_GUEST_REQUEST_LOG_MAX_SIZE, 'get_value', return_value=Ok(MAX_SIZE * UNITS.bytes)
    )


@pytest.fixture(name='tail_search_factor')
def fixture_tail_search_factor(mockpatch: MockPatcher) -> MagicMock:
    return mockpatch(
        tft.artemis.drivers.KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_FACTOR,
        'get_value',
        return_value=Ok(TAIL_SEARCH_FACTOR),
    )


def failure_from_response(response: requests.Response) -> Failure:
    return Failure('failed to fetch log', url=response.url, status_code=response.status_code)


def fetch(
    logger: ContextAdapter,
    guest_log: MagicMock,
    failure_from_response: Callable[[requests.Response], Failure] = failure_from_response,
) -> Any:
    return tft.artemis.drivers._guest_log_http.fetch_guest_log_blob(
        logger, 'dummy-pool', guest_log, URL, failure_from_response
    )


def test_request(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    guest_log: MagicMock,
    max_size: MagicMock,
    tail_search_factor: MagicMock,
) -> None:
    mock_requests_get = mockpatch(requests, 'get', return_value=make_response(200, b'0123456789'))

    r_progress = fetch(logger, guest_log)

    assert r_progress.is_ok

    progress = r_progress.unwrap()

    assert progress.state == GuestLogState.IN_PROGRESS
    assert progress.overwrite is True
    assert len(progress.blobs) == 1

    max_size.assert_called_once_with(entityname='dummy-pool:anaconda.log:dump/blob')
    tail_search_factor.assert_called_once_with(entityname='dummy-pool:anaconda.log:dump/blob')

    _, kwargs = mock_requests_get.call_args

    assert kwargs['stream'] is True
    assert kwargs['headers']['Range'] == f'bytes=-{MAX_SIZE}'
    assert kwargs['headers']['Accept-Encoding'] == 'identity'


@pytest.mark.parametrize(
    ('status_code', 'body', 'headers', 'expected', 'bytes_read'),
    [
        (200, b'0123456789', {'Content-Length': '10'}, '0123456789', 10),
        # Range larger than the log: the server returns the whole log as a partial response.
        (206, b'01234', {'Content-Range': 'bytes 0-4/5'}, '01234', 5),
        (
            206,
            b'9012345678',
            {'Content-Range': 'bytes 603979766-603979775/603979776'},
            note('last', '603979776 bytes') + '9012345678',
            10,
        ),
        (206, b'9012345678', {}, note('last', 'more than 10 bytes') + '9012345678', 10),
        # The tail starts in the middle of a multibyte character.
        (
            206,
            'ž123456789'.encode()[1:],
            {'Content-Range': 'bytes 1-10/11'},
            note('last', '11 bytes') + '\ufffd123456789',
            10,
        ),
        # Broken server sends a larger range than requested: the content is the head of the body, not the tail.
        (
            206,
            b'0123456789' * 1024,
            {'Content-Range': 'bytes 0-10239/10240'},
            note('first', '10240 bytes') + '0123456789',
            MAX_SIZE + 1,
        ),
        (
            206,
            b'0123456789' * 1024,
            {'Content-Range': 'bytes 100-10339/10340'},
            (
                '[Artemis: log truncated, showing 10 bytes starting at byte 100 of 10340 bytes. '
                f'Full log: {URL}]\n0123456789'
            ),
            MAX_SIZE + 1,
        ),
        (
            206,
            b'0123456789' * 1024,
            {},
            (
                '[Artemis: log truncated, showing 10 bytes from an unknown position of more than 10 bytes. '
                f'Full log: {URL}]\n0123456789'
            ),
            MAX_SIZE + 1,
        ),
        # Server ignores the range and sends the whole log, small enough to look for its tail.
        (200, b'0123456789' * 5, {'Content-Length': '50'}, note('last', '50 bytes') + '0123456789', 50),
        (200, b'0123456789' * 5, {}, note('last', '50 bytes') + '0123456789', 50),
        # The whole log is too large to look for its tail, keep the head.
        (200, b'0123456789' * 1024, {'Content-Length': '10240'}, note('first', '10240 bytes') + '0123456789', 11),
        # Lying about the size, or not telling it, must not make Artemis read the whole body.
        (
            200,
            b'0123456789' * 1024,
            {'Content-Length': '5'},
            (
                f'[Artemis: log truncated, showing 10 bytes starting at byte {TAIL_SEARCH_LIMIT - MAX_SIZE} of more '
                f'than {TAIL_SEARCH_LIMIT} bytes. Full log: {URL}]\n0123456789'
            ),
            TAIL_SEARCH_LIMIT + 1,
        ),
        (
            200,
            b'0123456789' * 1024,
            {},
            (
                f'[Artemis: log truncated, showing 10 bytes starting at byte {TAIL_SEARCH_LIMIT - MAX_SIZE} of more '
                f'than {TAIL_SEARCH_LIMIT} bytes. Full log: {URL}]\n0123456789'
            ),
            TAIL_SEARCH_LIMIT + 1,
        ),
        # Some servers refuse a range of an empty log, and do not always tell the length of the log.
        (416, b'', {'Content-Range': 'bytes */0'}, '', 0),
        (416, b'', {}, '', 0),
    ],
    ids=[
        'small-log',
        'complete-partial-content',
        'tail',
        'tail-without-content-range',
        'tail-multibyte',
        'oversized-partial-content-from-start',
        'oversized-partial-content-from-offset',
        'oversized-partial-content-without-content-range',
        'range-ignored-tail',
        'range-ignored-tail-without-content-length',
        'range-ignored-head',
        'range-ignored-lying-content-length',
        'range-ignored-without-content-length',
        'empty-log',
        'empty-log-without-content-range',
    ],
)
def test_content(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    guest_log: MagicMock,
    max_size: MagicMock,
    tail_search_factor: MagicMock,
    status_code: int,
    body: bytes,
    headers: dict[str, str],
    expected: str,
    bytes_read: int,
) -> None:
    response = make_response(status_code, body, headers)

    mockpatch(requests, 'get', return_value=response)

    r_progress = fetch(logger, guest_log)

    assert r_progress.is_ok
    assert r_progress.unwrap().blobs[0].content == expected

    # Never read more than one byte past the limit.
    assert response.raw.bytes_read == bytes_read


def test_tail_across_chunks(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    monkeypatch: pytest.MonkeyPatch,
    guest_log: MagicMock,
    max_size: MagicMock,
    tail_search_factor: MagicMock,
) -> None:
    monkeypatch.setattr(
        tft.artemis.drivers.KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_CHUNK_SIZE, 'value', 3 * UNITS.bytes
    )

    body = bytes(range(ord('a'), ord('a') + 26))
    response = make_response(200, body)

    mockpatch(requests, 'get', return_value=response)

    r_progress = fetch(logger, guest_log)

    assert r_progress.is_ok
    assert r_progress.unwrap().blobs[0].content == note('last', '26 bytes') + 'qrstuvwxyz'
    assert response.raw.bytes_read == len(body)


def test_unknown_encoding(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    guest_log: MagicMock,
    max_size: MagicMock,
    tail_search_factor: MagicMock,
) -> None:
    response = make_response(200, 'ž123'.encode())
    response.encoding = 'x-unknown'

    mockpatch(requests, 'get', return_value=response)

    r_progress = fetch(logger, guest_log)

    assert r_progress.is_ok
    assert r_progress.unwrap().blobs[0].content == 'ž123'


@pytest.mark.parametrize(
    ('outcome', 'expected_message'),
    [
        (make_response(500, b'oops'), 'failed to fetch log'),
        # A non-empty log must not be replaced by an empty one.
        (make_response(416, headers={'Content-Range': 'bytes */5000'}), 'failed to fetch log'),
        (requests.exceptions.ConnectionError('connection refused'), 'failed to fetch guest log'),
        # Errors raised while reading the body come from urllib3, not from requests.
        (make_response(206, raw_class=BrokenBytesIO), 'failed to fetch guest log'),
        (make_response(200, raw_class=BrokenBytesIO), 'failed to fetch guest log'),
    ],
    ids=[
        'http-error',
        'range-not-satisfiable-non-empty-log',
        'connection-error',
        'body-error-partial-content',
        'body-error-range-ignored',
    ],
)
def test_error(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    guest_log: MagicMock,
    max_size: MagicMock,
    tail_search_factor: MagicMock,
    outcome: Union[requests.Response, Exception],
    expected_message: str,
) -> None:
    # A list makes the mock return the response, or raise the exception.
    mockpatch(requests, 'get').side_effect = [outcome]

    r_progress = fetch(logger, guest_log)

    assert r_progress.is_error

    failure = r_progress.unwrap_error()

    assert failure.message == expected_message
    assert failure.details['url'] == URL


def test_failure_from_response(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    guest_log: MagicMock,
    max_size: MagicMock,
    tail_search_factor: MagicMock,
) -> None:
    mockpatch(requests, 'get', return_value=make_response(404, b'no such log'))

    def _failure_from_response(response: requests.Response) -> Failure:
        return Failure('unexpected response', status_code=response.status_code, body=response.text)

    r_progress = fetch(logger, guest_log, _failure_from_response)

    assert r_progress.is_error

    failure = r_progress.unwrap_error()

    assert failure.message == 'unexpected response'
    assert failure.details['status_code'] == 404
    assert failure.details['body'] == 'no such log'


def test_tail_search_factor(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    guest_log: MagicMock,
    max_size: MagicMock,
    tail_search_factor: MagicMock,
) -> None:
    tail_search_factor.return_value = Ok(2)

    response = make_response(200, b'0123456789' * 1024)

    mockpatch(requests, 'get', return_value=response)

    r_progress = fetch(logger, guest_log)

    assert r_progress.is_ok
    assert r_progress.unwrap().blobs[0].content == (
        f'[Artemis: log truncated, showing 10 bytes starting at byte 10 of more than 20 bytes. Full log: {URL}]\n'
        '0123456789'
    )
    assert response.raw.bytes_read == 2 * MAX_SIZE + 1


@pytest.mark.parametrize(
    ('knob_name', 'expected_message'),
    [
        ('KNOB_UPDATE_GUEST_REQUEST_LOG_MAX_SIZE', 'failed to load guest log size limit'),
        ('KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_FACTOR', 'failed to load guest log tail search factor'),
    ],
    ids=['max-size', 'tail-search-factor'],
)
def test_knob_error(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    guest_log: MagicMock,
    max_size: MagicMock,
    tail_search_factor: MagicMock,
    knob_name: str,
    expected_message: str,
) -> None:
    mockpatch(getattr(tft.artemis.drivers, knob_name), 'get_value', return_value=Error(Failure('dummy failure')))
    mock_requests_get = mockpatch(requests, 'get')

    r_progress = fetch(logger, guest_log)

    assert r_progress.is_error
    assert r_progress.unwrap_error().message == expected_message

    mock_requests_get.assert_not_called()


def test_default_max_size() -> None:
    r_max_size = tft.artemis.drivers.KNOB_UPDATE_GUEST_REQUEST_LOG_MAX_SIZE.get_value(
        entityname='dummy-pool:anaconda.log:dump/blob'
    )

    assert r_max_size.is_ok
    assert r_max_size.unwrap() == UNITS('32 MiB')


def test_default_tail_search_factor() -> None:
    r_factor = tft.artemis.drivers.KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_FACTOR.get_value(
        entityname='dummy-pool:anaconda.log:dump/blob'
    )

    assert r_factor.is_ok
    assert r_factor.unwrap() == 8


def test_default_tail_search_chunk_size() -> None:
    assert tft.artemis.drivers.KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_CHUNK_SIZE.value == UNITS('1 MiB')


@pytest.mark.parametrize(('value', 'expected'), [('1', 1), (' 8 ', 8), ('16', 16)])
def test_parse_positive_int(value: str, expected: int) -> None:
    assert tft.artemis.drivers.parse_positive_int(value) == expected


@pytest.mark.parametrize('value', ['0', '-1'])
def test_parse_positive_int_too_small(value: str) -> None:
    with pytest.raises(ValueError, match='value must be at least 1'):
        tft.artemis.drivers.parse_positive_int(value)


def test_parse_positive_int_not_an_int() -> None:
    with pytest.raises(ValueError, match='invalid literal'):
        tft.artemis.drivers.parse_positive_int('1.5')


@pytest.mark.parametrize(
    ('value', 'expected'),
    [
        ('33554432', 32 * 1024 * 1024),
        ('32 MiB', 32 * 1024 * 1024),
        (' 1 GB ', 1000 * 1000 * 1000),
        ('1.5 KiB', 1536),
    ],
)
def test_parse_size(value: str, expected: int) -> None:
    size = tft.artemis.drivers.parse_size(value)

    assert size.to(UNITS.bytes).magnitude == expected


def test_parse_size_not_a_size() -> None:
    with pytest.raises(pint.DimensionalityError):
        tft.artemis.drivers.parse_size('10 s')


@pytest.mark.parametrize('value', ['0', '0 MiB', '0.5', '-1 MiB'])
def test_parse_size_too_small(value: str) -> None:
    with pytest.raises(ValueError, match='size must be at least 1 byte'):
        tft.artemis.drivers.parse_size(value)


def test_max_size_with_units(
    logger: ContextAdapter,
    mockpatch: MockPatcher,
    guest_log: MagicMock,
    max_size: MagicMock,
    tail_search_factor: MagicMock,
) -> None:
    max_size.return_value = Ok(UNITS('1 KiB'))

    mock_requests_get = mockpatch(requests, 'get', return_value=make_response(200, b'0123456789'))

    assert fetch(logger, guest_log).is_ok

    _, kwargs = mock_requests_get.call_args

    assert kwargs['headers']['Range'] == 'bytes=-1024'
