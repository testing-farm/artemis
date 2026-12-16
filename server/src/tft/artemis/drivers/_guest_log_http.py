# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

"""
Fetching guest logs over HTTP with a bounded memory footprint.
"""

import re
from collections.abc import Callable
from typing import Optional

import gluetool.log
import requests
import urllib3.exceptions
from gluetool.result import Error, Ok, Result
from tmt.hardware import UNITS

from .. import Failure
from ..db import GuestLog
from ..knobs import KNOB_DISABLE_CERT_VERIFICATION, KNOB_HTTP_TIMEOUT
from . import (
    KNOB_UPDATE_GUEST_REQUEST_LOG_MAX_SIZE,
    KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_CHUNK_SIZE,
    KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_FACTOR,
    GuestLogUpdateProgress,
)

#: Matches the ``Content-Range`` header of a partial response, e.g. ``bytes 100-199/1000``.
CONTENT_RANGE_PATTERN = re.compile(r'^bytes\s+(\d+)-(\d+)/(\d+|\*)$')


def _read_at_most(response: requests.Response, limit: int) -> tuple[bytes, bool]:
    """
    Read the response body, but never keep more than ``limit`` bytes in memory.

    The function consumes the body, and it must be called just once per response: the extra byte read to detect
    a longer body is dropped, and any following read would miss it.

    :param response: a streamed response to read from.
    :param limit: the maximum number of bytes to return.
    :returns: a tuple of two items, the body, or its first ``limit`` bytes, and a boolean which is set when the body
        was longer than ``limit`` bytes.
    """

    # One extra byte tells whether the body is longer than the limit. `read()` with an amount keeps reading until
    # it collects that many bytes or the body ends.
    content = response.raw.read(limit + 1, decode_content=True)

    return content[:limit], len(content) > limit


def _read_tail(response: requests.Response, limit: int, read_limit: int) -> tuple[bytes, int, bool]:
    """
    Read the response body, but keep only its last ``limit`` bytes in memory, and stop after ``read_limit`` bytes.

    The function consumes the body, and it must be called just once per response, for the same reason as
    :py:func:`_read_at_most`.

    :param response: a streamed response to read from.
    :param limit: the maximum number of bytes to return.
    :param read_limit: the maximum number of bytes to read from the body.
    :returns: a tuple of three items, the last ``limit`` bytes read, the position of their first byte in the body,
        and a boolean which is set when the body was longer than ``read_limit`` bytes.
    """

    chunk_size = int(KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_CHUNK_SIZE.value.to(UNITS.bytes).magnitude)

    tail = bytearray()
    position = 0

    while position < read_limit:
        chunk = response.raw.read(min(chunk_size, read_limit - position), decode_content=True)

        if not chunk:
            return bytes(tail), position - len(tail), False

        position += len(chunk)

        tail += chunk
        del tail[:-limit]

    # One extra byte tells whether the body is longer than the read limit.
    overflow = len(response.raw.read(1, decode_content=True)) > 0

    return bytes(tail), position - len(tail), overflow


def _parse_int_header(response: requests.Response, header: str) -> Optional[int]:
    value = response.headers.get(header)

    if value is None or not value.strip().isdigit():
        return None

    return int(value)


def _parse_content_range(response: requests.Response) -> tuple[Optional[int], Optional[int]]:
    """
    Extract the first byte position and the complete length from the ``Content-Range`` header.

    :returns: a tuple of two items, the position of the first byte of the partial response, and the complete length
        of the log. Either may be ``None`` when the header is missing or does not provide it.
    """

    match = CONTENT_RANGE_PATTERN.match(response.headers.get('Content-Range', '').strip())

    if match is None:
        return None, None

    first_byte, _, complete_length = match.groups()

    return int(first_byte), None if complete_length == '*' else int(complete_length)


def _decode(response: requests.Response, content: bytes) -> str:
    # Mirror what `requests.Response.text` would do, except for the guessing of the encoding: guessing
    # needs the whole body, and the body may be cut in the middle of a multibyte character.
    try:
        return content.decode(response.encoding or 'utf-8', errors='replace')

    # `errors='replace'` does not cover an encoding Python does not know, e.g. a misspelled `charset` parameter
    # of `Content-Type`. Like `Response.text`, fall back to UTF-8.
    except LookupError:
        return content.decode('utf-8', errors='replace')


def _download(
    url: str, max_size: int, read_limit: int, failure_from_response: Callable[[requests.Response], Failure]
) -> Result[tuple[str, Optional[str]], Failure]:
    """
    Download at most ``max_size`` bytes of a log.

    The log is requested with a suffix range, therefore servers supporting range requests return just its tail. When
    the server ignores the range, the body is read in chunks and only the last ``max_size`` bytes are kept. Reading
    stops after ``read_limit`` bytes, and when ``Content-Length`` says the log is larger than that, Artemis keeps
    the head of the log instead. A missing or incorrect ``Content-Length`` cannot make Artemis read more than that.

    :param url: URL to download the log from.
    :param max_size: the maximum number of bytes to keep.
    :param read_limit: the maximum number of bytes to read when the server ignores the range.
    :param failure_from_response: called to construct a failure for responses with an unsuccessful status code.

    :returns: a tuple of two items, the downloaded text, and a note describing the truncation, or ``None`` if the log
        was not truncated. Or a :py:class:`Failure` describing an error.
    """

    try:
        with requests.get(
            url,
            # Ranges apply to the encoded representation: with compression, the tail would be a fragment
            # of a gzip stream.
            headers={'Range': f'bytes=-{max_size}', 'Accept-Encoding': 'identity'},
            stream=True,
            verify=not KNOB_DISABLE_CERT_VERIFICATION.value,
            timeout=KNOB_HTTP_TIMEOUT.value,
        ) as response:
            # RFC 9110 says a suffix range is satisfiable even when the log is empty, but some servers refuse it.
            # Their `416` should carry the length of the log in `Content-Range`. Only a zero length, or no length
            # at all, means the log is empty: any other `416` is an error, because the empty log would replace
            # the stored one.
            if response.status_code == requests.codes.requested_range_not_satisfiable and (
                response.headers.get('Content-Range', 'bytes */0').strip() == 'bytes */0'
            ):
                return Ok(('', None))

            if not response.ok:
                return Error(failure_from_response(response))

            if response.status_code == requests.codes.partial_content:
                content, overflow = _read_at_most(response, max_size)
                first_byte, complete_size = _parse_content_range(response)

            else:
                # The server ignored the range and sends the whole log.
                complete_size = _parse_int_header(response, 'Content-Length')

                if complete_size is not None and complete_size > read_limit:
                    # Too large to download just for its tail, keep the head.
                    content, overflow = _read_at_most(response, max_size)
                    first_byte = 0

                else:
                    content, first_byte, overflow = _read_tail(response, max_size, read_limit)

                    # Either the whole body was read and its size is known, or the body was longer than
                    # `Content-Length` claimed.
                    complete_size = None if overflow else first_byte + len(content)

            text = _decode(response, content)

            if overflow:
                # The server sent more than Artemis is willing to read. With a range, `content` is the head of the
                # body, and that is the head of the log, unless a broken server sent a larger range starting
                # elsewhere. Without a range, `content` ends where the reading stopped.
                if first_byte == 0:
                    kept = f'the first {len(content)} bytes'

                elif first_byte is None:
                    kept = f'{len(content)} bytes from an unknown position'

                else:
                    kept = f'{len(content)} bytes starting at byte {first_byte}'

            # Without a usable `Content-Range`, a body shorter than the range is assumed to be the whole log.
            elif first_byte == 0 or (first_byte is None and len(content) < max_size):
                return Ok((text, None))

            else:
                kept = f'the last {len(content)} bytes'

            if complete_size is not None:
                complete = f'{complete_size} bytes'

            else:
                complete = f'more than {len(content) if first_byte is None else first_byte + len(content)} bytes'

            return Ok((text, f'[Artemis: log truncated, showing {kept} of {complete}. Full log: {url}]\n'))

    # The body is read with `response.raw.read()`, and errors raised while reading it come from urllib3: unlike
    # `Response.content` or `iter_content()`, the raw stream does not wrap them in `requests` exceptions.
    except (requests.exceptions.RequestException, urllib3.exceptions.HTTPError) as exc:
        return Error(Failure.from_exc('failed to fetch guest log', exc, url=url))


def fetch_guest_log_blob(
    logger: gluetool.log.ContextAdapter,
    poolname: str,
    guest_log: GuestLog,
    url: str,
    failure_from_response: Callable[[requests.Response], Failure],
) -> Result[GuestLogUpdateProgress, Failure]:
    """
    Download a guest log from the given URL, and turn it into an unabridged guest log blob.

    The size of the stored content is limited by :py:data:`KNOB_UPDATE_GUEST_REQUEST_LOG_MAX_SIZE`. A truncated log is
    prefixed with a note saying it was truncated, its original size, and the URL of the full log. When the server
    ignores the range, at most :py:data:`KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_FACTOR` times the size limit
    is read.

    :param logger: logger to use for logging.
    :param poolname: name of the pool the guest log belongs to, used for picking the size limits.
    :param guest_log: guest log to update.
    :param url: URL to download the log from.
    :param failure_from_response: called to construct a failure for responses with an unsuccessful status code.
    :returns: guest log update progress, or a :py:class:`Failure` describing an error.
    """

    entityname = f'{poolname}:{guest_log.logname}/{guest_log.contenttype.value}'

    r_max_size = KNOB_UPDATE_GUEST_REQUEST_LOG_MAX_SIZE.get_value(entityname=entityname)

    if r_max_size.is_error:
        return Error(Failure.from_failure('failed to load guest log size limit', r_max_size.unwrap_error()))

    r_tail_search_factor = KNOB_UPDATE_GUEST_REQUEST_LOG_TAIL_SEARCH_FACTOR.get_value(entityname=entityname)

    if r_tail_search_factor.is_error:
        return Error(
            Failure.from_failure('failed to load guest log tail search factor', r_tail_search_factor.unwrap_error())
        )

    max_size = int(r_max_size.unwrap().to(UNITS.bytes).magnitude)

    r_download = _download(url, max_size, r_tail_search_factor.unwrap() * max_size, failure_from_response)

    if r_download.is_error:
        return Error(r_download.unwrap_error())

    text, note = r_download.unwrap()

    if note is not None:
        logger.warning(f'guest log {guest_log.logname}/{guest_log.contenttype.value} too large: {note.strip()}')

        text = note + text

    return Ok(GuestLogUpdateProgress.from_unabridged(logger, guest_log, text))
