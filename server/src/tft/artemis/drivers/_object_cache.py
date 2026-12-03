# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import datetime
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Generic, TypeAlias, TypeVar

from gluetool.log import ContextAdapter
from returns.result import Result as _Result, Success as _Ok

from .. import Failure
from ..metrics import PoolMetrics

T = TypeVar('T')
S = TypeVar('S', covariant=True)  # noqa: PLC0105


Populate: TypeAlias = Callable[[], _Result[T, Failure]]


@dataclass
class ObjectCacheEntry(Generic[T]):
    value: T
    deadline: datetime.datetime

    def is_valid(self, now: datetime.datetime) -> bool:
        return now > self.deadline


class ObjectCache:
    _lock: threading.Lock
    _entries: dict[str, ObjectCacheEntry[Any]]

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries = {}

    def get(
        self, logger: ContextAdapter, poolname: str, populate: Populate[T], ttl: datetime.timedelta
    ) -> _Result[T, Failure]:
        with self._lock:
            entry = self._entries.get(poolname)

            def _refresh(now: datetime.datetime) -> _Result[ObjectCacheEntry[T], Failure]:
                def _create(value: T) -> ObjectCacheEntry[T]:
                    entry = ObjectCacheEntry(value=value, deadline=now + ttl)

                    self._entries[poolname] = entry

                    PoolMetrics.inc_image_info_process_cache_populated(poolname)

                    return entry

                return populate().map(_create)

            if entry is None:
                PoolMetrics.inc_image_info_process_cache_misses(poolname)

                logger.warning(f'pool info entry {poolname=} not found')

                return _refresh(datetime.datetime.now()).map(lambda entry: entry.value)

            now = datetime.datetime.now()

            if entry.is_valid(now):
                PoolMetrics.inc_image_info_process_cache_hits(poolname)

                logger.warning(f'pool info entry {poolname=} found and valid')

                return _Ok(entry.value)

            PoolMetrics.inc_image_info_process_cache_evictions(poolname)

            logger.warning(f'pool info entry {poolname=} found and outdated')
            return _refresh(datetime.datetime.now()).map(lambda entry: entry.value)
