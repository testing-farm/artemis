# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import datetime
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Generic, TypeAlias, TypeVar

from gluetool.log import ContextAdapter
from gluetool.result import Result
from returns.pipeline import is_successful
from returns.result import Result as _Result, Success as _Ok

from .. import Failure

T = TypeVar('T')


Populate: TypeAlias = Callable[[], _Result[T, Failure]]


@dataclass(frozen=True)
class ObjectCacheEntry(Generic[T]):
    value: T
    deadline: datetime.datetime

    def is_valid(self, now: datetime.datetime) -> bool:
        return now < self.deadline


class ObjectCache:
    #: Cached entries.
    _entries: dict[str, ObjectCacheEntry[Any]]

    _lock: threading.Lock
    _entries_locks: dict[str, threading.Lock]

    def __init__(
        self,
        on_hit: Callable[[str], Result[None, Failure]],
        on_miss: Callable[[str], Result[None, Failure]],
        on_eviction: Callable[[str], Result[None, Failure]],
        on_populate: Callable[[str, datetime.datetime], Result[None, Failure]],
    ) -> None:
        self._entries = {}

        self._lock = threading.Lock()
        self._entries_locks = {}

        self.on_hit = on_hit
        self.on_miss = on_miss
        self.on_eviction = on_eviction
        self.on_populate = on_populate

    def _get_entry_lock(self, entryname: str) -> threading.Lock:
        """
        Provide an entry-specific lock.
        """

        # Check first: this is atomic, we get either a lock or `None`, but over time, the optimistic outcome is way,
        # way more likely.
        lock = self._entries_locks.get(entryname)

        if lock is not None:
            return lock

        # The lock does not exist yet, we need to create one. But lock the locks first, to make sure we don't collide
        # with another thread doing the same.
        with self._lock:
            return self._entries_locks.setdefault(entryname, threading.Lock())

    def get(
        self,
        logger: ContextAdapter,
        entryname: str,
        populate: Callable[[], _Result[T, Failure]],
        ttl: datetime.timedelta,
    ) -> _Result[T, Failure]:
        now = datetime.datetime.now()

        # Not taking any lock yet: if the entry exists and is valid, it'd be a cheap win.
        entry = self._entries.get(entryname)

        if entry is not None and entry.is_valid(now):
            self.on_hit(entryname)

            return _Ok(entry.value)

        self.on_miss(entryname) if entry is None else self.on_eviction(entryname)

        # We don't have an entry, or it's outdated, therefore we need to populate the cache. To prevent collisions,
        # now we need to take the entry lock. But first check for the entry once again: between our first check and this
        # point, another thread might have already populated the cache.
        with self._get_entry_lock(entryname):
            entry = self._entries.get(entryname)

            if entry is not None and entry.is_valid(now):
                # Yup, another thread already did the work.
                self.on_hit(entryname)

                return _Ok(entry.value)

            # It is tempting to move `populate` call out of the lock-protected section, but there is no usable entry
            # an unblocked threads could use. They would reach this place, realize there's no valid entry, would try
            # to populate the cache - and eventually, multiple threads could perform this dance, but they woudl all
            # fetch the same content, given the short window. makign sure only one would do the work, and other threads
            # would wait, since thay cannot really continue anyway.
            r_populate = populate()

            if is_successful(r_populate):
                self._entries[entryname] = ObjectCacheEntry(value=r_populate.unwrap(), deadline=now + ttl)

        if is_successful(r_populate):
            self.on_populate(entryname, now)

        return r_populate
