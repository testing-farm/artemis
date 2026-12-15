# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

"""
Sanitization of strings sent to backends.

Backends impose rules on strings Artemis sends them - resource names, tag keys, tag values. A
:py:class:`StringSanitizer` describes one set of such rules, and adjusts a string to satisfy them. Drivers define
sanitizers for each kind of string their backend constrains.
"""

import dataclasses
import enum
import hashlib
import re
import string
from collections.abc import Generator, Mapping
from typing import Optional

#: Hash length used when a string is shortened by :py:attr:`ShorteningMethod.HASH`.
HASH_LENGTH = 8


class ShorteningMethod(enum.Enum):
    """
    How a string longer than the length limit is shortened.
    """

    #: The string is cut at the length limit.
    TRUNCATE = 'truncate'

    #: The head of the string is kept, and the rest is replaced with a hash of the whole string. Unlike
    #: :py:attr:`TRUNCATE`, two long strings sharing a prefix remain distinct. The hashed result (lowercase hex
    #: digest joined to the head by ``-``) is re-run through the sanitizer rules, so :py:attr:`allowed_charset`
    #: must contain the lowercase hex digits and ``-``; otherwise those characters would be replaced and the
    #: digest's entropy lost. :py:meth:`StringSanitizer.__post_init__` enforces this.
    HASH = 'hash'


@dataclasses.dataclass(frozen=True)
class StringSanitizer:
    """
    Rules a backend imposes on a kind of string.

    Rules are applied in the following order:

    1. lowercasing
    2. character replacement
    3. stripping of edge characters
    4. adding a leading letter
    5. shortening

    After shortening, rules 1-4 are applied once more: shortening can expose a forbidden edge character the
    first strip could not reach, or drop the leading letter. The leading letter re-added at this point would
    overflow :py:attr:`max_length`, so shortening reserves room for it when needed.
    """

    #: Characters allowed in the string.
    allowed_charset: str = string.printable

    #: If unset, characters are not replaced, and :py:attr:`allowed_charset` is ignored.
    sanitize_charset: bool = True

    #: Replacements for particular disallowed characters. Characters not listed here are replaced with
    #: :py:attr:`replacement`.
    chars_mapping: Optional[Mapping[str, str]] = None

    #: Replacement for disallowed characters not listed in :py:attr:`chars_mapping`.
    replacement: str = '_'

    #: If set, every run of disallowed characters is replaced as a whole. A run of one character is replaced
    #: according to :py:attr:`chars_mapping`, longer runs with a single :py:attr:`replacement`.
    squash: bool = False

    #: If set, the string is converted to lowercase.
    lowercase: bool = False

    #: Characters the string must not start or end with. They are stripped from both ends of the string.
    strip_chars: str = ''

    #: If set, a string not starting with a letter is prefixed with one.
    must_start_with_letter: bool = False

    #: Letter prepended for :py:attr:`must_start_with_letter` when :py:attr:`allowed_charset` contains no
    #: letter. Must itself be an allowed, correctly-cased letter.
    leading_letter_fallback: str = 'a'

    #: Maximal length of the string.
    max_length: Optional[int] = None

    #: How a string longer than :py:attr:`max_length` is shortened.
    shortening: ShorteningMethod = ShorteningMethod.TRUNCATE

    #: Compiled pattern matching disallowed characters. Built in :py:meth:`__post_init__` so an invalid
    #: :py:attr:`allowed_charset` fails at construction rather than when provisioning a guest.
    _sanitize_charset_pattern: re.Pattern[str] = dataclasses.field(init=False, repr=False, compare=False)

    #: Letter prepended when :py:attr:`must_start_with_letter` is set - the first letter in
    #: :py:attr:`allowed_charset`, falling back to :py:attr:`leading_letter_fallback`.
    _leading_letter: str = dataclasses.field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            '_sanitize_charset_pattern',
            re.compile(f'[^{re.escape(self.allowed_charset)}]{"+" if self.squash else ""}'),
        )
        object.__setattr__(
            self,
            '_leading_letter',
            next((c for c in self.allowed_charset if c.isalpha()), self.leading_letter_fallback),
        )

        # Make sure that all char replacement options are lowercase if lowercase is specified. These are
        # substituted in after the lowercasing step, so an uppercase one would survive in the result.
        if self.lowercase:
            if self.replacement != self.replacement.lower():
                raise ValueError(f'replacement {self.replacement} must be lowercase')
            for char_k, char_v in (self.chars_mapping or {}).items():
                if char_v != char_v.lower():
                    raise ValueError(f'chars_mapping[{char_k}] value {char_v} must be lowercase')
            # The leading letter is prepended after lowercasing too, so it must also be lowercase.
            if self.must_start_with_letter and self._leading_letter != self._leading_letter.lower():
                raise ValueError(f'leading letter {self._leading_letter} must be lowercase')

        # Replacement text is substituted in for disallowed characters, but each substitution runs only once, so a
        # replacement or chars_mapping value containing characters outside allowed_charset would survive the first
        # pass unchanged. shorten() re-runs the rules, and that second pass would then replace those characters,
        # making the output depend on the string's length. Require every replacement to be inside allowed_charset
        # so the rules stay idempotent.
        if self.sanitize_charset:
            allowed = set(self.allowed_charset)
            if not set(self.replacement) <= allowed:
                raise ValueError(f'replacement {self.replacement} must consist of characters in allowed_charset')
            for char_k, char_v in (self.chars_mapping or {}).items():
                if not set(char_v) <= allowed:
                    raise ValueError(
                        f'chars_mapping[{char_k}] value {char_v} must consist of characters in allowed_charset'
                    )

        # Hash shortening emits a hex digest joined to the head by '-', then re-runs the sanitizer rules. Any
        # character outside allowed_charset is replaced at that point, which would destroy the digest's entropy
        # and let distinct inputs collide. Require the digest alphabet (lowercase hex) and the '-' separator to be
        # allowed. Only relevant when charset sanitization is on; otherwise the re-run leaves the digest intact.
        if self.shortening == ShorteningMethod.HASH and self.sanitize_charset:
            missing = (set(string.hexdigits.lower()) | {'-'}) - set(self.allowed_charset)
            if missing:
                raise ValueError(
                    'allowed_charset must contain lowercase hex digits and "-" for hash shortening; '
                    f'missing {"".join(sorted(missing))!r}'
                )

        # A hash-shortened string that needs a leading letter must leave room for both.
        # When the head is empty the result is the digest alone (min(HASH_LENGTH, max_length) chars);
        # prepending the leading letter then adds one more. For max_length <= HASH_LENGTH the digest already
        # fills the whole budget, so the prefix pushes the result one char over the limit.
        # Require max_length >= HASH_LENGTH + 1 so digest + leading letter always fit.
        if (
            self.must_start_with_letter
            and self.shortening == ShorteningMethod.HASH
            and self.max_length is not None
            and self.max_length < HASH_LENGTH + 1
        ):
            raise ValueError(
                f'max_length {self.max_length} too small for hash shortening with must_start_with_letter; '
                f'need at least {HASH_LENGTH + 1}'
            )

    def _replace(self, match: re.Match[str]) -> str:
        return (self.chars_mapping or {}).get(match.group(0), self.replacement)

    def _shorten(self, value: str, max_length: int) -> str:
        if self.shortening == ShorteningMethod.TRUNCATE:
            return value[:max_length]

        # The digest never grows the string past the limit: with no room for a head it is the whole result, so
        # it must itself fit within max_length.
        digest = hashlib.sha1(value.encode()).hexdigest()[: min(HASH_LENGTH, max_length)]  # noqa: S324
        head = value[: max(max_length - HASH_LENGTH - 1, 0)].rstrip(self.strip_chars)

        return f'{head}-{digest}' if head else digest

    def __call__(self, value: str) -> str:
        """
        Adjust a string to satisfy the rules.

        :param value: string to sanitize.
        :returns: sanitized string. A string that already satisfies all rules is returned unchanged.
        """
        value = self._apply_sanitizer_rules(value)

        if self.max_length is None:
            return value

        return self.shorten(value, self.max_length)

    def shorten(self, value: str, max_length: int) -> str:
        """
        Shorten an already-sanitized string to ``max_length``, honoring :py:attr:`shortening` and reapplying
        strip/edge rules exposed by the cut.

        :param value: already-sanitized string to shorten.
        :param max_length: maximal length of the result. Negative values are treated as zero.
        :returns: shortened string.
        """
        if max_length < 0:
            max_length = 0

        if len(value) <= max_length:
            return value

        # Hash shortening may break rules again - it can start or end with forbidden characters, so reapply.
        shortened = self._apply_sanitizer_rules(self._shorten(value, max_length))

        # Reapplying rules can prepend a leading letter, pushing the result one char past max_length. Re-shorten
        # with room reserved for that letter. Second pass settles: _shorten stays within max_length - 1, the
        # leading letter adds at most one, so the result fits.
        if len(shortened) > max_length:
            shortened = self._apply_sanitizer_rules(self._shorten(value, max(max_length - 1, 0)))

        return shortened

    def _apply_sanitizer_rules(self, value: str) -> str:
        if self.lowercase:
            value = value.lower()

        if self.sanitize_charset:
            value = self._sanitize_charset_pattern.sub(self._replace, value)

        if self.strip_chars:
            value = value.strip(self.strip_chars)

        if self.must_start_with_letter and not value[:1].isalpha():
            value = f'{self._leading_letter}{value}'

        return value


@dataclasses.dataclass(frozen=True)
class TagsSanitizer:
    """
    Rules a backend imposes on tags - key/value pairs.

    Each key is sanitized by :py:attr:`key_sanitizer` and each value by :py:attr:`value_sanitizer`. On top of the
    per-field rules, the combined length of ``key + delimiter + value`` can be capped by
    :py:attr:`max_tag_length`, trimming the value - or the key, if the key alone exceeds the limit.
    """

    key_sanitizer: StringSanitizer

    value_sanitizer: StringSanitizer

    max_tag_length: Optional[int] = None

    delim_len: int = 1

    delim_optional: bool = False

    def __call__(self, tags: Mapping[str, Optional[str]]) -> Generator[tuple[str, str], None, None]:
        """Sanitize tags by replacing disallowed characters and truncating keys and values."""

        for name, value in tags.items():
            name = self.key_sanitizer(name)
            value = self.value_sanitizer(value if value is not None else '')

            if self.max_tag_length is not None:
                if len(name) + self.delim_len > self.max_tag_length:
                    # The key alone exceeds the limit: trim it, and drop the value. An optional delimiter is not
                    # present without a value, so it is not counted here.
                    key_len = min(
                        len(name),
                        self.max_tag_length - (0 if self.delim_optional else self.delim_len),
                    )
                    name = self.key_sanitizer.shorten(name, key_len)
                    value = ''

                elif len(name) + len(value) + self.delim_len > self.max_tag_length:
                    value = self.value_sanitizer.shorten(value, self.max_tag_length - len(name) - self.delim_len)

            yield name, value


#: Leaves every string unchanged.
NOOP_SANITIZER = StringSanitizer(sanitize_charset=False)
