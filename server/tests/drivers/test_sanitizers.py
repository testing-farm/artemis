# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import hashlib
import string

import pytest

from tft.artemis.drivers._sanitizers import (
    HASH_LENGTH,
    NOOP_SANITIZER,
    ShorteningMethod,
    StringSanitizer,
    TagsSanitizer,
)


def test_valid_string_unchanged() -> None:
    assert StringSanitizer()('hello-world_42') == 'hello-world_42'


def test_noop_sanitizer_leaves_everything() -> None:
    assert NOOP_SANITIZER('weird#$%\x00string') == 'weird#$%\x00string'


def test_sanitize_charset_false_keeps_value() -> None:
    assert StringSanitizer(allowed_charset='ab', sanitize_charset=False)('abcd') == 'abcd'


@pytest.mark.parametrize(
    ('value', 'expected'),
    [
        ('abcd', 'abc_'),
        ('xabcx', '_abc_'),
        ('abc', 'abc'),
    ],
)
def test_replacement_of_disallowed_chars(value: str, expected: str) -> None:
    assert StringSanitizer(allowed_charset='abc')(value) == expected


def test_chars_mapping_overrides_replacement() -> None:
    sanitizer = StringSanitizer(allowed_charset='ab', chars_mapping={'c': 'X'})
    # 'c' uses the mapping, 'd' falls back to the default replacement.
    assert sanitizer('abcd') == 'abX_'


def test_lowercase_mapping_uppercase() -> None:
    # Make sure that if lowercase is requested together with some unwanted chars
    # substitution in mismatching configuration a clear warning is here
    with pytest.raises(ValueError, match=r'value A must be lowercase'):
        StringSanitizer(allowed_charset='bcdABCD', lowercase=True, chars_mapping={'a': 'A'})('aBC')


def test_custom_replacement() -> None:
    assert StringSanitizer(allowed_charset='ab', replacement='-')('abz') == 'ab-'


def test_squash_collapses_runs() -> None:
    # A run longer than one char collapses to a single replacement.
    assert StringSanitizer(allowed_charset='ab', squash=True)('a###b') == 'a_b'


def test_squash_single_char_uses_mapping() -> None:
    sanitizer = StringSanitizer(allowed_charset='ab', squash=True, chars_mapping={'#': 'H'})
    # A run of exactly one char still consults the mapping ...
    assert sanitizer('a#b') == 'aHb'
    # ... but a longer run of the same char does not.
    assert sanitizer('a##b') == 'a_b'


def test_lowercase() -> None:
    assert StringSanitizer(lowercase=True)('ABC-Def') == 'abc-def'


def test_strip_chars() -> None:
    assert StringSanitizer(strip_chars='-')('--abc--') == 'abc'


def test_must_start_with_letter_prefixes_non_letter() -> None:
    assert StringSanitizer(must_start_with_letter=True)('1abc') == 'a1abc'


def test_must_start_with_letter_leaves_letter_start() -> None:
    assert StringSanitizer(must_start_with_letter=True)('abc') == 'abc'


def test_must_start_with_letter_on_empty() -> None:
    assert StringSanitizer(must_start_with_letter=True)('') == 'a'


def test_order_lowercase_before_start_letter() -> None:
    # lowercasing happens first, then the leading-letter prefix.
    assert StringSanitizer(lowercase=True, must_start_with_letter=True)('1AB') == 'a1ab'


def test_truncate() -> None:
    assert StringSanitizer(max_length=3)('abcdef') == 'abc'


def test_truncate_shorter_than_limit_unchanged() -> None:
    assert StringSanitizer(max_length=10)('abc') == 'abc'


def test_truncate_strips_newly_exposed_edge_char() -> None:
    # Truncation can expose a forbidden edge char the first strip could not reach: 'abc-def'[:4] == 'abc-'.
    assert StringSanitizer(strip_chars='-', max_length=4)('abc-def') == 'abc'


def test_hash_shortening_strips_newly_exposed_edge_char() -> None:
    # The hashed result ends in the digest, but a custom strip_chars can still catch its trailing char.
    value = 'a' * 30
    digest = hashlib.sha1(value.encode()).hexdigest()[:HASH_LENGTH]  # noqa: S324
    result = StringSanitizer(strip_chars=digest[-1], max_length=20, shortening=ShorteningMethod.HASH)(value)
    assert not result.endswith(digest[-1])


def test_hash_shortening_length_and_shape() -> None:
    value = 'a' * 30
    result = StringSanitizer(max_length=20, shortening=ShorteningMethod.HASH)(value)

    digest = hashlib.sha1(value.encode()).hexdigest()[:HASH_LENGTH]  # noqa: S324
    head = value[: 20 - HASH_LENGTH - 1]

    assert result == f'{head}-{digest}'
    assert len(result) <= 20


def test_hash_shortening_distinguishes_shared_prefix() -> None:
    sanitizer = StringSanitizer(max_length=20, shortening=ShorteningMethod.HASH)
    prefix = 'x' * 25
    # Same prefix, different tails -> different hashed results (unlike TRUNCATE).
    assert sanitizer(prefix + 'AAAA') != sanitizer(prefix + 'BBBB')


def test_hash_shortening_tiny_limit_is_digest_only() -> None:
    value = 'abcdefghij'
    max_length = 4
    result = StringSanitizer(max_length=max_length, shortening=ShorteningMethod.HASH)(value)
    # No room for a head: the result is the digest, clamped to max_length.
    assert result == hashlib.sha1(value.encode()).hexdigest()[:max_length]  # noqa: S324
    assert len(result) <= max_length


def test_hash_shortening_respects_tiny_limit() -> None:
    # The digest alone is HASH_LENGTH chars; shortening must never exceed max_length, even when
    # max_length is smaller than HASH_LENGTH.
    value = 'abcdefghij'
    max_length = 4
    result = StringSanitizer(max_length=max_length, shortening=ShorteningMethod.HASH)(value)
    assert len(result) <= max_length


def test_default_charset_is_printable() -> None:
    # Control chars outside string.printable are replaced; printable text survives.
    assert StringSanitizer()('ok\x00text') == 'ok_text'
    assert StringSanitizer()(string.ascii_letters) == string.ascii_letters


def test_pattern_reusable() -> None:
    sanitizer = StringSanitizer(allowed_charset='abc')
    assert sanitizer('abcd') == 'abc_'
    assert sanitizer('dcba') == '_cba'


# TagsSanitizer -------------------------------------------------------------
#
# These assert the contract: delegate per-field sanitization to the two StringSanitizers, then cap the combined
# ``key + delimiter + value`` length.


def test_tags_applies_key_and_value_sanitizers() -> None:
    sanitizer = TagsSanitizer(
        key_sanitizer=StringSanitizer(allowed_charset='abc'),
        value_sanitizer=StringSanitizer(allowed_charset='xyz'),
    )
    assert list(sanitizer({'abd': 'xyw'})) == [('ab_', 'xy_')]


def test_tags_none_value_becomes_empty() -> None:
    sanitizer = TagsSanitizer(key_sanitizer=StringSanitizer(), value_sanitizer=StringSanitizer())
    assert list(sanitizer({'a': None})) == [('a', '')]


def test_tags_result_is_dict_convertible() -> None:
    sanitizer = TagsSanitizer(key_sanitizer=StringSanitizer(), value_sanitizer=StringSanitizer())
    assert dict(sanitizer({'a': 'b', 'c': 'd'})) == {'a': 'b', 'c': 'd'}


def test_tags_per_field_length_delegated_to_sanitizers() -> None:
    sanitizer = TagsSanitizer(
        key_sanitizer=StringSanitizer(max_length=2),
        value_sanitizer=StringSanitizer(max_length=3),
    )
    assert list(sanitizer({'keykey': 'valval'})) == [('ke', 'val')]


def test_tags_no_combined_limit_keeps_full_value() -> None:
    sanitizer = TagsSanitizer(key_sanitizer=StringSanitizer(), value_sanitizer=StringSanitizer())
    assert list(sanitizer({'key': 'value'})) == [('key', 'value')]


def test_tags_combined_limit_trims_value() -> None:
    sanitizer = TagsSanitizer(
        key_sanitizer=StringSanitizer(),
        value_sanitizer=StringSanitizer(),
        max_tag_length=6,
    )
    # 'key' (3) + delim (1) + value -> value trimmed to 6 - 3 - 1 = 2.
    assert list(sanitizer({'key': 'value'})) == [('key', 'va')]


def test_tags_combined_limit_long_key_drops_value() -> None:
    sanitizer = TagsSanitizer(
        key_sanitizer=StringSanitizer(),
        value_sanitizer=StringSanitizer(),
        max_tag_length=5,
    )
    # 'longkey' (7) + delim (1) > 5 -> key trimmed to 5 - 1 = 4, value dropped.
    assert list(sanitizer({'longkey': 'value'})) == [('long', '')]


def test_tags_combined_limit_long_key_delim_optional() -> None:
    sanitizer = TagsSanitizer(
        key_sanitizer=StringSanitizer(),
        value_sanitizer=StringSanitizer(),
        max_tag_length=5,
        delim_optional=True,
    )
    # Optional delimiter is not counted when trimming a lone over-long key -> key trimmed to 5.
    assert list(sanitizer({'longkey': 'value'})) == [('longk', '')]
