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
    # '_' is in the charset so it is a valid replacement; 'd'/'x' are not and get replaced.
    assert StringSanitizer(allowed_charset='abc_')(value) == expected


def test_chars_mapping_overrides_replacement() -> None:
    sanitizer = StringSanitizer(allowed_charset='abX_', chars_mapping={'c': 'X'})
    # 'c' uses the mapping, 'd' falls back to the default replacement.
    assert sanitizer('abcd') == 'abX_'


def test_lowercase_mapping_uppercase() -> None:
    # Make sure that if lowercase is requested together with some unwanted chars
    # substitution in mismatching configuration a clear warning is here
    with pytest.raises(ValueError, match=r'value A must be lowercase'):
        StringSanitizer(allowed_charset='bcdABCD', lowercase=True, chars_mapping={'a': 'A'})('aBC')


def test_custom_replacement() -> None:
    assert StringSanitizer(allowed_charset='ab-', replacement='-')('abz') == 'ab-'


def test_squash_collapses_runs() -> None:
    # A run longer than one char collapses to a single replacement.
    assert StringSanitizer(allowed_charset='ab_', squash=True)('a###b') == 'a_b'


def test_squash_single_char_uses_mapping() -> None:
    sanitizer = StringSanitizer(allowed_charset='abH_', squash=True, chars_mapping={'#': 'H'})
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
    sanitizer = StringSanitizer(allowed_charset='abc_')
    assert sanitizer('abcd') == 'abc_'
    assert sanitizer('dcba') == '_cba'


# TagsSanitizer -------------------------------------------------------------
#
# These assert the contract: delegate per-field sanitization to the two StringSanitizers, then cap the combined
# ``key + delimiter + value`` length.


def test_tags_applies_key_and_value_sanitizers() -> None:
    sanitizer = TagsSanitizer(
        key_sanitizer=StringSanitizer(allowed_charset='abc_'),
        value_sanitizer=StringSanitizer(allowed_charset='xyz_'),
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


def test_tags_combined_limit_runs_key_sanitizer_shortening() -> None:
    # Trimming a lone over-long key must go through the key sanitizer, not a raw slice: a HASH key sanitizer
    # gets hashed to the tag budget rather than cut.
    sanitizer = TagsSanitizer(
        key_sanitizer=StringSanitizer(
            # HASH requires the hex digits and '-' in the charset so the digest survives the rule re-run.
            allowed_charset=string.ascii_lowercase + string.digits + '-_',
            shortening=ShorteningMethod.HASH,
            max_length=20,
        ),
        value_sanitizer=StringSanitizer(),
        max_tag_length=5,
        delim_optional=True,
    )
    ((key, value),) = sanitizer({'abcdefghijklmnop': 'v'})
    # Hashed, not the raw 'abcde' prefix a plain slice would yield.
    assert key != 'abcde'
    assert len(key) <= 5
    assert value == ''


def test_tags_combined_limit_runs_key_sanitizer_strip() -> None:
    # Trimming must also honor the key sanitizer's strip_chars, which a raw slice would skip.
    sanitizer = TagsSanitizer(
        key_sanitizer=StringSanitizer(allowed_charset=string.ascii_lowercase + '-_', strip_chars='-'),
        value_sanitizer=StringSanitizer(),
        max_tag_length=5,
        delim_optional=True,
    )
    # 'abcd-efgh' trimmed to 5 is 'abcd-'; the strip must remove the exposed trailing '-'.
    assert list(sanitizer({'abcd-efgh': 'v'})) == [('abcd', '')]


@pytest.mark.parametrize('raw', ['8888888888888888', '7777777777777777', '1234567890abcdef'])
def test_tags_hash_key_trim_reserves_leading_letter(raw: str) -> None:
    # A HASH key sanitizer with must_start_with_letter passes construction (max_length >= HASH_LENGTH + 1),
    # but TagsSanitizer trims to a smaller per-tag budget. The leading letter re-added after hashing must not
    # push the key past max_tag_length.
    sanitizer = TagsSanitizer(
        key_sanitizer=StringSanitizer(
            allowed_charset=string.ascii_lowercase + string.digits + '-_',
            must_start_with_letter=True,
            shortening=ShorteningMethod.HASH,
            max_length=20,
        ),
        value_sanitizer=StringSanitizer(),
        max_tag_length=5,
        delim_optional=True,
    )
    ((key, _),) = sanitizer({raw: 'v'})
    assert len(key) <= 5
    assert key[:1].isalpha()


def test_shorten_reserves_room_for_leading_letter() -> None:
    # shorten() is called directly with a budget below the sanitizer's own max_length. When the hashed digest
    # starts with a non-letter, the leading letter prepended on reapply must not overflow the budget.
    sanitizer = StringSanitizer(
        allowed_charset=string.ascii_lowercase + string.digits + '-_',
        must_start_with_letter=True,
        shortening=ShorteningMethod.HASH,
        max_length=20,
    )
    result = sanitizer.shorten('8888888888888888', 5)
    assert len(result) <= 5
    assert result[:1].isalpha()


def test_shorten_negative_budget_is_zero() -> None:
    assert StringSanitizer().shorten('abc', -1) == ''


def test_post_init_rejects_tiny_hash_limit_with_leading_letter() -> None:
    with pytest.raises(ValueError, match=r'too small for hash shortening'):
        StringSanitizer(must_start_with_letter=True, shortening=ShorteningMethod.HASH, max_length=4)


def test_post_init_rejects_uppercase_leading_letter_from_charset() -> None:
    # allowed_charset's first letter is the leading letter; uppercase one survives lowercasing.
    with pytest.raises(ValueError, match=r'leading letter A must be lowercase'):
        StringSanitizer(lowercase=True, must_start_with_letter=True, allowed_charset=string.ascii_uppercase)


def test_post_init_rejects_uppercase_leading_letter_fallback() -> None:
    with pytest.raises(ValueError, match=r'leading letter X must be lowercase'):
        StringSanitizer(
            lowercase=True,
            must_start_with_letter=True,
            allowed_charset=string.digits,
            leading_letter_fallback='X',
        )


def test_post_init_allows_uppercase_leading_letter_without_must_start() -> None:
    # Leading letter is unused without must_start_with_letter, so its case is irrelevant. '_' is in the charset
    # so the default replacement is valid.
    StringSanitizer(lowercase=True, allowed_charset=string.ascii_uppercase + '_')


def test_post_init_rejects_replacement_outside_charset() -> None:
    # A replacement outside allowed_charset would be re-replaced on shorten()'s second pass, making the output
    # length-dependent, so it is rejected at construction.
    with pytest.raises(ValueError, match=r'replacement .* must consist of characters in allowed_charset'):
        StringSanitizer(allowed_charset='abc', replacement='_')


def test_post_init_rejects_chars_mapping_value_outside_charset() -> None:
    with pytest.raises(ValueError, match=r'chars_mapping\[c\] value X must consist of characters in allowed_charset'):
        StringSanitizer(allowed_charset='ab_', chars_mapping={'c': 'X'})


def test_post_init_allows_replacement_outside_charset_without_sanitize() -> None:
    # With charset sanitization off, replacements are never substituted, so the requirement does not apply.
    StringSanitizer(allowed_charset='abc', replacement='_', sanitize_charset=False)


def test_hash_charset_mapping_is_length_independent() -> None:
    # A chars_mapping value within the charset survives shorten()'s rule re-run unchanged, so a mapped character
    # produces the same output regardless of the surrounding string's length.
    sanitizer = StringSanitizer(
        allowed_charset=string.ascii_lowercase + string.digits + '-_<>',
        chars_mapping={'"': '<quote>'},
        max_length=12,
    )
    assert sanitizer('a"b') == 'a<quote>b'
    assert sanitizer('a"b' + 'x' * 50).startswith('a<quote>b')


def test_post_init_rejects_hash_charset_without_hex_and_dash() -> None:
    # HASH re-runs the sanitizer rules over the hex digest + '-' separator; a charset missing those would
    # replace them and collapse the digest's entropy, so construction must fail.
    with pytest.raises(ValueError, match=r'hex digits and "-" for hash shortening'):
        StringSanitizer(
            allowed_charset=string.ascii_lowercase + '_',
            max_length=12,
            shortening=ShorteningMethod.HASH,
        )


def test_post_init_allows_hash_charset_without_sanitize() -> None:
    # With charset sanitization off, the digest is never re-sanitized, so the hex/'-' requirement does not apply.
    StringSanitizer(
        allowed_charset=string.ascii_lowercase,
        sanitize_charset=False,
        max_length=12,
        shortening=ShorteningMethod.HASH,
    )


def test_hash_charset_with_hex_preserves_entropy() -> None:
    # A valid HASH charset (hex digits + '-') keeps 2000 shared-prefix inputs distinct, instead of collapsing
    # them when the digest is mangled by the rule re-run.
    sanitizer = StringSanitizer(
        allowed_charset=string.ascii_lowercase + string.digits + '-_',
        max_length=12,
        shortening=ShorteningMethod.HASH,
    )
    assert len({sanitizer('a' * 20 + str(i)) for i in range(2000)}) == 2000
