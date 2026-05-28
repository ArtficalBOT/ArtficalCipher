"""
ArtficalCipher v5.0 -- Property-based tests using Hypothesis.

These tests verify mathematical invariants of the cryptographic
operations using randomly generated inputs.

Properties verified:
  - XOR: self-inverse, identity with zero key
  - Padding: roundtrip, alignment, length constraints
  - Key derivation: determinism, length, distinct layers
  - Domain separation: determinism, distinct tags

Note: Hypothesis is an optional dependency. These tests are
skipped if hypothesis is not installed.
"""

import pytest
from artfical_cipher.crypto import xor_encrypt, pad, unpad, derive_key
from artfical_cipher.constants import PAD_BLOCK, KEY_LENGTH, LAYER_COUNT

try:
    from hypothesis import given, strategies as st, settings

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


hypothesis_marker = pytest.mark.skipif(
    not HAS_HYPOTHESIS,
    reason="hypothesis not installed",
)


# ===========================================================================
# XOR Property Tests
# ===========================================================================


@pytest.mark.skipif(
    not HAS_HYPOTHESIS,
    reason="hypothesis not installed",
)
class TestXorProperties:
    """
    Property-based tests for XOR encryption.

    Invariants:
      1. Self-inverse: xor(xor(d, k), k) == d
      2. Identity: xor(d, b'') == d
      3. Deterministic: same inputs => same output
    """

    @given(
        data=st.binary(max_size=5000),
        key=st.binary(max_size=128),
    )
    def test_xor_self_inverse(self, data, key):
        """XOR is its own inverse."""
        encrypted = xor_encrypt(data, key)
        decrypted = xor_encrypt(encrypted, key)
        assert decrypted == data

    @given(data=st.binary(max_size=5000))
    def test_xor_empty_key_identity(self, data):
        """XOR with empty key returns original data."""
        assert xor_encrypt(data, b"") == data

    @given(
        data=st.binary(max_size=5000),
        key=st.binary(max_size=128),
    )
    def test_xor_deterministic(self, data, key):
        """XOR must be deterministic."""
        assert xor_encrypt(data, key) == xor_encrypt(data, key)

    @given(
        data=st.binary(max_size=5000),
        key1=st.binary(max_size=64),
        key2=st.binary(max_size=64),
    )
    def test_xor_different_keys_different_output(self, data, key1, key2):
        """Different keys should (almost always) produce different output."""
        assume(key1 != key2)
        out1 = xor_encrypt(data, key1)
        out2 = xor_encrypt(data, key2)
        # Only check if data is non-empty
        if data:
            assert out1 != out2
        else:
            assert out1 == out2 == b""


# ===========================================================================
# Padding Property Tests
# ===========================================================================


@pytest.mark.skipif(
    not HAS_HYPOTHESIS,
    reason="hypothesis not installed",
)
class TestPaddingProperties:
    """
    Property-based tests for padding.

    Invariants:
      1. Roundtrip: unpad(pad(d)) == d
      2. Alignment: len(pad(d)) % PAD_BLOCK == 0
      3. Length increase: len(pad(d)) > len(d)
      4. Overhead bounded: len(pad(d)) - len(d) <= PAD_BLOCK
    """

    @given(data=st.binary(max_size=10000))
    def test_pad_unpad_roundtrip(self, data):
        """unpad(pad(d)) == d for all d."""
        padded = pad(data)
        assert unpad(padded) == data

    @given(data=st.binary(max_size=10000))
    def test_pad_alignment(self, data):
        """pad(d) must be a multiple of PAD_BLOCK."""
        padded = pad(data)
        assert len(padded) % PAD_BLOCK == 0

    @given(data=st.binary(max_size=10000))
    def test_pad_length_increases(self, data):
        """pad(d) must be strictly longer than d."""
        padded = pad(data)
        assert len(padded) > len(data)

    @given(data=st.binary(max_size=10000))
    def test_pad_overhead_bounded(self, data):
        """Padding overhead must be at most PAD_BLOCK bytes."""
        padded = pad(data)
        overhead = len(padded) - len(data)
        assert 1 <= overhead <= PAD_BLOCK

    @given(data=st.binary(max_size=10000))
    def test_pad_preserves_prefix(self, data):
        """pad(d) must start with d."""
        padded = pad(data)
        assert padded[:len(data)] == data

    @given(data=st.binary(max_size=10000))
    def test_pad_all_pad_bytes_same(self, data):
        """All padding bytes must equal the pad length."""
        padded = pad(data)
        pad_len = padded[-1]
        pad_bytes = padded[len(data):]
        assert len(pad_bytes) == pad_len
        assert all(b == pad_len for b in pad_bytes)


# ===========================================================================
# Derive Key Property Tests
# ===========================================================================


@pytest.mark.skipif(
    not HAS_HYPOTHESIS,
    reason="hypothesis not installed",
)
class TestDeriveKeyProperties:
    """
    Property-based tests for key derivation.

    Invariants:
      1. Deterministic: same (pw, salt, layer) => same key
      2. Length: key always == KEY_LENGTH bytes
      3. Different layers produce different keys
      4. Different salts produce different keys
    """

    @given(
        password=st.binary(max_size=128),
        salt=st.binary(min_size=1, max_size=64),
    )
    def test_derive_key_deterministic(self, password, salt):
        """Same inputs produce the same key."""
        k1 = derive_key(password, salt, 0)
        k2 = derive_key(password, salt, 0)
        assert k1 == k2

    @given(
        password=st.binary(max_size=128),
        salt=st.binary(min_size=1, max_size=64),
    )
    def test_derive_key_length(self, password, salt):
        """Derived key must be exactly KEY_LENGTH bytes."""
        key = derive_key(password, salt, 0)
        assert isinstance(key, bytes)
        assert len(key) == KEY_LENGTH

    @given(
        password=st.binary(max_size=64),
        salt=st.binary(min_size=1, max_size=32),
        layer1=st.integers(min_value=0, max_value=15),
        layer2=st.integers(min_value=0, max_value=15),
    )
    def test_derive_key_different_layers_different(
        self, password, salt, layer1, layer2
    ):
        """Different layers should produce different keys."""
        assume(layer1 != layer2)
        k1 = derive_key(password, salt, layer1)
        k2 = derive_key(password, salt, layer2)
        assert k1 != k2

    @given(
        password=st.binary(max_size=64),
        salt1=st.binary(min_size=1, max_size=32),
        salt2=st.binary(min_size=1, max_size=32),
    )
    def test_derive_key_different_salts_different(
        self, password, salt1, salt2
    ):
        """Different salts should produce different keys."""
        assume(salt1 != salt2)
        k1 = derive_key(password, salt1, 0)
        k2 = derive_key(password, salt2, 0)
        assert k1 != k2


# ===========================================================================
# Unix Domain Separation Property Tests
# ===========================================================================


@pytest.mark.skipif(
    not HAS_HYPOTHESIS,
    reason="hypothesis not installed",
)
class TestDomainSeparationProperties:
    """
    Property-based tests for domain separation.

    Invariants:
      1. Deterministic: same (data, tag) => same output
      2. Different tags => different output
      3. Different data => different output
    """

    from artfical_cipher.crypto import domain_separate

    @given(data=st.binary(max_size=1000), tag=st.text(max_size=50))
    def test_domain_separate_deterministic(self, data, tag):
        """Same inputs produce the same output."""
        a = self.domain_separate(data, tag)
        b = self.domain_separate(data, tag)
        assert a == b

    @given(
        data=st.binary(max_size=200),
        tag1=st.text(max_size=20),
        tag2=st.text(max_size=20),
    )
    def test_domain_separate_different_tags(self, data, tag1, tag2):
        """Different tags should produce different output."""
        assume(tag1 != tag2)
        a = self.domain_separate(data, tag1)
        b = self.domain_separate(data, tag2)
        assert a != b

    @given(
        data1=st.binary(max_size=200),
        data2=st.binary(max_size=200),
        tag=st.text(max_size=20),
    )
    def test_domain_separate_different_data(self, data1, data2, tag):
        """Different data should produce different output."""
        assume(data1 != data2)
        a = self.domain_separate(data1, tag)
        b = self.domain_separate(data2, tag)
        assert a != b


# ===========================================================================
# Additional Property Tests (without hypothesis)
# ===========================================================================


class TestXorPropertiesWithoutHypothesis:
    """
    XOR property tests that work without hypothesis.
    
    Uses programmatic generation of random test cases.
    """

    def test_xor_self_inverse_100_cases(self):
        """XOR is its own inverse for 100 random cases."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(1000))
            key = secrets.token_bytes(secrets.randbelow(64) + 1)
            encrypted = xor_encrypt(data, key)
            decrypted = xor_encrypt(encrypted, key)
            assert decrypted == data

    def test_xor_empty_key_100_cases(self):
        """XOR with empty key returns original for 100 cases."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(1000))
            assert xor_encrypt(data, b"") == data

    def test_xor_deterministic_100_cases(self):
        """XOR is deterministic for 100 cases."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(1000))
            key = secrets.token_bytes(secrets.randbelow(64) + 1)
            assert xor_encrypt(data, key) == xor_encrypt(data, key)

    def test_xor_identity_with_zero_key(self):
        """XOR with zero bytes key returns original data."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(1000))
            zero_key = b"\x00" * secrets.randbelow(64)
            assert xor_encrypt(data, zero_key) == data

    def test_xor_all_ones_key_complement(self):
        """XOR with all ones key returns bitwise complement."""
        for _ in range(50):
            data = secrets.token_bytes(secrets.randbelow(500))
            ones_key = b"\xff" * (secrets.randbelow(64) + 1)
            encrypted = xor_encrypt(data, ones_key)
            expected = bytes(~b & 0xff for b in data)
            assert encrypted == expected

    def test_xor_length_preservation(self):
        """XOR preserves input length for all cases."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(1000))
            key = secrets.token_bytes(secrets.randbelow(64) + 1)
            assert len(xor_encrypt(data, key)) == len(data)


class TestPaddingPropertiesWithoutHypothesis:
    """
    Padding property tests that work without hypothesis.
    
    Uses programmatic generation of random test cases.
    """

    def test_pad_unpad_roundtrip_200_cases(self):
        """unpad(pad(d)) == d for 200 random cases."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(10000))
            assert unpad(pad(data)) == data

    def test_pad_alignment_200_cases(self):
        """pad(d) must be a multiple of PAD_BLOCK for 200 cases."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(10000))
            assert len(pad(data)) % PAD_BLOCK == 0

    def test_pad_overhead_bounded_200_cases(self):
        """Padding overhead is at most PAD_BLOCK for 200 cases."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(10000))
            padded = pad(data)
            overhead = len(padded) - len(data)
            assert 1 <= overhead <= PAD_BLOCK

    def test_pad_preserves_prefix_200_cases(self):
        """pad(d) starts with d for 200 cases."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(10000))
            padded = pad(data)
            assert padded[:len(data)] == data

    def test_pad_all_pad_bytes_same_200_cases(self):
        """All padding bytes equal pad length for 200 cases."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(10000))
            padded = pad(data)
            pad_len = padded[-1]
            pad_bytes = padded[len(data):]
            assert len(pad_bytes) == pad_len
            assert all(b == pad_len for b in pad_bytes)

    def test_pad_length_increases_200_cases(self):
        """pad(d) is strictly longer than d for 200 cases."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(10000))
            assert len(pad(data)) > len(data)


class TestDeriveKeyPropertiesWithoutHypothesis:
    """
    Key derivation property tests that work without hypothesis.
    """

    def test_derive_key_deterministic_100_cases(self):
        """Same inputs produce same key for 100 cases."""
        for _ in range(100):
            password = secrets.token_bytes(secrets.randbelow(128))
            salt = secrets.token_bytes(secrets.randbelow(32) + 1)
            k1 = derive_key(password, salt, 0)
            k2 = derive_key(password, salt, 0)
            assert k1 == k2

    def test_derive_key_length_100_cases(self):
        """Derived key is always KEY_LENGTH for 100 cases."""
        for _ in range(100):
            password = secrets.token_bytes(secrets.randbelow(128))
            salt = secrets.token_bytes(secrets.randbelow(32) + 1)
            key = derive_key(password, salt, 0)
            assert len(key) == KEY_LENGTH

    def test_derive_key_different_passwords_100_cases(self):
        """Different passwords produce different keys for 100 cases."""
        for _ in range(100):
            salt = secrets.token_bytes(16)
            p1 = secrets.token_bytes(secrets.randbelow(32) + 1)
            p2 = secrets.token_bytes(secrets.randbelow(32) + 1)
            if p1 == p2:
                continue
            k1 = derive_key(p1, salt, 0)
            k2 = derive_key(p2, salt, 0)
            assert k1 != k2

    def test_derive_key_different_salts_100_cases(self):
        """Different salts produce different keys for 100 cases."""
        for _ in range(100):
            password = secrets.token_bytes(16)
            s1 = secrets.token_bytes(16)
            s2 = secrets.token_bytes(16)
            if s1 == s2:
                continue
            k1 = derive_key(password, s1, 0)
            k2 = derive_key(password, s2, 0)
            assert k1 != k2

    def test_derive_key_all_layers_different_50_cases(self):
        """All layers produce distinct keys for 50 cases."""
        for _ in range(50):
            password = secrets.token_bytes(16)
            salt = secrets.token_bytes(16)
            keys = []
            for layer in range(LAYER_COUNT):
                k = derive_key(password, salt, layer)
                assert k not in keys
                keys.append(k)
            assert len(set(keys)) == LAYER_COUNT

    def test_derive_key_empty_password(self):
        """Empty password produces a key of correct length."""
        for _ in range(50):
            salt = secrets.token_bytes(secrets.randbelow(32) + 1)
            key = derive_key(b"", salt, 0)
            assert len(key) == KEY_LENGTH

    def test_derive_key_very_long_password(self):
        """Very long password (10KB) produces correct key."""
        password = secrets.token_bytes(10000)
        salt = secrets.token_bytes(16)
        key = derive_key(password, salt, 0)
        assert len(key) == KEY_LENGTH

    def test_derive_key_very_long_salt(self):
        """Very long salt (1KB) produces correct key."""
        password = b"password"
        salt = secrets.token_bytes(1024)
        key = derive_key(password, salt, 0)
        assert len(key) == KEY_LENGTH


class TestDomainSeparationPropertiesWithoutHypothesis:
    """
    Domain separation property tests that work without hypothesis.
    """

    def test_domain_separate_deterministic_100_cases(self):
        """Same inputs produce same output for 100 cases."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(200))
            tag = secrets.token_hex(secrets.randbelow(16) + 1)
            a = domain_separate(data, tag)
            b = domain_separate(data, tag)
            assert a == b

    def test_domain_separate_different_tags_100_cases(self):
        """Different tags produce different output for 100 cases."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(200))
            tag1 = secrets.token_hex(8)
            tag2 = secrets.token_hex(8)
            if tag1 == tag2:
                continue
            a = domain_separate(data, tag1)
            b = domain_separate(data, tag2)
            assert a != b

    def test_domain_separate_different_data_100_cases(self):
        """Different data produce different output for 100 cases."""
        for _ in range(100):
            d1 = secrets.token_bytes(secrets.randbelow(200))
            d2 = secrets.token_bytes(secrets.randbelow(200))
            if d1 == d2:
                continue
            tag = secrets.token_hex(8)
            a = domain_separate(d1, tag)
            b = domain_separate(d2, tag)
            assert a != b

    def test_domain_separate_empty_data(self):
        """Empty data should produce consistent output."""
        for _ in range(50):
            tag = secrets.token_hex(8)
            result = domain_separate(b"", tag)
            assert isinstance(result, bytes)
            assert len(result) > 0
            # Deterministic
            assert domain_separate(b"", tag) == result

    def test_domain_separate_empty_tag(self):
        """Empty tag should produce consistent output."""
        for _ in range(50):
            data = secrets.token_bytes(secrets.randbelow(100))
            result = domain_separate(data, "")
            assert isinstance(result, bytes)
            assert len(result) > 0
            assert domain_separate(data, "") == result


# ===========================================================================
# Integration Property Tests
# ===========================================================================


class TestCombinedProperties:
    """
    Combined property tests verifying multiple invariants simultaneously.
    """

    def test_pad_then_xor_then_xor_then_unpad(self):
        """Pad, XOR, XOR (decrypt), unpad should restore original."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(5000))
            key = secrets.token_bytes(secrets.randbelow(64) + 1)
            assert unpad(xor_encrypt(xor_encrypt(pad(data), key), key)) == data

    def test_xor_then_pad_then_unpad_then_xor(self):
        """XOR, pad, unpad, XOR should restore original."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(5000))
            key = secrets.token_bytes(secrets.randbelow(64) + 1)
            encrypted = xor_encrypt(data, key)
            padded = pad(encrypted)
            unpadded = unpad(padded)
            assert xor_encrypt(unpadded, key) == data

    def test_multi_key_domain_separation(self):
        """Multiple keys should remain domain-separated through derive_key."""
        password = b"master_password"
        salt = secrets.token_bytes(16)
        keys = []
        for layer in range(LAYER_COUNT):
            k = derive_key(password, salt, layer)
            assert len(k) == KEY_LENGTH
            for existing in keys:
                assert k != existing
            keys.append(k)
        assert len(set(keys)) == LAYER_COUNT

    def test_xor_commutative_with_multiple_keys(self):
        """XOR with two keys should be commutative: (d ^ k1) ^ k2 = (d ^ k2) ^ k1."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(500))
            k1 = secrets.token_bytes(secrets.randbelow(32) + 1)
            k2 = secrets.token_bytes(secrets.randbelow(32) + 1)
            r1 = xor_encrypt(xor_encrypt(data, k1), k2)
            r2 = xor_encrypt(xor_encrypt(data, k2), k1)
            assert r1 == r2


# Helper for hypothesis assume
def assume(condition):
    """Hypothesis assume wrapper that works even if hypothesis not installed."""
    if HAS_HYPOTHESIS:
        from hypothesis import assume as _assume
        _assume(condition)
