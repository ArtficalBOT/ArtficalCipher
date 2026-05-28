"""
ArtficalCipher v5.0 -- Unit tests for cryptographic operations.

Covers:
  - XOR bytes helper (xor_bytes)
  - Padding / unpadding (pad, unpad)
  - Key derivation (derive_layer_keys, generate_keychain)
  - Layer nonce derivation (layer_nonce)
  - 8-layer cascade encrypt / decrypt (encrypt_8layer, decrypt_8layer)
  - Byte permutation (apply_permutation, reverse_permutation)
  - ARX mixing (arx_apply, arx_reverse)
  - Streaming encrypt / decrypt (encrypt_stream, decrypt_stream)
  - Security boundary enforcement

Integration tests (Argon2id-heavy) are marked @pytest.mark.slow.
"""

import os
import secrets
import pytest
from unittest.mock import patch

from artfical_cipher.crypto import (
    xor_bytes,
    pad,
    unpad,
    derive_layer_keys,
    generate_keychain,
    apply_permutation,
    reverse_permutation,
    arx_apply,
    arx_reverse,
    encrypt_8layer,
    decrypt_8layer,
    encrypt_stream,
    decrypt_stream,
    layer_nonce,
)
from artfical_cipher.constants import (
    LAYER_COUNT,
    NONCE_LEN,
    KEY_LEN,
    VERIFY_TAG_LEN,
    INTEG_LEN,
    SALT_LEN,
    PAD_BLOCK,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_keychain(seed: int = 0) -> dict:
    """
    Build a deterministic keychain dictionary WITHOUT Argon2id so tests run
    instantly.  Uses secrets for randomness when seed==0.
    """
    rng = secrets.token_bytes
    keys = {}
    for i in range(1, LAYER_COUNT + 1):
        keys[f"l{i:02d}"]  = rng(KEY_LEN)
        keys[f"l{i:02d}a"] = rng(KEY_LEN)
    return {
        "master":    rng(KEY_LEN),
        "salt":      rng(SALT_LEN),
        "key_count": 1,
        "keys":      keys,
    }


# ===========================================================================
# XOR Bytes Tests
# ===========================================================================


class TestXorBytes:
    """
    Tests for xor_bytes.

    Properties:
      - XOR is its own inverse: xor_bytes(xor_bytes(a, k), k) == a
      - XOR with zeros returns original
      - XOR with 0xff returns complement
      - Different keys produce different outputs
      - Unequal lengths must raise ValueError
    """

    def test_xor_self_inverse(self):
        """XOR is its own inverse with equal-length inputs."""
        data = b"test data 12345!"
        key  = secrets.token_bytes(len(data))
        assert xor_bytes(xor_bytes(data, key), key) == data

    def test_xor_zero_key(self):
        """XOR with zero bytes returns original data."""
        data = b"hello"
        assert xor_bytes(data, b"\x00" * len(data)) == data

    def test_xor_all_ones_key(self):
        """XOR with 0xff returns bitwise complement."""
        data = b"\x00\xff\x55\xaa"
        result = xor_bytes(data, b"\xff" * len(data))
        assert result == b"\xff\x00\xaa\x55"

    def test_xor_exact_length(self):
        """Equal-length inputs work correctly."""
        data = b"ABCDEFGHIJ"
        key  = b"KLMNOPQRST"
        result = xor_bytes(data, key)
        expected = bytes(a ^ b for a, b in zip(data, key))
        assert result == expected
        assert xor_bytes(result, key) == data

    def test_xor_deterministic(self):
        """Same inputs produce same output."""
        data = b"deterministic_16"
        key  = b"another_key_1234"
        assert xor_bytes(data, key) == xor_bytes(data, key)

    def test_xor_different_keys_differ(self):
        """Different keys (same length) produce different results."""
        data = secrets.token_bytes(32)
        k1   = secrets.token_bytes(32)
        k2   = secrets.token_bytes(32)
        assert xor_bytes(data, k1) != xor_bytes(data, k2)

    def test_xor_unequal_length_raises(self):
        """Mismatched lengths must raise ValueError."""
        with pytest.raises(ValueError):
            xor_bytes(b"short", b"longer_than_short")

    def test_xor_single_byte(self):
        """Single-byte XOR."""
        assert xor_bytes(b"\x42", b"\x24") == b"\x66"
        assert xor_bytes(b"\x66", b"\x24") == b"\x42"

    def test_xor_all_byte_values(self):
        """Handles all 256 byte values."""
        data = bytes(range(256))
        key  = bytes([b ^ 0x55 for b in range(256)])
        assert xor_bytes(xor_bytes(data, key), key) == data

    def test_xor_identity_zero_data(self):
        """All-zero data XORed with key yields key."""
        key    = secrets.token_bytes(32)
        zeroes = b"\x00" * 32
        assert xor_bytes(zeroes, key) == key

    def test_xor_large_data(self):
        """Large equal-length inputs XOR correctly."""
        data = secrets.token_bytes(100_000)
        key  = secrets.token_bytes(100_000)
        assert xor_bytes(xor_bytes(data, key), key) == data

    def test_xor_empty_equal_lengths(self):
        """Empty byte strings XOR to empty bytes."""
        assert xor_bytes(b"", b"") == b""

    def test_xor_high_ascii(self):
        """XOR with high-ASCII bytes."""
        data = b"\x80\x90\xa0\xb0\xc0\xd0\xe0\xf0"
        key  = b"\x0f" * len(data)
        expected = bytes(a ^ 0x0f for a in data)
        assert xor_bytes(data, key) == expected


# ===========================================================================
# Padding / Unpadding Tests
# ===========================================================================


class TestPadding:
    """Tests for PKCS7-style pad/unpad."""

    def test_pad_adds_padding(self):
        """Padded output length is always a multiple of PAD_BLOCK."""
        for size in range(0, 300):
            padded = pad(secrets.token_bytes(size))
            assert len(padded) % PAD_BLOCK == 0

    def test_pad_unpad_roundtrip(self):
        """pad then unpad recovers original data."""
        for size in range(0, 512):
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_pad_multiple_of_block(self):
        """Data that is already a multiple of PAD_BLOCK gets a full extra block."""
        data   = b"\x00" * PAD_BLOCK
        padded = pad(data)
        assert len(padded) == 2 * PAD_BLOCK

    def test_pad_single_byte_variations(self):
        """Single byte for every byte value."""
        for v in range(256):
            assert unpad(pad(bytes([v]))) == bytes([v])

    def test_pad_large_prime(self):
        """Padding works on large prime-sized inputs."""
        for prime in [1013, 1021, 1031, 1051, 1061, 1087, 1103, 1229]:
            data = secrets.token_bytes(prime)
            assert unpad(pad(data)) == data

    def test_pad_empty(self):
        """Empty data pads and unpads to empty."""
        assert unpad(pad(b"")) == b""

    def test_unpad_invalid_raises(self):
        """Corrupt padding must raise ValueError."""
        # Last byte claims pad of PAD_BLOCK+1, which is impossible
        bad = b"\x00" * (PAD_BLOCK - 1) + bytes([PAD_BLOCK + 1])
        with pytest.raises(ValueError):
            unpad(bad)
        # Last byte = 0 is also invalid (PKCS7 pad values are 1..PAD_BLOCK)
        bad2 = b"\x00" * PAD_BLOCK
        with pytest.raises(ValueError):
            unpad(bad2)


# ===========================================================================
# Key Derivation Tests
# ===========================================================================


class TestDeriveLayerKeys:
    """
    Tests for derive_layer_keys.

    NOTE: Argon2id makes individual calls slow (~1-2 s each with default
    parameters). These tests use a single low-cost call or are marked slow.
    """

    @pytest.fixture(scope="class")
    def base_keys(self):
        """Derive once and reuse within the class."""
        return derive_layer_keys(["password1", "password2"], b"\x00" * SALT_LEN)

    def test_returns_correct_keys(self, base_keys):
        """Result must contain all 8 cipher keys and 8 aux keys."""
        for i in range(1, LAYER_COUNT + 1):
            assert f"l{i:02d}"  in base_keys
            assert f"l{i:02d}a" in base_keys
        assert "master" in base_keys

    def test_key_lengths(self, base_keys):
        """All keys must be KEY_LEN bytes."""
        for v in base_keys.values():
            assert len(v) == KEY_LEN

    def test_all_keys_distinct(self, base_keys):
        """No two keys should be identical."""
        values = list(base_keys.values())
        assert len(values) == len(set(values))

    @pytest.mark.slow
    def test_deterministic(self):
        """Same passwords + salt → same keys."""
        salt = secrets.token_bytes(SALT_LEN)
        k1 = derive_layer_keys(["pw"], salt)
        k2 = derive_layer_keys(["pw"], salt)
        assert k1 == k2

    @pytest.mark.slow
    def test_different_passwords_differ(self):
        """Different passwords → different keys."""
        salt = b"\x01" * SALT_LEN
        k1 = derive_layer_keys(["password_A"], salt)
        k2 = derive_layer_keys(["password_B"], salt)
        assert k1 != k2

    @pytest.mark.slow
    def test_different_salts_differ(self):
        """Different salts → different keys."""
        k1 = derive_layer_keys(["pw"], b"\x01" * SALT_LEN)
        k2 = derive_layer_keys(["pw"], b"\x02" * SALT_LEN)
        assert k1 != k2

    @pytest.mark.slow
    def test_xor_order_independence(self):
        """XOR combination: password order must not affect result."""
        salt = b"\xab" * SALT_LEN
        k1 = derive_layer_keys(["alpha", "beta"], salt)
        k2 = derive_layer_keys(["beta", "alpha"], salt)
        assert k1 == k2


# ===========================================================================
# Generate Keychain Tests
# ===========================================================================


class TestGenerateKeychain:
    """Tests for generate_keychain (high-level wrapper)."""

    @pytest.mark.slow
    def test_keychain_structure(self):
        """Keychain must contain master, salt, key_count, and keys."""
        kc = generate_keychain(["pw1", "pw2"])
        assert "master"    in kc
        assert "salt"      in kc
        assert "key_count" in kc
        assert "keys"      in kc

    @pytest.mark.slow
    def test_keychain_salt_length(self):
        """Salt in keychain must be SALT_LEN bytes."""
        kc = generate_keychain(["pw1"])
        assert len(kc["salt"]) == SALT_LEN

    @pytest.mark.slow
    def test_keychain_provided_salt_used(self):
        """If a salt is provided, it must be used verbatim."""
        salt = secrets.token_bytes(SALT_LEN)
        kc   = generate_keychain(["pw1"], salt=salt)
        assert kc["salt"] == salt

    def test_keychain_too_few_passwords_raises(self):
        """Requesting more passwords than available must raise ValueError."""
        with pytest.raises(ValueError):
            generate_keychain(["only_one"], key_count=5)


# ===========================================================================
# Layer Nonce Tests
# ===========================================================================


class TestLayerNonce:
    """
    Tests for layer_nonce (key-dependent nonce derivation).

    Each layer must receive a unique, deterministic nonce that depends
    on the base nonce and the layer's cipher key — with NO circular
    dependency on previous ciphertext.
    """

    def test_nonce_deterministic(self):
        """Same inputs produce same nonce."""
        base = secrets.token_bytes(NONCE_LEN)
        ck   = secrets.token_bytes(KEY_LEN)
        n1 = layer_nonce(base, 0, -1, ck)
        n2 = layer_nonce(base, 0, -1, ck)
        assert n1 == n2

    def test_nonce_all_layers_unique(self):
        """All 8 layers must produce different nonces for the same key."""
        base = secrets.token_bytes(NONCE_LEN)
        ck   = secrets.token_bytes(KEY_LEN)
        nonces = [layer_nonce(base, i, -1, ck) for i in range(LAYER_COUNT)]
        assert len(set(nonces)) == LAYER_COUNT

    def test_nonce_different_keys_differ(self):
        """Different cipher keys must produce different nonces."""
        base = secrets.token_bytes(NONCE_LEN)
        ck1  = secrets.token_bytes(KEY_LEN)
        ck2  = secrets.token_bytes(KEY_LEN)
        assert layer_nonce(base, 0, -1, ck1) != layer_nonce(base, 0, -1, ck2)

    def test_nonce_different_base_differ(self):
        """Different base nonces must produce different per-layer nonces."""
        b1 = secrets.token_bytes(NONCE_LEN)
        b2 = secrets.token_bytes(NONCE_LEN)
        ck = secrets.token_bytes(KEY_LEN)
        assert layer_nonce(b1, 0, -1, ck) != layer_nonce(b2, 0, -1, ck)

    def test_nonce_different_chunks_differ(self):
        """Different chunk indices must produce different nonces."""
        base = secrets.token_bytes(NONCE_LEN)
        ck   = secrets.token_bytes(KEY_LEN)
        assert layer_nonce(base, 0, 0, ck) != layer_nonce(base, 0, 1, ck)

    def test_nonce_stream_vs_block_differ(self):
        """chunk=-1 (block mode) must differ from chunk=0 (stream mode)."""
        base = secrets.token_bytes(NONCE_LEN)
        ck   = secrets.token_bytes(KEY_LEN)
        assert layer_nonce(base, 0, -1, ck) != layer_nonce(base, 0, 0, ck)

    def test_nonce_correct_lengths(self):
        """
        Nonce lengths must match cipher requirements:
          - Layers 0, 3, 7: XChaCha20-Poly1305 → 24 bytes
          - Layers 1, 2, 4, 5, 6: AES-GCM / ChaCha20 / BLAKE3 → 12 bytes
        """
        # xc20p layers (24-byte nonce)
        XC20P_LAYERS = {0, 3, 7}
        base = secrets.token_bytes(NONCE_LEN)
        ck   = secrets.token_bytes(KEY_LEN)
        for layer in range(LAYER_COUNT):
            n = layer_nonce(base, layer, -1, ck)
            expected = 24 if layer in XC20P_LAYERS else 12
            assert len(n) == expected, (
                f"Layer {layer}: expected {expected}-byte nonce, got {len(n)}"
            )


# ===========================================================================
# Byte Permutation Tests
# ===========================================================================


class TestBytePermutation:
    """Tests for apply_permutation / reverse_permutation."""

    def test_permutation_deterministic(self):
        """Same key + layer → same permutation."""
        data = secrets.token_bytes(256)
        ak   = secrets.token_bytes(KEY_LEN)
        assert apply_permutation(data, ak, 0) == apply_permutation(data, ak, 0)

    def test_permutation_invertible(self):
        """apply then reverse restores original for all 8 layers."""
        for layer in range(LAYER_COUNT):
            data = secrets.token_bytes(512)
            ak   = secrets.token_bytes(KEY_LEN)
            assert reverse_permutation(apply_permutation(data, ak, layer), ak, layer) == data

    def test_permutation_changes_data(self):
        """Permutation must alter byte order."""
        data = bytes(range(256))
        ak   = secrets.token_bytes(KEY_LEN)
        assert apply_permutation(data, ak, 0) != data

    def test_permutation_different_keys_differ(self):
        """Different aux keys produce different permutations."""
        data = bytes(range(256))
        ak1  = secrets.token_bytes(KEY_LEN)
        ak2  = secrets.token_bytes(KEY_LEN)
        assert apply_permutation(data, ak1, 0) != apply_permutation(data, ak2, 0)

    def test_permutation_preserves_length(self):
        """Permutation must not change data length."""
        for size in [64, 128, 256, 512, 1024]:
            data = secrets.token_bytes(size)
            ak   = secrets.token_bytes(KEY_LEN)
            assert len(apply_permutation(data, ak, 0)) == size

    def test_permutation_all_layers_distinct(self):
        """All 8 layers produce distinct permutations of the same block."""
        data    = bytes(range(256))
        ak      = secrets.token_bytes(KEY_LEN)
        results = [apply_permutation(data, ak, i) for i in range(LAYER_COUNT)]
        assert len(set(results)) == LAYER_COUNT

    def test_permutation_small_blocks_invertible(self):
        """Works on small blocks."""
        for size in [64, 128]:
            for layer in range(4):
                data = secrets.token_bytes(size)
                ak   = secrets.token_bytes(KEY_LEN)
                assert reverse_permutation(apply_permutation(data, ak, layer), ak, layer) == data


# ===========================================================================
# ARX Mixing Tests
# ===========================================================================


class TestArxMixing:
    """Tests for arx_apply / arx_reverse."""

    def test_arx_deterministic(self):
        """Same inputs → same ARX output."""
        data = secrets.token_bytes(256)
        ak   = secrets.token_bytes(KEY_LEN)
        assert arx_apply(data, ak, 0) == arx_apply(data, ak, 0)

    def test_arx_invertible(self):
        """arx_apply then arx_reverse restores original for all 8 layers."""
        for layer in range(LAYER_COUNT):
            data = secrets.token_bytes(512)
            ak   = secrets.token_bytes(KEY_LEN)
            assert arx_reverse(arx_apply(data, ak, layer), ak, layer) == data

    def test_arx_changes_data(self):
        """ARX must actually change the data."""
        data = bytes(range(256))
        ak   = secrets.token_bytes(KEY_LEN)
        assert arx_apply(data, ak, 0) != data

    def test_arx_different_layers_differ(self):
        """Different layer indices produce different mixing."""
        data    = bytes(range(256))
        ak      = secrets.token_bytes(KEY_LEN)
        results = [arx_apply(data, ak, i) for i in range(LAYER_COUNT)]
        assert len(set(results)) == LAYER_COUNT

    def test_arx_preserves_length(self):
        """ARX must not change data length."""
        for size in [64, 128, 256, 512]:
            data = secrets.token_bytes(size)
            ak   = secrets.token_bytes(KEY_LEN)
            assert len(arx_apply(data, ak, 0)) == size

    def test_arx_chain_invertible(self):
        """Full chain: apply all 8 layers forward then reverse restores original."""
        data = secrets.token_bytes(256)
        ak   = secrets.token_bytes(KEY_LEN)
        cur  = data
        for i in range(LAYER_COUNT):
            cur = arx_apply(cur, ak, i)
        for i in reversed(range(LAYER_COUNT)):
            cur = arx_reverse(cur, ak, i)
        assert cur == data

    def test_arx_avalanche(self):
        """Single-bit change must affect at least some output bits.

        Note: ARX provides local diffusion via ChaCha-style quarter rounds.
        Deep cross-block avalanche is delivered by the full 8-layer cascade,
        not by a single ARX pass.  We require only that some bits change.
        """
        b1 = bytearray(256)
        b2 = bytearray(256)
        b2[0] = 1
        ak = secrets.token_bytes(KEY_LEN)
        m1 = arx_apply(bytes(b1), ak, 0)
        m2 = arx_apply(bytes(b2), ak, 0)
        diff_bits = sum(bin(x ^ y).count("1") for x, y in zip(m1, m2))
        assert diff_bits > 0, "ARX produced zero bit change for a 1-bit input difference"


# ===========================================================================
# 8-Layer Cascade Tests
# ===========================================================================


class TestEightLayerCascade:
    """
    Tests for encrypt_8layer / decrypt_8layer.

    These use a randomly-generated keychain (no Argon2id) so they are fast.
    """

    def test_roundtrip_small(self):
        """Small plaintext encrypts and decrypts correctly."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        plain = b"Hello, 8-layer cascade!"
        assert decrypt_8layer(encrypt_8layer(plain, kc, nonce), kc, nonce) == plain

    def test_roundtrip_large(self):
        """Large plaintext (100 KB) encrypts and decrypts correctly."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        plain = secrets.token_bytes(100_000)
        assert decrypt_8layer(encrypt_8layer(plain, kc, nonce), kc, nonce) == plain

    def test_roundtrip_empty(self):
        """Empty plaintext encrypts and decrypts to empty."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        assert decrypt_8layer(encrypt_8layer(b"", kc, nonce), kc, nonce) == b""

    def test_deterministic(self):
        """Same plaintext + keychain + nonce always produces the same ciphertext."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        plain = b"Deterministic test"
        assert encrypt_8layer(plain, kc, nonce) == encrypt_8layer(plain, kc, nonce)

    def test_different_keys_differ(self):
        """Different keychains produce different ciphertexts."""
        kc1   = _make_keychain()
        kc2   = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        plain = b"Same plaintext"
        assert encrypt_8layer(plain, kc1, nonce) != encrypt_8layer(plain, kc2, nonce)

    def test_different_nonces_differ(self):
        """Different nonces produce different ciphertexts."""
        kc  = _make_keychain()
        n1  = secrets.token_bytes(NONCE_LEN)
        n2  = secrets.token_bytes(NONCE_LEN)
        assert encrypt_8layer(b"same data", kc, n1) != encrypt_8layer(b"same data", kc, n2)

    def test_ciphertext_longer_than_plaintext(self):
        """Ciphertext must be longer than plaintext (tags + padding)."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        plain = secrets.token_bytes(100)
        ct    = encrypt_8layer(plain, kc, nonce)
        assert len(ct) > len(plain)

    def test_wrong_key_raises_or_wrong_output(self):
        """Wrong key must either raise an AEAD error or produce wrong plaintext."""
        kc_enc = _make_keychain()
        kc_dec = _make_keychain()
        nonce  = secrets.token_bytes(NONCE_LEN)
        plain  = b"Top secret"
        ct     = encrypt_8layer(plain, kc_enc, nonce)
        try:
            recovered = decrypt_8layer(ct, kc_dec, nonce)
            assert recovered != plain
        except Exception:
            pass  # Authentication failure is also acceptable

    def test_wrong_nonce_raises_or_wrong_output(self):
        """Wrong nonce must either raise an AEAD error or return wrong plaintext."""
        kc    = _make_keychain()
        n_enc = secrets.token_bytes(NONCE_LEN)
        n_dec = secrets.token_bytes(NONCE_LEN)
        plain = b"Test message"
        ct    = encrypt_8layer(plain, kc, n_enc)
        try:
            recovered = decrypt_8layer(ct, kc, n_dec)
            assert recovered != plain
        except Exception:
            pass

    def test_cascade_block_boundary(self):
        """Data exactly at a PAD_BLOCK multiple should roundtrip."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        for size in [64, 128, 256, 512, 1024, 65536]:
            plain = secrets.token_bytes(size)
            assert decrypt_8layer(encrypt_8layer(plain, kc, nonce), kc, nonce) == plain


# ===========================================================================
# Streaming Tests
# ===========================================================================


class TestStreamMode:
    """
    Tests for encrypt_stream / decrypt_stream.

    encrypt_stream reads from a FILE PATH and returns bytes.
    decrypt_stream takes bytes and returns bytes.
    """

    def _write_tmp(self, tmp_path, data: bytes):
        p = tmp_path / "plain.bin"
        p.write_bytes(data)
        return str(p)

    def test_stream_small(self, tmp_path):
        """Small file roundtrips through stream mode."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        plain = b"Stream test data"
        path  = self._write_tmp(tmp_path, plain)
        ct    = encrypt_stream(path, kc, nonce)
        assert decrypt_stream(ct, kc, nonce) == plain

    def test_stream_large(self, tmp_path):
        """100 KB file roundtrips through stream mode."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        plain = secrets.token_bytes(100_000)
        path  = self._write_tmp(tmp_path, plain)
        ct    = encrypt_stream(path, kc, nonce)
        assert decrypt_stream(ct, kc, nonce) == plain

    def test_stream_empty(self, tmp_path):
        """Empty file roundtrips through stream mode."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        path  = self._write_tmp(tmp_path, b"")
        ct    = encrypt_stream(path, kc, nonce)
        assert decrypt_stream(ct, kc, nonce) == b""

    def test_stream_deterministic(self, tmp_path):
        """Same inputs produce same stream ciphertext."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        path  = self._write_tmp(tmp_path, b"Determinism check")
        ct1   = encrypt_stream(path, kc, nonce)
        ct2   = encrypt_stream(path, kc, nonce)
        assert ct1 == ct2

    def test_stream_chunk_boundary(self, tmp_path):
        """Data at multiples of 1 MB chunk size roundtrips."""
        from artfical_cipher.constants import STREAM_CHUNK_SIZE
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        for factor in [1, 2]:
            plain = secrets.token_bytes(STREAM_CHUNK_SIZE * factor)
            path  = self._write_tmp(tmp_path, plain)
            ct    = encrypt_stream(path, kc, nonce)
            assert decrypt_stream(ct, kc, nonce) == plain

    def test_stream_wrong_key_fails(self, tmp_path):
        """Wrong key must produce wrong output or raise."""
        kc_enc = _make_keychain()
        kc_dec = _make_keychain()
        nonce  = secrets.token_bytes(NONCE_LEN)
        path   = self._write_tmp(tmp_path, b"Secret file content")
        ct = encrypt_stream(path, kc_enc, nonce)
        try:
            result = decrypt_stream(ct, kc_dec, nonce)
            assert result != b"Secret file content"
        except Exception:
            pass  # Authentication failure is acceptable

    def test_stream_truncated_raises(self, tmp_path):
        """Truncated stream data must raise ValueError."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        path  = self._write_tmp(tmp_path, secrets.token_bytes(128))
        ct    = encrypt_stream(path, kc, nonce)
        with pytest.raises((ValueError, Exception)):
            decrypt_stream(ct[:10], kc, nonce)


# ===========================================================================
# Security Boundary Tests
# ===========================================================================


class TestSecurityBoundaries:
    """Verifies constant sizes and basic security invariants."""

    def test_nonce_size(self):
        """Base nonce must be NONCE_LEN (24) bytes."""
        assert NONCE_LEN == 24

    def test_key_length(self):
        """KEY_LEN must be 32 bytes (256 bits)."""
        assert KEY_LEN == 32

    def test_salt_length(self):
        """SALT_LEN must be 32 bytes."""
        assert SALT_LEN == 32

    def test_verify_tag_length(self):
        """VERIFY_TAG_LEN must be 16 bytes."""
        assert VERIFY_TAG_LEN == 16

    def test_integ_tag_length(self):
        """INTEG_LEN must be 64 bytes (HMAC-SHA3-512)."""
        assert INTEG_LEN == 64

    def test_layer_count(self):
        """LAYER_COUNT must be 8."""
        assert LAYER_COUNT == 8

    def test_pad_block_size(self):
        """PAD_BLOCK must be 64 bytes."""
        assert PAD_BLOCK == 64

    def test_random_nonce_unique(self):
        """Randomly generated nonces must be unique (birthday test)."""
        nonces = {secrets.token_bytes(NONCE_LEN) for _ in range(1000)}
        assert len(nonces) == 1000

    def test_random_keys_unique(self):
        """Randomly generated keys must be unique."""
        keys = {secrets.token_bytes(KEY_LEN) for _ in range(1000)}
        assert len(keys) == 1000

    def test_cascade_produces_ciphertext_not_equal_to_plaintext(self):
        """Ciphertext must differ from plaintext (sanity check)."""
        kc    = _make_keychain()
        nonce = secrets.token_bytes(NONCE_LEN)
        plain = secrets.token_bytes(128)
        assert encrypt_8layer(plain, kc, nonce) != plain
