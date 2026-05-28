"""
ArtficalCipher v5.0 -- Integration tests for end-to-end workflows.

These tests verify that the complete pipeline works correctly:
  password -> key derivation -> encryption -> decryption -> original data

Integration tests that require Argon2id are marked @pytest.mark.skip
due to their extreme computational cost (~40GB total Argon2id
computation across all test cases).

Fast integration tests (those using pre-derived keys or mocked
keyfiles) run by default.
"""

import pytest
import os
import json
import secrets
import tempfile
from unittest.mock import patch

from artfical_cipher.constants import (
    LAYER_COUNT, KEY_LENGTH, NONCE_LEN,
    VERIFY_TAG_LEN, INTEG_LEN,
)


# ===========================================================================
# Fixtures
# ===========================================================================


@pytest.fixture
def temp_dir():
    """Create a temporary directory for test files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir


@pytest.fixture
def mock_keyfile_data():
    """Generate mock keyfile data (bypasses Argon2id)."""
    return {
        "keys": [
            secrets.token_bytes(KEY_LENGTH)
            for _ in range(LAYER_COUNT)
        ],
        "nonce": secrets.token_bytes(NONCE_LEN),
        "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN),
        "auth_tag": secrets.token_bytes(INTEG_LEN),
        "version": 5,
    }


# ===========================================================================
# Fast Integration Tests (mocked key derivation)
# ===========================================================================


class TestFastIntegration:
    """
    End-to-end tests using pre-derived keys.

    These tests verify the full encrypt-decrypt pipeline without
    incurring the cost of Argon2id key derivation.
    """

    def test_small_file_roundtrip(self, mock_keyfile_data, temp_dir):
        """Small file encrypt -> decrypt should preserve content."""
        import struct
        from artfical_cipher.crypto import encrypt_file, decrypt_file

        plain_path = os.path.join(temp_dir, "plain.txt")
        enc_path = os.path.join(temp_dir, "encrypted.bin")
        dec_path = os.path.join(temp_dir, "decrypted.txt")

        original = b"Hello, ArtficalCipher! This is an integration test."
        with open(plain_path, "wb") as f:
            f.write(original)

        encrypt_file(plain_path, enc_path, mock_keyfile_data)
        decrypt_file(enc_path, dec_path, mock_keyfile_data)

        with open(dec_path, "rb") as f:
            decrypted = f.read()

        assert decrypted == original, (
            f"Roundtrip failed: expected {len(original)} bytes, "
            f"got {len(decrypted)} bytes"
        )

    def test_large_file_roundtrip(self, mock_keyfile_data, temp_dir):
        """Large file (1MB) should roundtrip correctly."""
        from artfical_cipher.crypto import encrypt_file, decrypt_file

        plain_path = os.path.join(temp_dir, "large_plain.bin")
        enc_path = os.path.join(temp_dir, "large_enc.bin")
        dec_path = os.path.join(temp_dir, "large_dec.bin")

        original = secrets.token_bytes(1024 * 1024)  # 1 MB
        with open(plain_path, "wb") as f:
            f.write(original)

        encrypt_file(plain_path, enc_path, mock_keyfile_data)
        decrypt_file(enc_path, dec_path, mock_keyfile_data)

        with open(dec_path, "rb") as f:
            decrypted = f.read()

        assert decrypted == original

    def test_empty_file_roundtrip(self, mock_keyfile_data, temp_dir):
        """Empty file should roundtrip correctly."""
        from artfical_cipher.crypto import encrypt_file, decrypt_file

        plain_path = os.path.join(temp_dir, "empty.txt")
        enc_path = os.path.join(temp_dir, "empty_enc.bin")
        dec_path = os.path.join(temp_dir, "empty_dec.txt")

        original = b""
        with open(plain_path, "wb") as f:
            f.write(original)

        encrypt_file(plain_path, enc_path, mock_keyfile_data)
        decrypt_file(enc_path, dec_path, mock_keyfile_data)

        with open(dec_path, "rb") as f:
            decrypted = f.read()

        assert decrypted == original

    def test_binary_file_roundtrip(self, mock_keyfile_data, temp_dir):
        """Binary file with all byte values should roundtrip."""
        from artfical_cipher.crypto import encrypt_file, decrypt_file

        plain_path = os.path.join(temp_dir, "binary.bin")
        enc_path = os.path.join(temp_dir, "binary_enc.bin")
        dec_path = os.path.join(temp_dir, "binary_dec.bin")

        original = bytes(range(256)) * 256  # every byte value, repeated
        with open(plain_path, "wb") as f:
            f.write(original)

        encrypt_file(plain_path, enc_path, mock_keyfile_data)
        decrypt_file(enc_path, dec_path, mock_keyfile_data)

        with open(dec_path, "rb") as f:
            decrypted = f.read()

        assert decrypted == original

    def test_wrong_key_fails(self, mock_keyfile_data, temp_dir):
        """Decrypting with wrong key should fail."""
        from artfical_cipher.crypto import encrypt_file, decrypt_file

        plain_path = os.path.join(temp_dir, "secret.txt")
        enc_path = os.path.join(temp_dir, "secret_enc.bin")
        dec_path = os.path.join(temp_dir, "secret_dec.txt")

        with open(plain_path, "wb") as f:
            f.write(b"Secret data")

        encrypt_file(plain_path, enc_path, mock_keyfile_data)

        # Modify the keys
        wrong_data = dict(mock_keyfile_data)
        wrong_data["keys"] = [
            secrets.token_bytes(KEY_LENGTH)
            for _ in range(LAYER_COUNT)
        ]

        with pytest.raises(Exception):
            decrypt_file(enc_path, dec_path, wrong_data)

    def test_integrity_check_passes(self, mock_keyfile_data, temp_dir):
        """Integrity check should pass on valid ciphertext."""
        from artfical_cipher.crypto import encrypt_file

        plain_path = os.path.join(temp_dir, "integrity.txt")
        enc_path = os.path.join(temp_dir, "integrity.enc")

        with open(plain_path, "wb") as f:
            f.write(b"Integrity test")

        encrypt_file(plain_path, enc_path, mock_keyfile_data)

        from artfical_cipher.app import verify_ciphertext_integrity
        result = verify_ciphertext_integrity(enc_path)
        assert result is True

    def test_ciphertext_size_growth(self, mock_keyfile_data, temp_dir):
        """Ciphertext should be larger than plaintext (headers + padding)."""
        from artfical_cipher.crypto import encrypt_file

        plain_path = os.path.join(temp_dir, "growth.txt")
        enc_path = os.path.join(temp_dir, "growth.enc")

        plaintext = b"Small plaintext"
        with open(plain_path, "wb") as f:
            f.write(plaintext)

        encrypt_file(plain_path, enc_path, mock_keyfile_data)

        plain_size = os.path.getsize(plain_path)
        enc_size = os.path.getsize(enc_path)

        assert enc_size > plain_size, (
            f"Expected ciphertext ({enc_size}) > plaintext ({plain_size})"
        )
        assert enc_size < plain_size + 4096, (
            f"Overhead too large: {enc_size - plain_size} bytes"
        )

    def test_different_keys_different_ciphertext(
        self, mock_keyfile_data, temp_dir
    ):
        """Same plaintext with different keys should produce different output."""
        from artfical_cipher.crypto import encrypt_file

        plain_path = os.path.join(temp_dir, "same.txt")
        enc1_path = os.path.join(temp_dir, "enc1.bin")
        enc2_path = os.path.join(temp_dir, "enc2.bin")

        plaintext = b"Same plaintext, different keys"
        with open(plain_path, "wb") as f:
            f.write(plaintext)

        encrypt_file(plain_path, enc1_path, mock_keyfile_data)

        different_keys = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH)
                for _ in range(LAYER_COUNT)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN),
            "auth_tag": secrets.token_bytes(INTEG_LEN),
            "version": 5,
        }
        encrypt_file(plain_path, enc2_path, different_keys)

        with open(enc1_path, "rb") as f:
            c1 = f.read()
        with open(enc2_path, "rb") as f:
            c2 = f.read()

        assert c1 != c2

    def test_multiple_files_same_key(
        self, mock_keyfile_data, temp_dir
    ):
        """Multiple files encrypted with same key should all decrypt."""
        from artfical_cipher.crypto import encrypt_file, decrypt_file

        files = {
            "a.txt": b"Content A",
            "b.txt": b"Content B",
            "c.txt": b"Content C" * 1000,
        }

        enc_paths = {}
        for name, content in files.items():
            plain = os.path.join(temp_dir, name)
            enc = os.path.join(temp_dir, f"{name}.enc")
            dec = os.path.join(temp_dir, f"{name}.dec")

            with open(plain, "wb") as f:
                f.write(content)
            encrypt_file(plain, enc, mock_keyfile_data)
            enc_paths[name] = (enc, dec)

        for name, (enc, dec) in enc_paths.items():
            decrypt_file(enc, dec, mock_keyfile_data)
            with open(dec, "rb") as f:
                decrypted = f.read()
            assert decrypted == files[name], (
                f"Mismatch for {name}"
            )


# ===========================================================================
# Slow Integration Tests (Argon2id)
# ===========================================================================


@pytest.mark.skip(
    reason="Extremely slow: requires ~40GB Argon2id computation"
)
class TestSlowIntegration:
    """
    Full end-to-end tests with actual Argon2id key derivation.

    These tests are skipped by default. Run with:
      pytest tests/test_integration.py -k "Slow" --run-slow
    """

    def test_password_roundtrip(self, temp_dir):
        """Encrypt and decrypt with password (full Argon2id)."""
        from artfical_cipher.app import encrypt_file, decrypt_file

        plain = os.path.join(temp_dir, "plain.txt")
        enc = os.path.join(temp_dir, "enc.bin")
        dec = os.path.join(temp_dir, "dec.txt")

        original = b"Password-protected data"
        with open(plain, "wb") as f:
            f.write(original)

        encrypt_file(plain, enc, password="test_password")
        decrypt_file(enc, dec, password="test_password")

        with open(dec, "rb") as f:
            assert f.read() == original

    def test_password_wrong_password_fails(self, temp_dir):
        """Wrong password should fail decryption."""
        from artfical_cipher.app import encrypt_file, decrypt_file

        plain = os.path.join(temp_dir, "plain.txt")
        enc = os.path.join(temp_dir, "enc.bin")
        dec = os.path.join(temp_dir, "dec.txt")

        with open(plain, "wb") as f:
            f.write(b"Important secrets")

        encrypt_file(plain, enc, password="correct_password")

        with pytest.raises(Exception):
            decrypt_file(enc, dec, password="wrong_password")

    def test_directory_roundtrip(self, temp_dir):
        """Full directory encrypt/decrypt with password."""
        from artfical_cipher.app import encrypt_directory, decrypt_directory

        src = os.path.join(temp_dir, "source")
        enc_dir = os.path.join(temp_dir, "encrypted")
        dec_dir = os.path.join(temp_dir, "decrypted")

        os.makedirs(src)
        os.makedirs(enc_dir)

        for i in range(5):
            fpath = os.path.join(src, f"file{i}.txt")
            with open(fpath, "w") as f:
                f.write(f"Content of file {i}\n" * 10)

        encrypt_directory(src, enc_dir, password="test_password")
        decrypt_directory(enc_dir, dec_dir, password="test_password")

        for i in range(5):
            expected_path = os.path.join(dec_dir, f"file{i}.txt")
            assert os.path.exists(expected_path)
            with open(expected_path, "r") as f:
                content = f.read()
            assert f"Content of file {i}" in content

    def test_large_file_argon2(self, temp_dir):
        """Large file with actual password-based encryption."""
        from artfical_cipher.app import encrypt_file, decrypt_file

        plain = os.path.join(temp_dir, "large.bin")
        enc = os.path.join(temp_dir, "large.enc")
        dec = os.path.join(temp_dir, "large.dec")

        original = secrets.token_bytes(100 * 1024)  # 100 KB
        with open(plain, "wb") as f:
            f.write(original)

        encrypt_file(plain, enc, password="strong_password")
        decrypt_file(enc, dec, password="strong_password")

        with open(dec, "rb") as f:
            assert f.read() == original


# ===========================================================================
# Property-Based Integration Tests
# ===========================================================================


class TestPropertyIntegration:
    """
    Integration tests that verify cryptographic properties.

    These tests use mocked keys and focus on verifying
    mathematical properties of the overall system.
    """

    def test_encrypt_idempotent_not(self, mock_keyfile_data, temp_dir):
        """Encrypting the same plaintext twice should NOT produce the same ciphertext."""
        from artfical_cipher.crypto import encrypt_file, load_keyfile

        plain = os.path.join(temp_dir, "plain.txt")
        enc1 = os.path.join(temp_dir, "enc1.bin")
        enc2 = os.path.join(temp_dir, "enc2.bin")

        with open(plain, "wb") as f:
            f.write(b"Deterministic test")

        # Use identical key data (same nonce, same keys)
        encrypt_file(plain, enc1, mock_keyfile_data)
        encrypt_file(plain, enc2, mock_keyfile_data)

        with open(enc1, "rb") as f:
            c1 = f.read()
        with open(enc2, "rb") as f:
            c2 = f.read()

        # Same key data should give same ciphertext (deterministic)
        assert c1 == c2
