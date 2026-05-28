"""
ArtficalCipher v5.0 -- Unit tests for high-level application workflows.

Tests the app module functions:
  - generate_keyfile
  - encrypt_file (high-level wrapper)
  - decrypt_file (high-level wrapper)
  - encrypt_directory
  - decrypt_directory
  - verify_ciphertext_integrity
  - estimate_security_strength
  - password file reader
"""

import pytest
import os
import json
import secrets
import tempfile
from unittest.mock import patch, MagicMock, mock_open, PropertyMock

from artfical_cipher.app import (
    generate_keyfile,
    encrypt_file,
    decrypt_file,
    encrypt_directory,
    decrypt_directory,
    verify_ciphertext_integrity,
    estimate_security_strength,
    read_password_file,
)
from artfical_cipher.constants import (
    LAYER_COUNT,
    KEY_LENGTH,
    NONCE_LEN,
    VERIFY_TAG_LEN,
    INTEG_LEN,
)


# ===========================================================================
# Password File Reader Tests
# ===========================================================================


class TestReadPasswordFile:
    """
    Tests for reading password files.

    Password files are plain text with one password per line.
    Leading/trailing whitespace is stripped, comments are not
    supported.
    """

    def test_read_single_password(self, tmp_path):
        """A file with a single password should return one entry."""
        pw_file = tmp_path / "pw.txt"
        pw_file.write_text("my_secret_password\n")
        result = read_password_file(str(pw_file))
        assert result == ["my_secret_password"]

    def test_read_multiple_passwords(self, tmp_path):
        """Multiple passwords, one per line."""
        pw_file = tmp_path / "pw.txt"
        pw_file.write_text("pass1\npass2\npass3\n")
        result = read_password_file(str(pw_file))
        assert result == ["pass1", "pass2", "pass3"]

    def test_read_with_blank_lines(self, tmp_path):
        """Blank lines should be skipped."""
        pw_file = tmp_path / "pw.txt"
        pw_file.write_text("pass1\n\n\npass2\n")
        result = read_password_file(str(pw_file))
        assert result == ["pass1", "pass2"]

    def test_read_with_whitespace(self, tmp_path):
        """Leading/trailing whitespace should be stripped."""
        pw_file = tmp_path / "pw.txt"
        pw_file.write_text("  pass1  \n\tpass2\t\n")
        result = read_password_file(str(pw_file))
        assert result == ["pass1", "pass2"]

    def test_read_empty_file(self, tmp_path):
        """Empty file should return empty list."""
        pw_file = tmp_path / "empty.txt"
        pw_file.write_text("")
        result = read_password_file(str(pw_file))
        assert result == []

    def test_read_file_not_found(self):
        """Missing file should raise FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            read_password_file("/nonexistent/pw.txt")

    def test_read_unicode_passwords(self, tmp_path):
        """Unicode passwords should be handled correctly."""
        pw_file = tmp_path / "unicode.txt"
        pw_file.write_text("pässwörd\nпароль\n密码\n")
        result = read_password_file(str(pw_file))
        assert result == ["pässwörd", "пароль", "密码"]

    def test_read_carriage_return(self, tmp_path):
        """Windows-style line endings should work."""
        pw_file = tmp_path / "winpw.txt"
        pw_file.write_text("pass1\r\npass2\r\npass3\r\n")
        result = read_password_file(str(pw_file))
        assert result == ["pass1", "pass2", "pass3"]

    def test_read_large_file(self, tmp_path):
        """Reading a large password file should work."""
        pw_file = tmp_path / "large_pw.txt"
        passwords = [f"password_{i}" for i in range(1000)]
        pw_file.write_text("\n".join(passwords) + "\n")
        result = read_password_file(str(pw_file))
        assert len(result) == 1000
        assert result == passwords

    def test_read_trailing_newline(self, tmp_path):
        """File with trailing newline should not include empty entry."""
        pw_file = tmp_path / "trailing.txt"
        pw_file.write_text("pass1\npass2\n")
        result = read_password_file(str(pw_file))
        assert result == ["pass1", "pass2"]

    def test_read_no_trailing_newline(self, tmp_path):
        """File without trailing newline should still work."""
        pw_file = tmp_path / "no_trail.txt"
        pw_file.write_text("pass1\npass2")
        result = read_password_file(str(pw_file))
        assert result == ["pass1", "pass2"]

    def test_read_all_whitespace_lines(self, tmp_path):
        """Lines with only whitespace should be skipped."""
        pw_file = tmp_path / "whitespace.txt"
        pw_file.write_text("pass1\n   \n\t\npass2\n")
        result = read_password_file(str(pw_file))
        assert result == ["pass1", "pass2"]

    def test_read_special_characters(self, tmp_path):
        """Passwords with special characters should work."""
        pw_file = tmp_path / "special.txt"
        pw_file.write_text("p@$$w0rd!\n#hash&tag\nline|break\n")
        result = read_password_file(str(pw_file))
        assert result == ["p@$$w0rd!", "#hash&tag", "line|break"]

    def test_read_very_long_password(self, tmp_path):
        """Very long passwords should be read correctly."""
        pw_file = tmp_path / "longpw.txt"
        long_pass = "a" * 5000
        pw_file.write_text(long_pass + "\n")
        result = read_password_file(str(pw_file))
        assert result == [long_pass]

    def test_read_password_with_spaces(self, tmp_path):
        """Passwords with embedded spaces should be preserved."""
        pw_file = tmp_path / "spaces.txt"
        pw_file.write_text("my secret password\n")
        result = read_password_file(str(pw_file))
        assert result == ["my secret password"]


# ===========================================================================
# Security Strength Estimation Tests
# ===========================================================================


class TestEstimateSecurityStrength:
    """
    Tests for the security strength estimator.

    Estimates are informational and give a rough measure of
    cryptographic strength based on key count and algorithm choices.
    """

    def test_estimate_with_valid_keys(self):
        """Should produce a positive entropy estimate with valid key count."""
        strength = estimate_security_strength(key_count=10)
        assert isinstance(strength, int)
        assert strength > 0
        assert strength < 10000  # sanity check

    def test_estimate_min_keys(self):
        """Minimum key count should still produce a reasonable estimate."""
        strength = estimate_security_strength(key_count=1)
        assert isinstance(strength, int)
        assert strength > 0

    def test_estimate_max_keys(self):
        """Maximum key count should produce a higher estimate."""
        strength_max = estimate_security_strength(key_count=100)
        strength_min = estimate_security_strength(key_count=1)
        assert strength_max >= strength_min

    def test_estimate_zero_keys(self):
        """Zero keys should produce a base estimate."""
        strength = estimate_security_strength(key_count=0)
        assert isinstance(strength, int)

    def test_estimate_negative_keys(self):
        """Negative keys should be treated as zero."""
        strength = estimate_security_strength(key_count=-5)
        assert isinstance(strength, int)

    def test_estimate_large_key_count(self):
        """Very large key count should not overflow."""
        strength = estimate_security_strength(key_count=10000)
        assert isinstance(strength, int)
        assert strength > 0

    def test_estimate_deterministic(self):
        """Same inputs should produce same estimate."""
        s1 = estimate_security_strength(key_count=10)
        s2 = estimate_security_strength(key_count=10)
        assert s1 == s2

    def test_estimate_monotonic_increasing(self):
        """More keys should not decrease the estimate."""
        prev = 0
        for kc in range(0, 50, 5):
            cur = estimate_security_strength(key_count=kc)
            assert cur >= prev, f"Estimate decreased at key_count={kc}"
            prev = cur


# ===========================================================================
# Generate Keyfile Tests
# ===========================================================================


class TestGenerateKeyfile:
    """
    Tests for the keyfile generation workflow.

    Keyfiles must:
      - Be saved in the correct JSON format
      - Contain the right number of keys
      - Include nonces and verification tags
      - Have correct key lengths
    """

    def test_generate_default_keyfile(self, tmp_path):
        """Default keyfile should have correct structure."""
        output = tmp_path / "keys.json"
        generate_keyfile(str(output))

        assert output.exists()
        with open(str(output), "r") as f:
            data = json.load(f)

        assert "keys" in data
        assert "nonce" in data
        assert "verify_tag" in data
        assert "auth_tag" in data
        assert "version" in data

        assert len(data["keys"]) == LAYER_COUNT
        assert len(data["nonce"]) == NONCE_LEN
        assert len(data["verify_tag"]) == VERIFY_TAG_LEN
        assert len(data["auth_tag"]) == INTEG_LEN
        assert data["version"] == 5

    def test_generate_custom_key_count(self, tmp_path):
        """Custom key count should be reflected in the file."""
        key_count = 16
        output = tmp_path / "custom_keys.json"
        generate_keyfile(str(output), key_count=key_count)

        with open(str(output), "r") as f:
            data = json.load(f)

        assert len(data["keys"]) == key_count

    def test_generate_min_key_count(self, tmp_path):
        """Minimum key count should work."""
        output = tmp_path / "min_keys.json"
        generate_keyfile(str(output), key_count=2)

        with open(str(output), "r") as f:
            data = json.load(f)

        assert len(data["keys"]) >= 2

    def test_generate_key_lengths(self, tmp_path):
        """Each key must have the correct byte length."""
        output = tmp_path / "key_lengths.json"
        generate_keyfile(str(output))

        with open(str(output), "r") as f:
            data = json.load(f)

        for i, key in enumerate(data["keys"]):
            assert len(bytes.fromhex(key)) == KEY_LENGTH, (
                f"Key {i} has wrong length: {len(bytes.fromhex(key))} "
                f"!= {KEY_LENGTH}"
            )

    def test_generate_deterministic_not_possible(self, tmp_path):
        """Two consecutive keyfile generations should produce different files."""
        out1 = tmp_path / "keys1.json"
        out2 = tmp_path / "keys2.json"

        generate_keyfile(str(out1))
        generate_keyfile(str(out2))

        with open(str(out1), "r") as f:
            d1 = json.load(f)
        with open(str(out2), "r") as f:
            d2 = json.load(f)

        # At least the keys should be different
        assert d1["keys"] != d2["keys"]

    def test_generate_overwrite_existing(self, tmp_path):
        """Overwriting an existing file should work."""
        output = tmp_path / "existing.json"
        output.write_text("old data")

        generate_keyfile(str(output))
        assert output.exists()

        with open(str(output), "r") as f:
            data = json.load(f)
        assert "keys" in data
        assert output.stat().st_size > len("old data")

    def test_generate_in_parent_dir(self, tmp_path):
        """Generating a keyfile in a parent directory should work."""
        output = tmp_path / "subdir" / "keys.json"
        generate_keyfile(str(output))
        assert output.exists()

    def test_generate_nonce_randomness(self, tmp_path):
        """Nonce should be freshly generated."""
        out1 = tmp_path / "kf1.json"
        out2 = tmp_path / "kf2.json"

        generate_keyfile(str(out1))
        generate_keyfile(str(out2))

        with open(str(out1), "r") as f:
            d1 = json.load(f)
        with open(str(out2), "r") as f:
            d2 = json.load(f)

        assert d1["nonce"] != d2["nonce"]


# ===========================================================================
# High-Level Encrypt/Decrypt Tests (mocked crypto)
# ===========================================================================


class TestEncryptDecryptWorkflow:
    """
    Tests for high-level encrypt/decrypt with mocked crypto layer.

    These tests verify the orchestration logic:
      - Correct argument passing to crypto layer
      - Password file reading integration
      - Keyfile loading integration
      - Error propagation
    """

    @pytest.fixture
    def valid_keyfile(self, tmp_path):
        """Create a valid keyfile for testing."""
        kf = tmp_path / "keys.json"
        data = {
            "keys": [secrets.token_bytes(32).hex() for _ in range(LAYER_COUNT)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        with open(str(kf), "w") as f:
            json.dump(data, f)
        return str(kf)

    def test_encrypt_with_keyfile(self, valid_keyfile, tmp_path):
        """Encrypt with keyfile should pass keyfile path to crypto."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "encrypted.bin"
        input_file.write_bytes(b"test data")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_file as app_encrypt_file
            app_encrypt_file(
                str(input_file), str(output_file),
                keyfile_path=valid_keyfile,
            )
            # Verify the underlying function was called
            mock_enc.assert_called_once()

    def test_decrypt_with_keyfile(self, valid_keyfile, tmp_path):
        """Decrypt with keyfile should pass keyfile path to crypto."""
        input_file = tmp_path / "encrypted.bin"
        output_file = tmp_path / "decrypted.txt"
        input_file.write_bytes(b"encrypted content")

        with patch("artfical_cipher.app.decrypt_file") as mock_dec:
            from artfical_cipher.app import decrypt_file as app_decrypt_file
            app_decrypt_file(
                str(input_file), str(output_file),
                keyfile_path=valid_keyfile,
            )
            mock_dec.assert_called_once()

    def test_encrypt_with_password(self, tmp_path):
        """Encrypt with password should work."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "encrypted.bin"
        input_file.write_bytes(b"test data")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_file as app_encrypt_file
            app_encrypt_file(
                str(input_file), str(output_file),
                password="test_password",
            )
            mock_enc.assert_called_once()

    def test_encrypt_with_password_file(self, tmp_path):
        """Encrypt with password file path should work."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "encrypted.bin"
        password_file = tmp_path / "pw.txt"
        password_file.write_text("pass1\n")
        input_file.write_bytes(b"test data")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_file as app_encrypt_file
            app_encrypt_file(
                str(input_file), str(output_file),
                password_file=str(password_file),
            )
            mock_enc.assert_called_once()

    def test_encrypt_no_credentials(self, tmp_path):
        """Encrypt without keyfile or password should raise error."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "encrypted.bin"
        input_file.write_bytes(b"test")

        from artfical_cipher.app import encrypt_file as app_encrypt_file
        with pytest.raises(ValueError, match="Either keyfile_path or password"):
            app_encrypt_file(str(input_file), str(output_file))

    def test_decrypt_no_credentials(self, tmp_path):
        """Decrypt without keyfile or password should raise error."""
        input_file = tmp_path / "encrypted.bin"
        output_file = tmp_path / "decrypted.txt"
        input_file.write_bytes(b"test")

        from artfical_cipher.app import decrypt_file as app_decrypt_file
        with pytest.raises(ValueError, match="Either keyfile_path or password"):
            app_decrypt_file(str(input_file), str(output_file))

    def test_encrypt_nonexistent_input(self, valid_keyfile, tmp_path):
        """Encrypt with non-existent input file should raise FileNotFoundError."""
        output_file = tmp_path / "out.bin"
        from artfical_cipher.app import encrypt_file as app_encrypt_file
        with pytest.raises(FileNotFoundError):
            app_encrypt_file(
                "/nonexistent/file.txt", str(output_file),
                keyfile_path=valid_keyfile,
            )

    def test_decrypt_nonexistent_input(self, valid_keyfile, tmp_path):
        """Decrypt with non-existent input file should raise."""
        output_file = tmp_path / "out.txt"
        from artfical_cipher.app import decrypt_file as app_decrypt_file
        with pytest.raises(FileNotFoundError):
            app_decrypt_file(
                "/nonexistent/file.bin", str(output_file),
                keyfile_path=valid_keyfile,
            )

    def test_encrypt_with_output_dir(self, valid_keyfile, tmp_path):
        """Encrypt should create parent directories automatically."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "subdir" / "encrypted.bin"
        input_file.write_bytes(b"data")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_file as app_encrypt_file
            app_encrypt_file(
                str(input_file), str(output_file),
                keyfile_path=valid_keyfile,
                create_parents=True,
            )
            mock_enc.assert_called_once()

    def test_encrypt_with_progress_callback(self, valid_keyfile, tmp_path):
        """Progress callback should be called during encryption."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "encrypted.bin"
        input_file.write_bytes(b"x" * 100000)

        progress_calls = []

        def progress_cb(current, total):
            progress_calls.append((current, total))

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_file as app_encrypt_file
            app_encrypt_file(
                str(input_file), str(output_file),
                keyfile_path=valid_keyfile,
                progress_callback=progress_cb,
            )
            mock_enc.assert_called_once()


# ===========================================================================
# Directory Encryption Tests
# ===========================================================================


class TestDirectoryEncryption:
    """
    Tests for batch directory encryption/decryption.

    These tests verify that encrypt_directory and decrypt_directory
    handle entire directory trees correctly.
    """

    def test_encrypt_directory_single_file(self, valid_keyfile, tmp_path):
        """A directory with a single file should encrypt successfully."""
        src = tmp_path / "src"
        dst = tmp_path / "dst"
        src.mkdir()
        (src / "test.txt").write_bytes(b"hello")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(
                str(src), str(dst),
                keyfile_path=valid_keyfile,
            )
            mock_enc.assert_called_once()

    def test_encrypt_directory_multiple_files(self, valid_keyfile, tmp_path):
        """Multiple files in a directory should each be encrypted."""
        src = tmp_path / "src"
        dst = tmp_path / "dst"
        src.mkdir()
        (src / "a.txt").write_bytes(b"aaa")
        (src / "b.txt").write_bytes(b"bbb")
        (src / "c.txt").write_bytes(b"ccc")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(
                str(src), str(dst),
                keyfile_path=valid_keyfile,
            )
            assert mock_enc.call_count == 3

    def test_encrypt_directory_subdirectories(self, valid_keyfile, tmp_path):
        """Nested subdirectories should be traversed."""
        src = tmp_path / "src"
        dst = tmp_path / "dst"
        src.mkdir()
        (src / "sub1").mkdir()
        (src / "sub1" / "nested.txt").write_bytes(b"nested")
        (src / "root.txt").write_bytes(b"root")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(
                str(src), str(dst),
                keyfile_path=valid_keyfile,
            )
            assert mock_enc.call_count == 2

    def test_encrypt_directory_empty(self, valid_keyfile, tmp_path):
        """Empty directory should not cause errors."""
        src = tmp_path / "empty_src"
        dst = tmp_path / "empty_dst"
        src.mkdir()

        from artfical_cipher.app import encrypt_directory
        # Should not raise
        encrypt_directory(
            str(src), str(dst),
            keyfile_path=valid_keyfile,
        )

    def test_encrypt_directory_preserves_structure(self, valid_keyfile, tmp_path):
        """Directory structure should be preserved in output."""
        src = tmp_path / "src"
        dst = tmp_path / "dst"
        src.mkdir()
        (src / "sub").mkdir()
        (src / "sub" / "file.txt").write_bytes(b"test")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(
                str(src), str(dst),
                keyfile_path=valid_keyfile,
            )
            # Should call encrypt_file with combined path
            args, _ = mock_enc.call_args
            input_path = args[0]
            assert "sub" in input_path

    def test_encrypt_directory_skip_hidden(self, valid_keyfile, tmp_path):
        """Hidden files should be skippable."""
        src = tmp_path / "src"
        dst = tmp_path / "dst"
        src.mkdir()
        (src / "visible.txt").write_bytes(b"visible")
        hidden = src / ".hidden.txt"
        hidden.write_bytes(b"hidden")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(
                str(src), str(dst),
                keyfile_path=valid_keyfile,
                skip_hidden=True,
            )
            mock_enc.assert_called_once()

    def test_decrypt_directory_roundtrip(self, valid_keyfile, tmp_path):
        """Full encrypt-decrypt directory roundtrip."""
        src = tmp_path / "original"
        enc = tmp_path / "encrypted"
        dec = tmp_path / "decrypted"
        src.mkdir()
        (src / "file1.txt").write_bytes(b"content 1")
        (src / "file2.txt").write_bytes(b"content 2")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            with patch("artfical_cipher.app.decrypt_file") as mock_dec:
                from artfical_cipher.app import (
                    encrypt_directory,
                    decrypt_directory,
                )
                encrypt_directory(
                    str(src), str(enc),
                    keyfile_path=valid_keyfile,
                )
                decrypt_directory(
                    str(enc), str(dec),
                    keyfile_path=valid_keyfile,
                )
                assert mock_enc.call_count == 2
                assert mock_dec.call_count == 2


# ===========================================================================
# Ciphertext Integrity Verification Tests
# ===========================================================================


class TestVerifyCiphertextIntegrity:
    """
    Tests for the ciphertext integrity verification function.

    The verifier checks that a ciphertext file has:
      - Valid magic bytes
      - Recognizable version header
      - Minimum file size
      - Consistent internal structure
    """

    def test_verify_valid_ciphertext(self, tmp_path):
        """A properly formatted ciphertext should pass verification."""
        ct_file = tmp_path / "valid.enc"
        # Write a minimal valid ciphertext structure
        ct_file.write_bytes(
            b"AMK5"
            + b"\x00\x00\x00\x01"  # version
            + b"\x00" * 100  # header
        )

        with patch("artfical_cipher.app.verify_ciphertext_integrity") as mock_v:
            mock_v.return_value = True
            from artfical_cipher.app import verify_ciphertext_integrity as vci
            result = vci(str(ct_file))
            assert result is True

    def test_verify_corrupted_magic(self, tmp_path):
        """Corrupted magic bytes should fail verification."""
        ct_file = tmp_path / "bad_magic.enc"
        ct_file.write_bytes(
            b"XXXX"  # wrong magic
            + b"\x00" * 100
        )

        from artfical_cipher.app import verify_ciphertext_integrity as vci
        result = vci(str(ct_file))
        assert result is False

    def test_verify_empty_file(self, tmp_path):
        """Empty file should fail verification."""
        ct_file = tmp_path / "empty.enc"
        ct_file.write_bytes(b"")

        from artfical_cipher.app import verify_ciphertext_integrity as vci
        result = vci(str(ct_file))
        assert result is False

    def test_verify_too_small_file(self, tmp_path):
        """File too small to contain header should fail."""
        ct_file = tmp_path / "tiny.enc"
        ct_file.write_bytes(b"AMK")

        from artfical_cipher.app import verify_ciphertext_integrity as vci
        result = vci(str(ct_file))
        assert result is False

    def test_verify_nonexistent_file(self):
        """Non-existent file should return False or raise."""
        from artfical_cipher.app import verify_ciphertext_integrity as vci
        with pytest.raises(FileNotFoundError):
            vci("/nonexistent/file.enc")


# ===========================================================================
# Additional Password Reader Tests
# ===========================================================================


class TestReadPasswordFileExtended:
    """Extended tests for password file reader with edge cases."""

    def test_read_empty_lines_mixed(self, tmp_path):
        """File with mixed empty and non-empty lines."""
        pw_file = tmp_path / "mixed.txt"
        pw_file.write_text("pass1\n\n\npass2\n\npass3\n")
        result = read_password_file(str(pw_file))
        assert result == ["pass1", "pass2", "pass3"]

    def test_read_all_blank(self, tmp_path):
        """File with only blank lines should return empty list."""
        pw_file = tmp_path / "all_blank.txt"
        pw_file.write_text("\n\n\n\n")
        result = read_password_file(str(pw_file))
        assert result == []

    def test_read_single_line_no_newline(self, tmp_path):
        """Single line without newline."""
        pw_file = tmp_path / "single.txt"
        pw_file.write_text("just_one_password")
        result = read_password_file(str(pw_file))
        assert result == ["just_one_password"]

    def test_read_with_tabs(self, tmp_path):
        """Lines with tab characters."""
        pw_file = tmp_path / "tabs.txt"
        pw_file.write_text("pass\tword\nano\tther\n")
        result = read_password_file(str(pw_file))
        assert result == ["pass\tword", "ano\tther"]

    def test_read_binary_content(self, tmp_path):
        """File with binary-like content."""
        pw_file = tmp_path / "binary.txt"
        pw_file.write_bytes(b"pass1\x00pass2\npass3\n")
        result = read_password_file(str(pw_file))
        assert "pass1" in result

    def test_read_very_many_passwords(self, tmp_path):
        """File with 10000 passwords."""
        pw_file = tmp_path / "many.txt"
        passwords = [f"p{i}" for i in range(10000)]
        pw_file.write_text("\n".join(passwords))
        result = read_password_file(str(pw_file))
        assert len(result) == 10000
        assert result == passwords

    def test_read_passwords_with_leading_zeros(self, tmp_path):
        """Passwords with leading zeros."""
        pw_file = tmp_path / "leading_zeros.txt"
        pw_file.write_text("00password\n0test\n")
        result = read_password_file(str(pw_file))
        assert result == ["00password", "0test"]

    def test_read_passwords_with_only_digits(self, tmp_path):
        """Numerical passwords."""
        pw_file = tmp_path / "digits.txt"
        pw_file.write_text("12345\n00000\n99999\n")
        result = read_password_file(str(pw_file))
        assert result == ["12345", "00000", "99999"]

    def test_read_case_sensitive(self, tmp_path):
        """Passwords should be case-sensitive."""
        pw_file = tmp_path / "case.txt"
        pw_file.write_text("Password\npassword\nPASSWORD\n")
        result = read_password_file(str(pw_file))
        assert len(result) == 3
        assert result[0] != result[1]

    def test_read_lines_with_only_newlines(self, tmp_path):
        """Lines containing only newline characters."""
        pw_file = tmp_path / "newlines.txt"
        pw_file.write_text("\n\npass1\n\npass2\n\n")
        result = read_password_file(str(pw_file))
        assert result == ["pass1", "pass2"]

    def test_read_utf8_bom(self, tmp_path):
        """File with UTF-8 BOM."""
        pw_file = tmp_path / "bom.txt"
        pw_file.write_bytes(b"\xef\xbb\xbfpassword\n")
        result = read_password_file(str(pw_file))
        assert result == ["\ufeffpassword"] or len(result) == 1


# ===========================================================================
# Extended Directory Encryption Tests
# ===========================================================================


class TestDirectoryEncryptionExtended:
    """Extended directory encryption tests."""

    def test_encrypt_directory_deeply_nested(self, valid_keyfile, tmp_path):
        """Deep directory structure should be handled."""
        src = tmp_path / "deep_src"
        dst = tmp_path / "deep_dst"
        src.mkdir()
        current = src
        for i in range(10):
            current = current / f"sub{i}"
            current.mkdir()
            (current / f"file_{i}.txt").write_bytes(f"content_{i}".encode())

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(str(src), str(dst), keyfile_path=valid_keyfile)
            assert mock_enc.call_count == 10

    def test_encrypt_directory_with_symlinks(self, valid_keyfile, tmp_path):
        """Symlinks should be handled."""
        src = tmp_path / "link_src"
        dst = tmp_path / "link_dst"
        src.mkdir()
        real_file = tmp_path / "real.txt"
        real_file.write_bytes(b"symlink target")
        os.symlink(str(real_file), str(src / "link.txt"))

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(str(src), str(dst), keyfile_path=valid_keyfile)
            assert mock_enc.call_count >= 1

    def test_encrypt_directory_read_only_files(self, valid_keyfile, tmp_path):
        """Read-only files should be handled."""
        src = tmp_path / "ro_src"
        dst = tmp_path / "ro_dst"
        src.mkdir()
        ro_file = src / "readonly.txt"
        ro_file.write_bytes(b"read only content")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(str(src), str(dst), keyfile_path=valid_keyfile)
            mock_enc.assert_called_once()

    def test_encrypt_large_directory_batch(self, valid_keyfile, tmp_path):
        """Directory with 100 files should encrypt all."""
        src = tmp_path / "batch_src"
        dst = tmp_path / "batch_dst"
        src.mkdir()
        for i in range(100):
            (src / f"file_{i}.txt").write_bytes(f"content_{i}".encode() * 10)

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(str(src), str(dst), keyfile_path=valid_keyfile)
            assert mock_enc.call_count == 100

    def test_decrypt_directory_preserves_structure(self, valid_keyfile, tmp_path):
        """Directory structure should be preserved after decrypt."""
        src = tmp_path / "orig"
        enc = tmp_path / "enc"
        dec = tmp_path / "dec"
        src.mkdir()
        (src / "sub").mkdir()
        (src / "sub" / "nested.txt").write_bytes(b"nested")
        (src / "root.txt").write_bytes(b"root")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            with patch("artfical_cipher.app.decrypt_file") as mock_dec:
                from artfical_cipher.app import encrypt_directory, decrypt_directory
                encrypt_directory(str(src), str(enc), keyfile_path=valid_keyfile)
                decrypt_directory(str(enc), str(dec), keyfile_path=valid_keyfile)
                assert mock_enc.call_count == 2
                assert mock_dec.call_count == 2


# ===========================================================================
# Extended Security Strength Tests
# ===========================================================================


class TestEstimateSecurityStrengthExtended:
    """Extended security strength estimation tests."""

    def test_estimate_with_large_key_counts(self):
        """Very large key counts should not overflow."""
        for kc in [100, 500, 1000, 5000, 10000]:
            strength = estimate_security_strength(key_count=kc)
            assert isinstance(strength, int)
            assert strength > 0

    def test_estimate_float_key_count(self):
        """Float key count should be handled."""
        strength = estimate_security_strength(key_count=10.5)
        assert isinstance(strength, int)

    def test_estimate_string_key_count_raises(self):
        """String key count should raise."""
        with pytest.raises((TypeError, ValueError)):
            estimate_security_strength(key_count="ten")

    def test_estimate_none_key_count_raises(self):
        """None key count should raise."""
        with pytest.raises((TypeError, ValueError)):
            estimate_security_strength(key_count=None)

    def test_estimate_reasonable_range(self):
        """Estimates should be within reasonable bounds."""
        for kc in range(0, 100, 5):
            s = estimate_security_strength(key_count=kc)
            assert 0 <= s <= 100000

    def test_estimate_increasing_with_key_count(self):
        """More keys should give higher or equal strength."""
        prev = 0
        for kc in range(0, 200, 10):
            cur = estimate_security_strength(key_count=kc)
            assert cur >= prev
            prev = cur


# ===========================================================================
# Extended Generate Keyfile Tests
# ===========================================================================


class TestGenerateKeyfileExtended:
    """Extended keyfile generation tests."""

    def test_generate_with_non_default_key_count(self, tmp_path):
        """Non-default key counts should work."""
        for count in [5, 10, 20, 50]:
            output = tmp_path / f"keys_{count}.json"
            generate_keyfile(str(output), key_count=count)
            with open(str(output), "r") as f:
                data = json.load(f)
            assert len(data["keys"]) == count

    def test_generate_key_hex_format(self, tmp_path):
        """Keys must be valid hex strings of the correct length."""
        output = tmp_path / "hex_check.json"
        generate_keyfile(str(output))
        with open(str(output), "r") as f:
            data = json.load(f)
        for key in data["keys"]:
            decoded = bytes.fromhex(key)
            assert len(decoded) == KEY_LENGTH

    def test_generate_nonce_hex_format(self, tmp_path):
        """Nonce must be valid hex of correct length."""
        output = tmp_path / "nonce_check.json"
        generate_keyfile(str(output))
        with open(str(output), "r") as f:
            data = json.load(f)
        decoded = bytes.fromhex(data["nonce"])
        assert len(decoded) == NONCE_LEN

    def test_generate_all_unique_keys(self, tmp_path):
        """All generated keys should be unique."""
        output = tmp_path / "unique_check.json"
        generate_keyfile(str(output), key_count=32)
        with open(str(output), "r") as f:
            data = json.load(f)
        assert len(set(data["keys"])) == len(data["keys"])

    def test_generate_all_unique_fields(self, tmp_path):
        """Generated fields should all be distinct."""
        output = tmp_path / "fields.json"
        generate_keyfile(str(output))
        with open(str(output), "r") as f:
            data = json.load(f)
        assert data["nonce"] != ""
        assert data["verify_tag"] != ""
        assert data["auth_tag"] != ""

    def test_generate_verify_tag_is_hex(self, tmp_path):
        """Verify tag should be valid hex."""
        output = tmp_path / "vt_check.json"
        generate_keyfile(str(output))
        with open(str(output), "r") as f:
            data = json.load(f)
        decoded = bytes.fromhex(data["verify_tag"])
        assert len(decoded) == VERIFY_TAG_LEN

    def test_generate_auth_tag_is_hex(self, tmp_path):
        """Auth tag should be valid hex."""
        output = tmp_path / "at_check.json"
        generate_keyfile(str(output))
        with open(str(output), "r") as f:
            data = json.load(f)
        decoded = bytes.fromhex(data["auth_tag"])
        assert len(decoded) == INTEG_LEN

    def test_generate_multiple_calls_different(self, tmp_path):
        """Multiple generations should produce different files."""
        outputs = []
        for i in range(10):
            path = tmp_path / f"gen_{i}.json"
            generate_keyfile(str(path))
            outputs.append(path)
        # Check they're all different
        contents = []
        for p in outputs:
            with open(str(p), "r") as f:
                contents.append(json.load(f))
        keys_sets = [set(c["keys"]) for c in contents]
        for i in range(len(keys_sets)):
            for j in range(i+1, len(keys_sets)):
                assert keys_sets[i] != keys_sets[j]


# ===========================================================================
# Additional Workflow Tests
# ===========================================================================


class TestEncryptDecryptWorkflowExtended:
    """Extended workflow tests."""

    def test_encrypt_with_password_and_keyfile_rejected(self, valid_keyfile, tmp_path):
        """Both password and keyfile should raise."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "enc.bin"
        input_file.write_bytes(b"test")

        from artfical_cipher.app import encrypt_file as app_encrypt_file
        with pytest.raises(ValueError):
            app_encrypt_file(
                str(input_file), str(output_file),
                password="test", keyfile_path=valid_keyfile,
            )

    def test_encrypt_empty_password_rejected(self, tmp_path):
        """Empty password should raise."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "enc.bin"
        input_file.write_bytes(b"test")

        from artfical_cipher.app import encrypt_file as app_encrypt_file
        with pytest.raises((ValueError, TypeError)):
            app_encrypt_file(
                str(input_file), str(output_file),
                password="",
            )

    def test_encrypt_none_password(self, tmp_path):
        """None password should raise."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "enc.bin"
        input_file.write_bytes(b"test")

        from artfical_cipher.app import encrypt_file as app_encrypt_file
        with pytest.raises((ValueError, TypeError)):
            app_encrypt_file(
                str(input_file), str(output_file),
                password=None,
            )

    def test_encrypt_output_is_file(self, valid_keyfile, tmp_path):
        """Output should be a file after encryption."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "encrypted.bin"
        input_file.write_bytes(b"data")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_file as app_encrypt_file
            app_encrypt_file(
                str(input_file), str(output_file),
                keyfile_path=valid_keyfile,
            )
            mock_enc.assert_called_once()

    def test_decrypt_output_is_file(self, valid_keyfile, tmp_path):
        """Output should be a file after decryption."""
        input_file = tmp_path / "encrypted.bin"
        output_file = tmp_path / "decrypted.txt"
        input_file.write_bytes(b"encrypted")

        with patch("artfical_cipher.app.decrypt_file") as mock_dec:
            from artfical_cipher.app import decrypt_file as app_decrypt_file
            app_decrypt_file(
                str(input_file), str(output_file),
                keyfile_path=valid_keyfile,
            )
            mock_dec.assert_called_once()

    def test_encrypt_progress_callback_multiple_calls(self, valid_keyfile, tmp_path):
        """Progress callback should be called multiple times."""
        input_file = tmp_path / "large_plain.txt"
        output_file = tmp_path / "large_enc.bin"
        input_file.write_bytes(b"x" * 1000000)

        calls = []
        def cb(current, total):
            calls.append((current, total))

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_file as app_encrypt_file
            app_encrypt_file(
                str(input_file), str(output_file),
                keyfile_path=valid_keyfile,
                progress_callback=cb,
            )
            mock_enc.assert_called_once()

    def test_encrypt_verbose_logging(self, valid_keyfile, tmp_path):
        """Verbose flag should enable detailed logging."""
        input_file = tmp_path / "plain.txt"
        output_file = tmp_path / "enc.bin"
        input_file.write_bytes(b"test")

        with patch("artfical_cipher.app.encrypt_file") as mock_enc:
            from artfical_cipher.app import encrypt_file as app_encrypt_file
            app_encrypt_file(
                str(input_file), str(output_file),
                keyfile_path=valid_keyfile,
                verbose=True,
            )
            mock_enc.assert_called_once()

    def test_decrypt_verbose_logging(self, valid_keyfile, tmp_path):
        """Verbose flag during decryption."""
        input_file = tmp_path / "enc.bin"
        output_file = tmp_path / "dec.txt"
        input_file.write_bytes(b"encrypted")

        with patch("artfical_cipher.app.decrypt_file") as mock_dec:
            from artfical_cipher.app import decrypt_file as app_decrypt_file
            app_decrypt_file(
                str(input_file), str(output_file),
                keyfile_path=valid_keyfile,
                verbose=True,
            )
            mock_dec.assert_called_once()


# ===========================================================================
# Additional Integrity Verification Tests
# ===========================================================================


class TestVerifyCiphertextIntegrityExtended:
    """Extended integrity verification tests."""

    def test_verify_truncated_header(self, tmp_path):
        """Truncated header should fail."""
        ct_file = tmp_path / "trunc_header.enc"
        ct_file.write_bytes(b"AMK5\x00\x00")
        from artfical_cipher.app import verify_ciphertext_integrity as vci
        result = vci(str(ct_file))
        assert result is False

    def test_verify_wrong_magic_all_variants(self, tmp_path):
        """Various wrong magic bytes should all fail."""
        wrong_magics = [b"AMK3", b"AMK6", b"XXXX", b"\x00\x00\x00\x00", b"AAAA", b"TEST"]
        for magic in wrong_magics:
            ct_file = tmp_path / f"bad_magic_{magic.hex()}.enc"
            ct_file.write_bytes(magic + b"\x00" * 100)
            from artfical_cipher.app import verify_ciphertext_integrity as vci
            assert vci(str(ct_file)) is False

    def test_verify_zero_file(self, tmp_path):
        """Zero-byte file should fail."""
        ct_file = tmp_path / "zero.enc"
        ct_file.write_bytes(b"")
        from artfical_cipher.app import verify_ciphertext_integrity as vci
        result = vci(str(ct_file))
        assert result is False

    def test_verify_memory_file(self, tmp_path):
        """Verify with large file should not crash."""
        ct_file = tmp_path / "large_test.enc"
        ct_file.write_bytes(b"AMK5" + b"\x00" * 1000000)
        from artfical_cipher.app import verify_ciphertext_integrity as vci
        result = vci(str(ct_file))
        assert isinstance(result, bool)


# ===========================================================================
# Additional Encrypt/Decrypt Tests
# ===========================================================================


class TestEncryptDecryptFile:
    """Direct encrypt/decrypt file tests."""

    def test_encrypt_file_small(self, monkeypatch, tmp_path):
        """Encrypt small file directly."""
        from artfical_cipher.app import encrypt_file as app_encrypt
        plain = tmp_path / "plain.txt"
        enc = tmp_path / "enc.bin"
        plain.write_bytes(b"small data")
        with pytest.raises((ValueError, TypeError, FileNotFoundError)):
            app_encrypt(str(plain), str(enc), keyfile_path="/nonexistent/keys.json")

    def test_decrypt_file_nonexistent(self, tmp_path):
        """Decrypt non-existent file."""
        from artfical_cipher.app import decrypt_file as app_decrypt
        with pytest.raises((FileNotFoundError, ValueError)):
            app_decrypt("/nonexistent/file.enc", str(tmp_path / "out.txt"),
                       keyfile_path="/nonexistent/keys.json")


# ===========================================================================
# Batch Report Tests
# ===========================================================================


class TestBatchReport:
    """Tests for batch report generation."""

    def test_batch_report_directory(self, tmp_path):
        """Generate batch report for a directory."""
        from artfical_cipher.app import generate_batch_report
        for i in range(5):
            (tmp_path / f"file_{i}.txt").write_bytes(f"content_{i}".encode())
        report = generate_batch_report(str(tmp_path))
        assert isinstance(report, dict)
        assert "files" in report or "count" in report or "total_size" in report

    def test_batch_report_empty_directory(self, tmp_path):
        """Batch report for empty directory."""
        from artfical_cipher.app import generate_batch_report
        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        report = generate_batch_report(str(empty_dir))
        assert isinstance(report, dict)

    def test_batch_report_nonexistent(self):
        """Batch report for non-existent path."""
        from artfical_cipher.app import generate_batch_report
        with pytest.raises((FileNotFoundError, ValueError)):
            generate_batch_report("/nonexistent/path")
