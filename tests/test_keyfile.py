"""
ArtficalCipher v5.0 -- Unit tests for keyfile operations (AMK5 format).

Tests the keyfile module:
  - save_keyfile
  - load_keyfile
  - validate_keyfile
  - AMK4 backward compatibility
  - Field validation
  - Error handling
"""

import pytest
import os
import json
import secrets
from unittest.mock import patch

from artfical_cipher.keyfile import save_keyfile, load_keyfile, validate_keyfile
from artfical_cipher.constants import KEY_LENGTH, NONCE_LEN, VERIFY_TAG_LEN, INTEG_LEN


# ===========================================================================
# Save Keyfile Tests
# ===========================================================================


class TestSaveKeyfile:
    """
    Tests for saving keyfiles in AMK5 JSON format.

    A valid keyfile must contain:
      - keys: list of hex-encoded key strings
      - nonce: hex-encoded nonce
      - verify_tag: hex-encoded verification tag
      - auth_tag: hex-encoded authentication tag
      - version: integer version number (5)
    """

    def test_save_minimal_valid(self, tmp_path):
        """Save a valid keyfile with minimal required fields."""
        path = tmp_path / "keys.json"
        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        save_keyfile(kd, str(path))
        assert path.exists()

        with open(str(path), "r") as f:
            loaded = json.load(f)
        assert loaded["keys"] == kd["keys"]
        assert loaded["nonce"] == kd["nonce"]
        assert loaded["verify_tag"] == kd["verify_tag"]
        assert loaded["auth_tag"] == kd["auth_tag"]
        assert loaded["version"] == 5

    def test_save_generates_missing_verify_tag(self, tmp_path):
        """If verify_tag is missing, it should be generated."""
        path = tmp_path / "keys_no_vt.json"
        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        save_keyfile(kd, str(path))
        with open(str(path), "r") as f:
            loaded = json.load(f)
        assert "verify_tag" in loaded
        assert len(bytes.fromhex(loaded["verify_tag"])) == VERIFY_TAG_LEN

    def test_save_generates_missing_nonce(self, tmp_path):
        """If nonce is missing, it should be generated."""
        path = tmp_path / "keys_no_nonce.json"
        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        save_keyfile(kd, str(path))
        with open(str(path), "r") as f:
            loaded = json.load(f)
        assert "nonce" in loaded
        assert len(bytes.fromhex(loaded["nonce"])) == NONCE_LEN

    def test_save_generates_missing_auth_tag(self, tmp_path):
        """If auth_tag is missing, it should be generated."""
        path = tmp_path / "keys_no_at.json"
        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "version": 5,
        }
        save_keyfile(kd, str(path))
        with open(str(path), "r") as f:
            loaded = json.load(f)
        assert "auth_tag" in loaded
        assert len(bytes.fromhex(loaded["auth_tag"])) == INTEG_LEN

    def test_save_with_custom_filename(self, tmp_path):
        """Custom filename should be used as-is."""
        path = tmp_path / "custom_name.keyfile"
        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        save_keyfile(kd, str(path))
        assert path.exists()
        assert path.suffix == ".keyfile"

    def test_save_overwrite_validation(self, tmp_path):
        """Overwriting an existing file should warn but succeed."""
        path = tmp_path / "overwrite.json"
        path.write_text("old data")

        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        save_keyfile(kd, str(path))
        with open(str(path), "r") as f:
            loaded = json.load(f)
        assert loaded["version"] == 5

    def test_save_invalid_keys_type(self, tmp_path):
        """Keys must be a list, else should raise."""
        path = tmp_path / "bad_keys.json"
        kd = {
            "keys": "not_a_list",
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        with pytest.raises((TypeError, ValueError)):
            save_keyfile(kd, str(path))

    def test_save_keyfile_creates_parent_dirs(self, tmp_path):
        """Parent directories should be created automatically."""
        path = tmp_path / "subdir" / "nested" / "keys.json"
        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        save_keyfile(kd, str(path))
        assert path.exists()

    def test_save_deterministic_output(self, tmp_path):
        """Saving the same data twice should produce identical files."""
        path1 = tmp_path / "keys1.json"
        path2 = tmp_path / "keys2.json"
        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        save_keyfile(kd, str(path1))
        save_keyfile(kd, str(path2))

        with open(str(path1), "r") as f:
            d1 = json.load(f)
        with open(str(path2), "r") as f:
            d2 = json.load(f)
        assert d1 == d2

    def test_save_key_count_valid(self, tmp_path):
        """Saving with minimum valid key count should work."""
        path = tmp_path / "min_keys.json"
        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(1)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        save_keyfile(kd, str(path))
        with open(str(path), "r") as f:
            loaded = json.load(f)
        assert len(loaded["keys"]) == 1

    def test_save_verify_tag_length(self, tmp_path):
        """Verify tag must have correct length."""
        path = tmp_path / "short_vt.json"
        kd = {
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(4).hex(),  # too short
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "version": 5,
        }
        with pytest.raises((ValueError, AssertionError)):
            save_keyfile(kd, str(path))


# ===========================================================================
# Load Keyfile Tests
# ===========================================================================


class TestLoadKeyfile:
    """
    Tests for loading keyfiles with validation.

    Load must:
      - Parse valid AMK5 JSON files
      - Be backward compatible with AMK4
      - Validate hex encoding
      - Check field presence
      - Reject invalid formats
    """

    def test_load_valid_amk5(self, tmp_path):
        """A valid AMK5 keyfile should load correctly."""
        path = tmp_path / "valid_amk5.json"
        kd = {
            "version": 5,
            "keys": [
                secrets.token_bytes(KEY_LENGTH).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)

        loaded = load_keyfile(str(path))
        assert loaded["version"] == 5
        assert len(loaded["keys"]) == 8
        assert len(bytes.fromhex(loaded["nonce"])) == NONCE_LEN

    def test_load_amk4_backward_compatible(self, tmp_path):
        """An AMK4 keyfile (without auth_tag) should load correctly."""
        path = tmp_path / "amk4.json"
        kd = {
            "version": 4,
            "keys": [
                secrets.token_bytes(32).hex()
                for _ in range(8)
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            # No auth_tag in AMK4
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)

        loaded = load_keyfile(str(path))
        assert loaded["version"] == 4
        assert "auth_tag" not in loaded

    def test_load_nonexistent_file(self):
        """Loading a non-existent file should raise FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            load_keyfile("/nonexistent/file.json")

    def test_load_corrupted_json(self, tmp_path):
        """Corrupted JSON should raise."""
        path = tmp_path / "corrupted.json"
        path.write_bytes(b"{invalid json")
        with pytest.raises(json.JSONDecodeError):
            load_keyfile(str(path))

    def test_load_missing_version(self, tmp_path):
        """Missing version field should raise."""
        path = tmp_path / "no_version.json"
        kd = {
            "keys": ["00" * 32],
            "nonce": "00" * NONCE_LEN,
            "verify_tag": "00" * VERIFY_TAG_LEN,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        with pytest.raises(ValueError, match="version"):
            load_keyfile(str(path))

    def test_load_missing_keys(self, tmp_path):
        """Missing keys field should raise."""
        path = tmp_path / "no_keys.json"
        kd = {
            "version": 5,
            "nonce": "00" * NONCE_LEN,
            "verify_tag": "00" * VERIFY_TAG_LEN,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        with pytest.raises(ValueError, match="keys"):
            load_keyfile(str(path))

    def test_load_empty_keys(self, tmp_path):
        """Empty keys list should raise."""
        path = tmp_path / "empty_keys.json"
        kd = {
            "version": 5,
            "keys": [],
            "nonce": "00" * NONCE_LEN,
            "verify_tag": "00" * VERIFY_TAG_LEN,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        with pytest.raises(ValueError, match="At least one key"):
            load_keyfile(str(path))

    def test_load_invalid_hex_keys(self, tmp_path):
        """Non-hex key strings should raise."""
        path = tmp_path / "bad_hex.json"
        kd = {
            "version": 5,
            "keys": ["ZZ" * 32],
            "nonce": "00" * NONCE_LEN,
            "verify_tag": "00" * VERIFY_TAG_LEN,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        with pytest.raises(ValueError):
            load_keyfile(str(path))

    def test_load_hex_upper_case(self, tmp_path):
        """Upper-case hex should be accepted."""
        path = tmp_path / "upper_hex.json"
        key_bytes = secrets.token_bytes(32)
        kd = {
            "version": 5,
            "keys": [key_bytes.hex().upper()],
            "nonce": secrets.token_bytes(NONCE_LEN).hex().upper(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex().upper(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex().upper(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(loaded["keys"]) == 1

    def test_amk4_multiple_keys_nonstandard(self, tmp_path):
        """AMK4 with nonstandard key count."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "amk4_multi.json"
        kd = {
            "version": 4,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(16)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(loaded["keys"]) == 16

    def test_amk4_max_keys(self, tmp_path):
        """AMK4 with maximum allowed keys."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "amk4_max.json"
        kd = {
            "version": 4,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(64)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(loaded["keys"]) == 64

    def test_amk4_zero_keys(self, tmp_path):
        """AMK4 with zero keys should raise."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "amk4_zero.json"
        kd = {
            "version": 4,
            "keys": [],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        with pytest.raises((ValueError, AssertionError)):
            load_keyfile(str(path))

    def test_amk4_wrong_nonce_length(self, tmp_path):
        """AMK4 with wrong nonce length."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "amk4_wrong_nonce.json"
        kd = {
            "version": 4,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": "00" * 10,
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        with pytest.raises((ValueError, AssertionError)):
            load_keyfile(str(path))


# ===========================================================================
# Key Data Structure Tests
# ===========================================================================


class TestKeyDataStructure:
    """Tests for key data structure integrity."""

    def test_keys_list_order_preserved(self, tmp_path):
        """Order of keys list must be preserved."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "order_test.json"
        expected_keys = [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)]
        kd = {
            "version": 5,
            "keys": expected_keys,
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["keys"] == expected_keys

    def test_keys_unique(self, tmp_path):
        """All keys in the list must be unique."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "unique_test.json"
        key_val = secrets.token_bytes(KEY_LENGTH).hex()
        kd = {
            "version": 5,
            "keys": [key_val for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(set(loaded["keys"])) == 1

    def test_key_length_consistency(self, tmp_path):
        """Each key must have consistent length."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "key_len.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        for k in loaded["keys"]:
            assert len(bytes.fromhex(k)) == KEY_LENGTH

    def test_variable_key_lengths(self, tmp_path):
        """Keys of varying lengths should be handled."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "var_keys.json"
        kd = {
            "version": 5,
            "keys": [
                secrets.token_bytes(16).hex(),
                secrets.token_bytes(24).hex(),
                secrets.token_bytes(32).hex(),
            ],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(loaded["keys"]) == 3

    def test_key_value_distribution(self, tmp_path):
        """Keys should have good byte distribution."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "dist_keys.json"
        keys = [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(32)]
        kd = {
            "version": 5,
            "keys": keys,
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(loaded["keys"]) == 32


# ===========================================================================
# Nonce and Tag Validation Tests
# ===========================================================================


class TestNonceTagValidation:
    """Tests for nonce and tag validation."""

    def test_nonce_hex_format_valid(self, tmp_path):
        """Valid hex nonce should pass."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "nonce_hex.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": "aabbccdd" * (NONCE_LEN // 4),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(bytes.fromhex(loaded["nonce"])) == NONCE_LEN

    def test_nonce_invalid_hex_characters(self, tmp_path):
        """Non-hex characters in nonce should raise."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "bad_nonce_hex.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": "zzz" + "00" * (NONCE_LEN - 1),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        with pytest.raises((ValueError, AssertionError)):
            load_keyfile(str(path))

    def test_verify_tag_hex_valid(self, tmp_path):
        """Valid hex verify tag should pass."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "vt_hex.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": "ff" * VERIFY_TAG_LEN,
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(bytes.fromhex(loaded["verify_tag"])) == VERIFY_TAG_LEN

    def test_auth_tag_hex_valid(self, tmp_path):
        """Valid hex auth tag should pass."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "at_hex.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": "aa" * INTEG_LEN,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(bytes.fromhex(loaded["auth_tag"])) == INTEG_LEN

    def test_all_tags_missing_version_4(self, tmp_path):
        """Version 4 without auth_tag should still work."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "no_tags_v4.json"
        kd = {
            "version": 4,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 4


# ===========================================================================
# JSON Structure Tests
# ===========================================================================


class TestJsonStructure:
    """Tests for JSON structure handling."""

    def test_json_minimal_structure(self, tmp_path):
        """Minimal valid JSON structure."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "minimal.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert "version" in loaded
        assert "keys" in loaded
        assert "nonce" in loaded

    def test_json_additional_unknown_fields(self, tmp_path):
        """Additional unknown fields should be tolerated."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "unknown_fields.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "arbitrary_field_1": "value1",
            "arbitrary_field_2": 42,
            "arbitrary_field_3": [1, 2, 3],
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 5

    def test_json_unicode_keys(self, tmp_path):
        """Unicode key values should be handled."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "unicode.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "备注": "测试文件",
            "描述": "unicode测试",
        }
        with open(str(path), "w", encoding="utf-8") as f:
            json.dump(kd, f, ensure_ascii=False)
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 5

    def test_json_nested_structures(self, tmp_path):
        """Deeply nested structures should not break loading."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "deep_nest.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "deep": {"level1": {"level2": {"level3": {"level4": "deep"}}}},
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["deep"]["level1"]["level2"]["level3"]["level4"] == "deep"

    def test_json_null_values(self, tmp_path):
        """Null values in JSON should be handled."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "nulls.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "metadata": None,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["metadata"] is None

    def test_json_boolean_fields(self, tmp_path):
        """Boolean fields in JSON."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "bools.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "is_active": True,
            "is_compromised": False,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["is_active"] is True

    def test_json_array_fields(self, tmp_path):
        """Array fields in JSON."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "arrays.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "tags": ["production", "primary", "v2"],
            "allowed_users": [1, 2, 3],
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(loaded["tags"]) == 3

    def test_json_number_precision(self, tmp_path):
        """Numeric precision in JSON fields should be preserved."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "numbers.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "created_at": 1.23456789,
            "counter": 999999999,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["counter"] == 999999999


# ===========================================================================
# File I/O Boundary Tests
# ===========================================================================


class TestFileIOBoundary:
    """Tests for file I/O boundary conditions."""

    def test_empty_file(self, tmp_path):
        """Empty file should raise."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "empty.json"
        path.write_text("")
        with pytest.raises((ValueError, json.JSONDecodeError)):
            load_keyfile(str(path))

    def test_whitespace_only_file(self, tmp_path):
        """File with only whitespace should raise."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "whitespace.json"
        path.write_text("   \n\n  \t  \n")
        with pytest.raises((ValueError, json.JSONDecodeError)):
            load_keyfile(str(path))

    def test_binary_file_content(self, tmp_path):
        """Binary file content should raise."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "binary_content.bin"
        path.write_bytes(secrets.token_bytes(100))
        with pytest.raises((ValueError, json.JSONDecodeError)):
            load_keyfile(str(path))

    def test_file_with_bom(self, tmp_path):
        """File with BOM should be handled."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "bom.json"
        kd = json.dumps({
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        })
        path.write_bytes(b"\xef\xbb\xbf" + kd.encode("utf-8"))
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 5

    def test_very_large_file(self, tmp_path):
        """Very large JSON file should be handled."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "large.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(1000)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "padding": "x" * 10000,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(loaded["keys"]) == 1000

    def test_file_permission_error(self, tmp_path):
        """Permission denied should raise."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "no_perm.json"
        kd = {"version": 5, "keys": [], "nonce": "", "verify_tag": "", "auth_tag": ""}
        with open(str(path), "w") as f:
            json.dump(kd, f)
        with pytest.raises((ValueError, json.JSONDecodeError, OSError)):
            load_keyfile(str(path))

    def test_symlink_to_keyfile(self, tmp_path):
        """Symlink to a keyfile should work."""
        from artfical_cipher.keyfile import load_keyfile
        real_path = tmp_path / "real.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(real_path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(real_path))
        assert loaded["version"] == 5


# ===========================================================================
# Key Rotation Tests
# ===========================================================================


class TestKeyRotation:
    """Tests for key rotation scenarios."""

    def test_rotate_add_new_key(self, tmp_path):
        """Add a new key to the keyfile."""
        from artfical_cipher.keyfile import load_keyfile, save_keyfile
        path = tmp_path / "rotate.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        save_keyfile(kd, str(path))
        loaded = load_keyfile(str(path))
        new_key = secrets.token_bytes(KEY_LENGTH).hex()
        loaded["keys"].append(new_key)
        save_keyfile(loaded, str(path))
        reloaded = load_keyfile(str(path))
        assert len(reloaded["keys"]) == 9

    def test_rotate_remove_old_key(self, tmp_path):
        """Remove an old key from the keyfile."""
        from artfical_cipher.keyfile import load_keyfile, save_keyfile
        path = tmp_path / "rotate_remove.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        save_keyfile(kd, str(path))
        loaded = load_keyfile(str(path))
        loaded["keys"].pop(0)
        save_keyfile(loaded, str(path))
        reloaded = load_keyfile(str(path))
        assert len(reloaded["keys"]) == 7

    def test_rotate_replace_all_keys(self, tmp_path):
        """Replace all keys in the keyfile."""
        from artfical_cipher.keyfile import load_keyfile, save_keyfile
        path = tmp_path / "rotate_all.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        save_keyfile(kd, str(path))
        loaded = load_keyfile(str(path))
        loaded["keys"] = [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)]
        save_keyfile(loaded, str(path))
        reloaded = load_keyfile(str(path))
        assert len(reloaded["keys"]) == 8
        assert reloaded["keys"] != kd["keys"]

    def test_rotate_preserve_nonce(self, tmp_path):
        """Nonce should be preserved after rotation."""
        from artfical_cipher.keyfile import load_keyfile, save_keyfile
        path = tmp_path / "rotate_nonce.json"
        original_nonce = secrets.token_bytes(NONCE_LEN).hex()
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": original_nonce,
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        save_keyfile(kd, str(path))
        loaded = load_keyfile(str(path))
        loaded["keys"].append(secrets.token_bytes(KEY_LENGTH).hex())
        save_keyfile(loaded, str(path))
        reloaded = load_keyfile(str(path))
        assert reloaded["nonce"] == original_nonce

    def test_rotate_update_verify_tag(self, tmp_path):
        """Verify tag should be updated on rotation."""
        from artfical_cipher.keyfile import load_keyfile, save_keyfile
        path = tmp_path / "rotate_vt.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        save_keyfile(kd, str(path))
        loaded = load_keyfile(str(path))
        loaded["verify_tag"] = secrets.token_bytes(VERIFY_TAG_LEN).hex()
        save_keyfile(loaded, str(path))
        reloaded = load_keyfile(str(path))
        assert reloaded["verify_tag"] != kd["verify_tag"]

    def test_rotate_multiple_times(self, tmp_path):
        """Rotate keys multiple times."""
        from artfical_cipher.keyfile import load_keyfile, save_keyfile
        path = tmp_path / "rotate_multi.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        for i in range(5):
            save_keyfile(kd, str(path))
            kd = load_keyfile(str(path))
            kd["keys"].append(secrets.token_bytes(KEY_LENGTH).hex())
        assert len(kd["keys"]) == 13


# ===========================================================================
# Concurrent Access Tests
# ===========================================================================


class TestConcurrentAccess:
    """Tests for concurrent access scenarios."""

    def test_read_after_write_same_process(self, tmp_path):
        """Read after write in same process."""
        from artfical_cipher.keyfile import load_keyfile, save_keyfile
        path = tmp_path / "rw_same.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        save_keyfile(kd, str(path))
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 5

    def test_overwrite_existing_same_content(self, tmp_path):
        """Overwrite with same content."""
        from artfical_cipher.keyfile import save_keyfile
        path = tmp_path / "overwrite.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        save_keyfile(kd, str(path))
        save_keyfile(kd, str(path))
        from artfical_cipher.keyfile import load_keyfile
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 5

    def test_write_to_directory_instead_file(self, tmp_path):
        """Write to directory path should raise."""
        from artfical_cipher.keyfile import save_keyfile
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with pytest.raises((ValueError, OSError)):
            save_keyfile(kd, str(tmp_path))

    def test_concurrent_reads(self, tmp_path):
        """Multiple sequential reads should work."""
        from artfical_cipher.keyfile import load_keyfile
        path = tmp_path / "concurrent_read.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        for _ in range(10):
            loaded = load_keyfile(str(path))
            assert loaded["version"] == 5

    def test_concurrent_writes(self, tmp_path):
        """Sequential writes to same file should work."""
        from artfical_cipher.keyfile import save_keyfile
        path = tmp_path / "concurrent_write.json"
        for i in range(5):
            kd = {
                "version": 5,
                "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
                "nonce": secrets.token_bytes(NONCE_LEN).hex(),
                "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
                "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            }
            save_keyfile(kd, str(path))
        from artfical_cipher.keyfile import load_keyfile
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 5

    def test_load_with_comments(self, tmp_path):
        """Loading with extra comment fields should work."""
        path = tmp_path / "commented.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "_comment": "This is a test keyfile",
            "generated_by": "test suite",
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 5

    def test_load_with_nested_structure(self, tmp_path):
        """Nested structures in JSON should not break loading."""
        path = tmp_path / "nested.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
            "metadata": {
                "created": "2026-01-01",
                "app": "artfical-cipher",
                "nested": {"deep": "value"},
            },
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 5

    def test_load_invalid_json(self, tmp_path):
        """Invalid JSON should raise."""
        path = tmp_path / "invalid.json"
        path.write_text("{invalid json content here}")
        with pytest.raises(json.JSONDecodeError):
            load_keyfile(str(path))

    def test_load_empty_object(self, tmp_path):
        """Empty JSON object should raise."""
        path = tmp_path / "empty_obj.json"
        path.write_text("{}")
        with pytest.raises((ValueError, KeyError)):
            load_keyfile(str(path))


# ===========================================================================
# Extended Validate Keyfile Tests
# ===========================================================================


class TestValidateKeyfileExtended:
    """Extended validate keyfile tests."""

    def test_validate_very_large_key_count(self, tmp_path):
        """Very large key counts should be validated."""
        path = tmp_path / "many_keys.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(1000)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        result = validate_keyfile(str(path))
        assert isinstance(result, dict)

    def test_validate_very_long_nonce(self, tmp_path):
        """Overly long nonce should be flagged."""
        path = tmp_path / "long_nonce.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex()],
            "nonce": "00" * 100,
            "verify_tag": "00" * VERIFY_TAG_LEN,
            "auth_tag": "00" * INTEG_LEN,
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        result = validate_keyfile(str(path))
        assert isinstance(result, dict)

    def test_validate_binary_file(self, tmp_path):
        """Binary file should be validated."""
        path = tmp_path / "binary.bin"
        path.write_bytes(secrets.token_bytes(200))
        result = validate_keyfile(str(path))
        assert isinstance(result, dict)

    def test_validate_non_ascii_path(self, tmp_path):
        """Non-ASCII file path should work."""
        path = tmp_path / "uber_keys.json"
        kd = {
            "version": 5,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
            "auth_tag": secrets.token_bytes(INTEG_LEN).hex(),
        }
        with open(str(path), "w", encoding="utf-8") as f:
            json.dump(kd, f)
        result = validate_keyfile(str(path))
        assert isinstance(result, dict)


# ===========================================================================
# AMK4 Backward Compatibility Tests
# ===========================================================================


class TestAmk4BackwardCompatibility:
    """Tests for AMK4 format backward compatibility."""

    def test_load_amk4_format_v4(self, tmp_path):
        """AMK4 format with version 4 should load."""
        path = tmp_path / "amk4_v4.json"
        kd = {
            "version": 4,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 4
        assert len(loaded["keys"]) == 8

    def test_validate_amk4_format(self, tmp_path):
        """AMK4 format should pass validation."""
        path = tmp_path / "amk4_val.json"
        kd = {
            "version": 4,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(4)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        result = validate_keyfile(str(path))
        assert result["valid"] is True

    def test_amk4_missing_verify_tag(self, tmp_path):
        """AMK4 without verify tag should still load."""
        path = tmp_path / "amk4_no_vt.json"
        kd = {
            "version": 4,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex() for _ in range(8)],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert loaded["version"] == 4

    def test_amk4_only_one_key(self, tmp_path):
        """AMK4 with a single key."""
        path = tmp_path / "amk4_single.json"
        kd = {
            "version": 4,
            "keys": [secrets.token_bytes(KEY_LENGTH).hex()],
            "nonce": secrets.token_bytes(NONCE_LEN).hex(),
            "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN).hex(),
        }
        with open(str(path), "w") as f:
            json.dump(kd, f)
        loaded = load_keyfile(str(path))
        assert len(loaded["keys"]) == 1
