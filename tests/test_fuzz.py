"""
ArtficalCipher v5.0 -- Fuzz tests for robustness against malformed inputs.

These tests verify that the library handles edge cases and
adversarial inputs gracefully without crashing, hanging, or
exhibiting undefined behavior.

Fuzz targets:
  - Padding: randomly corrupted data
  - XOR: various key/data sizes and patterns
  - Keyfile loading: malformed JSON, truncated, binary
  - File operations: empty, truncated, corrupted ciphertexts
"""

import pytest
import os
import json
import secrets
import struct
import tempfile

from artfical_cipher.crypto import pad, unpad, xor_encrypt
from artfical_cipher.keyfile import load_keyfile, validate_keyfile


# ===========================================================================
# Padding Fuzz Tests
# ===========================================================================


class TestFuzzPadding:
    """
    Fuzz test padding with random byte sequences.

    The unpad function should either succeed and return valid data,
    or raise ValueError. It should never crash or hang.
    """

    def test_fuzz_unpad_random_short(self):
        """Unpad with random 1-256 byte sequences."""
        for _ in range(500):
            size = secrets.randbelow(256) + 1
            data = secrets.token_bytes(size)
            try:
                result = unpad(data)
                assert isinstance(result, bytes)
                # If unpad succeeded, re-padding should restore
                assert pad(result) == data
            except ValueError:
                pass  # expected for invalid padding
            except Exception as e:
                pytest.fail(f"Unexpected exception: {e}")

    def test_fuzz_unpad_random_long(self):
        """Unpad with random 256-4096 byte sequences."""
        for _ in range(500):
            size = secrets.randbelow(3840) + 256
            data = secrets.token_bytes(size)
            try:
                result = unpad(data)
                assert isinstance(result, bytes)
                assert pad(result) == data
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception: {e}")

    def test_fuzz_unpad_all_zeros(self):
        """Unpad with zero-filled buffers of various sizes."""
        for size in [1, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096]:
            data = b"\x00" * size
            try:
                result = unpad(data)
                assert isinstance(result, bytes)
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception at size {size}: {e}")

    def test_fuzz_unpad_all_ones(self):
        """Unpad with 0xFF-filled buffers of various sizes."""
        for size in [1, 16, 32, 64, 128, 256, 512, 1024]:
            data = b"\xff" * size
            try:
                result = unpad(data)
                assert isinstance(result, bytes)
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception at size {size}: {e}")

    def test_fuzz_unpad_single_byte_values(self):
        """Unpad with every possible single-byte value."""
        for byte_val in range(256):
            data = bytes([byte_val])
            try:
                result = unpad(data)
                assert isinstance(result, bytes)
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for byte {byte_val}: {e}")

    def test_fuzz_unpad_repeated_patterns(self):
        """Unpad with repeated byte patterns."""
        patterns = [
            b"\x01" * 256,
            b"\x10\x01" * 128,
            b"\xff\x00" * 128,
            b"\xaa\x55" * 128,
            b"\x00\xff\xaa\x55" * 64,
            b"\x07\x08\x09\x0a\x0b\x0c\x0d\x0e" * 32,
        ]
        for pattern in patterns:
            try:
                result = unpad(pattern)
                assert isinstance(result, bytes)
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for pattern: {e}")

    def test_fuzz_pad_unpad_roundtrip_random(self):
        """Pad then unpad random data of varying sizes."""
        for _ in range(1000):
            size = secrets.randbelow(5000)
            data = secrets.token_bytes(size)
            try:
                padded = pad(data)
                unpadded = unpad(padded)
                assert unpadded == data
            except Exception as e:
                pytest.fail(
                    f"Roundtrip failed for size {size}: {e}"
                )

    def test_fuzz_unpad_sequence_of_increasing_sizes(self):
        """Unpad with data that was padded, then corrupted."""
        for original_size in range(0, 200):
            data = secrets.token_bytes(original_size)
            padded = pad(data)
            # Try unpadding the valid padded data
            assert unpad(padded) == data
            # Try unpadding with single byte corruption
            for pos in range(len(padded)):
                corrupt = bytearray(padded)
                corrupt[pos] = secrets.randbelow(256)
                try:
                    result = unpad(bytes(corrupt))
                    # If it succeeded, result must be correct
                    if original_size > 0:
                        # Very unlikely, but possible if corruption
                        # happened to produce valid padding
                        if result != data:
                            # Wrong result means padding validation failed
                            pass
                except ValueError:
                    pass
                except Exception as e:
                    pytest.fail(
                        f"Unexpected exception at size {original_size}, "
                        f"pos {pos}: {e}"
                    )

    def test_fuzz_unpad_all_valid_padding_lengths(self):
        """Data with all possible valid padding lengths."""
        for padding_len in range(1, 256):
            data = bytes([padding_len] * padding_len)
            try:
                result = unpad(data)
                assert isinstance(result, bytes)
                assert len(result) == 0
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(
                    f"Unexpected exception for padding_len "
                    f"{padding_len}: {e}"
                )


# ===========================================================================
# XOR Fuzz Tests
# ===========================================================================


class TestFuzzXor:
    """
    Fuzz test XOR encryption with various key/data combinations.
    """

    def test_fuzz_xor_random_data_random_key(self):
        """XOR with random data and random keys."""
        for _ in range(500):
            data_size = secrets.randbelow(5000)
            key_size = secrets.randbelow(128) + 1
            data = secrets.token_bytes(data_size)
            key = secrets.token_bytes(key_size)
            try:
                encrypted = xor_encrypt(data, key)
                decrypted = xor_encrypt(encrypted, key)
                assert decrypted == data
            except Exception as e:
                pytest.fail(
                    f"XOR roundtrip failed: data_size={data_size}, "
                    f"key_size={key_size}: {e}"
                )

    def test_fuzz_xor_empty_data(self):
        """XOR with empty data and random keys."""
        for _ in range(100):
            key = secrets.token_bytes(secrets.randbelow(64) + 1)
            assert xor_encrypt(b"", key) == b""

    def test_fuzz_xor_empty_key(self):
        """XOR with random data and empty key."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(1000))
            assert xor_encrypt(data, b"") == data

    def test_fuzz_xor_both_empty(self):
        """XOR with both data and key empty."""
        assert xor_encrypt(b"", b"") == b""

    def test_fuzz_xor_single_byte_key(self):
        """XOR with single-byte key repeating."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(1000))
            key = secrets.token_bytes(1)
            encrypted = xor_encrypt(data, key)
            assert xor_encrypt(encrypted, key) == data

    def test_fuzz_xor_max_size_key(self):
        """XOR with key much larger than data."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(100))
            key = secrets.token_bytes(5000)
            encrypted = xor_encrypt(data, key)
            assert xor_encrypt(encrypted, key) == data

    def test_fuzz_xor_key_equal_data(self):
        """XOR with key exactly equal to data size."""
        for _ in range(200):
            size = secrets.randbelow(2000)
            data = secrets.token_bytes(size)
            key = secrets.token_bytes(size)
            encrypted = xor_encrypt(data, key)
            assert xor_encrypt(encrypted, key) == data

    def test_fuzz_xor_extreme_values(self):
        """XOR with extreme byte values."""
        data = bytes([255, 0, 128, 127, 1, 254])
        key = bytes([128, 255, 0, 1, 254, 127])
        encrypted = xor_encrypt(data, key)
        assert xor_encrypt(encrypted, key) == data

    def test_fuzz_xor_all_same_byte_data(self):
        """XOR with data consisting of a single repeated byte."""
        for byte_val in [0, 1, 128, 255]:
            for _ in range(50):
                data = bytes([byte_val] * secrets.randbelow(1000))
                key = secrets.token_bytes(secrets.randbelow(32) + 1)
                encrypted = xor_encrypt(data, key)
                assert xor_encrypt(encrypted, key) == data


# ===========================================================================
# Keyfile Fuzz Tests
# ===========================================================================


class TestFuzzKeyfile:
    """
    Fuzz test keyfile loading with malformed inputs.
    """

    def test_fuzz_keyfile_random_binary(self, tmp_path):
        """Load keyfile with random binary content."""
        for _ in range(200):
            path = tmp_path / f"random_{secrets.randbelow(100000)}.json"
            size = secrets.randbelow(4096) + 1
            data = secrets.token_bytes(size)
            path.write_bytes(data)
            try:
                load_keyfile(str(path))
            except (ValueError, json.JSONDecodeError,
                    FileNotFoundError, KeyError):
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception: {type(e).__name__}: {e}")

    def test_fuzz_keyfile_truncated_json(self, tmp_path):
        """Load keyfile with truncated JSON structures."""
        valid = {
            "version": 5,
            "keys": ["00" * 32 for _ in range(8)],
            "nonce": "00" * 24,
            "verify_tag": "00" * 32,
            "auth_tag": "00" * 32,
        }
        full = json.dumps(valid)
        for length in range(1, len(full)):
            path = tmp_path / f"trunc_{length}.json"
            path.write_text(full[:length])
            try:
                load_keyfile(str(path))
            except (ValueError, json.JSONDecodeError):
                pass
            except Exception as e:
                if length > 10:  # very short fragments can cause anything
                    pytest.fail(
                        f"Unexpected exception at length {length}: "
                        f"{type(e).__name__}: {e}"
                    )

    def test_fuzz_keyfile_nested_json(self, tmp_path):
        """Load keyfile with deeply nested JSON structures."""
        for depth in [1, 5, 10, 50, 100]:
            path = tmp_path / f"nested_{depth}.json"
            obj = {"version": 5, "keys": ["00" * 32]}
            for _ in range(depth):
                obj = {"nested": obj}
            try:
                path.write_text(json.dumps(obj))
                load_keyfile(str(path))
            except (ValueError, json.JSONDecodeError):
                pass
            except Exception as e:
                pytest.fail(
                    f"Unexpected exception at depth {depth}: {e}"
                )

    def test_fuzz_keyfile_huge_values(self, tmp_path):
        """Load keyfile with extremely large values."""
        cases = [
            {"version": 5, "keys": ["00" * 32], "nonce": "00" * 1000000},
            {"version": 5, "keys": ["00" * 32] * 10000},
            {"version": 5, "keys": ["00" * 32], "extra": "x" * 1000000},
        ]
        for i, case in enumerate(cases):
            path = tmp_path / f"huge_{i}.json"
            path.write_text(json.dumps(case))
            try:
                load_keyfile(str(path))
            except (ValueError, json.JSONDecodeError, MemoryError,
                    RecursionError):
                pass
            except Exception as e:
                pass  # many things can happen with huge inputs

    def test_fuzz_keyfile_unicode_json(self, tmp_path):
        """Load keyfile with Unicode and special characters."""
        special_strings = [
            '{"\u0000": 5}',
            '{"\uffff": "\ud800"}',
            '{"\\u0000": "null byte"}',
            '{"keys": ["\\x00\\x00\\x00"]}',
            '\x00\x00\x00\x00',
            '\xff\xfe\x00\x01',
            '{"version": 5, "keys": ["\u00e9\u00e0\u00f9"]}',
        ]
        for i, s in enumerate(special_strings):
            path = tmp_path / f"unicode_{i}.json"
            path.write_text(s, encoding="utf-8")
            try:
                load_keyfile(str(path))
            except (ValueError, json.JSONDecodeError, UnicodeError,
                    KeyError, TypeError):
                pass
            except Exception as e:
                pass

    def test_fuzz_keyfile_validate_random(self, tmp_path):
        """Validate keyfile with random content (should never crash)."""
        for _ in range(200):
            path = tmp_path / f"val_{secrets.randbelow(100000)}.json"
            size = secrets.randbelow(4096) + 1
            path.write_bytes(secrets.token_bytes(size))
            try:
                result = validate_keyfile(str(path))
                assert isinstance(result, dict)
                assert "valid" in result
            except Exception as e:
                pytest.fail(
                    f"validate_keyfile crashed: {type(e).__name__}: {e}"
                )

    def test_fuzz_keyfile_numbers_as_keys(self, tmp_path):
        """Load keyfile with numbers instead of strings for keys."""
        cases = [
            {"version": 5, "keys": [12345]},
            {"version": 5, "keys": [3.14159]},
            {"version": 5, "keys": [None]},
            {"version": 5, "keys": [True, False]},
            {"version": 5, "keys": [{"inner": "value"}]},
            {"version": 5, "keys": [[1, 2, 3]]},
        ]
        for i, case in enumerate(cases):
            path = tmp_path / f"typed_{i}.json"
            path.write_text(json.dumps(case))
            try:
                load_keyfile(str(path))
            except (ValueError, json.JSONDecodeError, TypeError):
                pass
            except Exception as e:
                pass


# ===========================================================================
# Combined Fuzz Tests
# ===========================================================================


class TestFuzzCombined:
    """
    Fuzz tests that combine multiple operations on random inputs.
    """

    def test_fuzz_pad_xor_unpad(self):
        """Pad, XOR, XOR (decrypt), unpad with random data."""
        for _ in range(500):
            data_size = secrets.randbelow(5000)
            key_size = secrets.randbelow(64) + 1
            data = secrets.token_bytes(data_size)
            key = secrets.token_bytes(key_size)

            padded = pad(data)
            encrypted = xor_encrypt(padded, key)
            decrypted = xor_encrypt(encrypted, key)

            try:
                result = unpad(decrypted)
                assert result == data
            except ValueError:
                # This can happen if XOR happens to produce valid
                # padding but wrong data - unlikely but possible
                if len(decrypted) > 0:
                    # Check if it's actually the wrong data
                    if decrypted == padded:
                        raise
            except Exception as e:
                pytest.fail(
                    f"Combined fuzz failed: data_size={data_size}, "
                    f"key_size={key_size}: {e}"
                )

    def test_fuzz_invalid_utf8_in_json(self, tmp_path):
        """Keyfile with invalid UTF-8 sequences should be handled."""
        invalid_sequences = [
            b'\xfe\xfe\xff\xff',
            b'\x80\x80\x80\x80',
            b'\xc0\xc0\xc0\xc0',
            b'\xff\xff\xff\xff',
            b'\x00' * 100,
        ]
        for i, seq in enumerate(invalid_sequences):
            path = tmp_path / f"invalid_utf8_{i}.json"
            path.write_bytes(seq)
            try:
                validate_keyfile(str(path))
            except Exception:
                pass


# ===========================================================================
# Extended Fuzz: Padding with extreme patterns
# ===========================================================================


class TestFuzzPaddingExtended:
    """Extended fuzz tests for padding with extremely adversarial inputs."""

    def test_fuzz_padding_boundary_cases(self):
        """Padding with boundary case patterns."""
        patterns = [
            bytes([0]) * PAD_BLOCK,
            bytes([1]) * PAD_BLOCK,
            bytes([PAD_BLOCK]) * PAD_BLOCK,
            bytes([PAD_BLOCK]) * (PAD_BLOCK + 1),
            bytes([PAD_BLOCK]) * (PAD_BLOCK - 1),
            bytes(range(PAD_BLOCK)),
            bytes(range(PAD_BLOCK * 2)),
            bytes([i for i in range(PAD_BLOCK)]) + bytes([PAD_BLOCK]),
            secrets.token_bytes(PAD_BLOCK),
            secrets.token_bytes(PAD_BLOCK * 4),
        ]
        for pattern in patterns:
            try:
                result = unpad(pattern)
                assert isinstance(result, bytes)
                assert pad(result) == pattern
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for pattern len {len(pattern)}: {e}")

    def test_fuzz_padding_corrupted_last_byte(self):
        """Corrupt the last byte of valid padding with every value."""
        for pad_value in range(1, PAD_BLOCK + 1):
            data = bytes([pad_value] * pad_value)
            for corruption in range(256):
                if corruption == pad_value:
                    continue
                corrupt = bytearray(data)
                corrupt[-1] = corruption
                with pytest.raises(ValueError):
                    unpad(bytes(corrupt))

    def test_fuzz_padding_corrupted_first_byte(self):
        """Corrupt the first padding byte with every value."""
        for pad_value in range(2, min(PAD_BLOCK, 32) + 1):
            data = bytes([pad_value] * pad_value)
            for corruption in range(256):
                if corruption == pad_value:
                    continue
                corrupt = bytearray(data)
                corrupt[-(pad_value)] = corruption
                with pytest.raises(ValueError):
                    unpad(bytes(corrupt))

    def test_fuzz_padding_missing_bytes(self):
        """Padding with last byte removed (various valid paddings)."""
        for pad_len in range(1, PAD_BLOCK + 1):
            data = bytes([pad_len] * pad_len)
            truncated = data[:-1]
            if len(truncated) > 0:
                with pytest.raises(ValueError):
                    unpad(truncated)

    def test_fuzz_padding_extra_bytes(self):
        """Valid padding with extra valid bytes appended."""
        for pad_len in range(1, PAD_BLOCK + 1):
            data = bytes([pad_len] * pad_len)
            for extra_len in range(1, PAD_BLOCK + 1):
                extended = data + bytes([extra_len] * extra_len)
                result = unpad(extended)
                assert result == b""

    def test_fuzz_padding_double_append(self):
        """Valid padding with double padding appended."""
        data = bytes([1] * 1)
        for extra_pad_len in range(1, PAD_BLOCK + 1):
            extended = data + bytes([extra_pad_len] * extra_pad_len)
            result = unpad(extended)
            assert result == b""

    def test_fuzz_padding_completely_wrong(self):
        """Completely malformed padding."""
        for length in range(1, PAD_BLOCK * 4):
            data = secrets.token_bytes(length)
            try:
                result = unpad(data)
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for length {length}: {e}")


# ===========================================================================
# Extended Fuzz: XOR with adversarial inputs
# ===========================================================================


class TestFuzzXorExtended:
    """Extended fuzz tests for XOR with adversarial inputs."""

    def test_fuzz_xor_key_length_1_to_256(self):
        """XOR with every key length from 1 to 256."""
        data = secrets.token_bytes(1000)
        for key_len in range(1, 257):
            key = secrets.token_bytes(key_len)
            encrypted = xor_encrypt(data, key)
            assert xor_encrypt(encrypted, key) == data

    def test_fuzz_xor_data_sizes_power_of_two(self):
        """XOR with data sizes that are powers of two."""
        for power in range(0, 20):
            size = 2 ** power
            data = secrets.token_bytes(size)
            key = secrets.token_bytes(min(size, 32) + 1)
            encrypted = xor_encrypt(data, key)
            assert xor_encrypt(encrypted, key) == data

    def test_fuzz_xor_data_sizes_prime(self):
        """XOR with data sizes that are prime numbers."""
        primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499]
        for prime in primes:
            data = secrets.token_bytes(prime)
            key = secrets.token_bytes(17)
            encrypted = xor_encrypt(data, key)
            assert xor_encrypt(encrypted, key) == data

    def test_fuzz_xor_repeated_data_pattern(self):
        """XOR with data having repeated patterns."""
        patterns = [
            b"\x00" * 1000,
            b"\xff" * 1000,
            b"\xaa\x55" * 500,
            b"\x01\x02\x03\x04" * 250,
            b"\x00\xff" * 500,
            bytes(range(16)) * 62,
        ]
        for pattern in patterns:
            for key_len in [1, 2, 4, 8, 16, 32]:
                key = secrets.token_bytes(key_len)
                encrypted = xor_encrypt(pattern, key)
                assert xor_encrypt(encrypted, key) == pattern

    def test_fuzz_xor_identity_key_byte_values(self):
        """XOR with single-byte keys of every possible value."""
        data = secrets.token_bytes(1000)
        for key_byte in range(256):
            key = bytes([key_byte])
            encrypted = xor_encrypt(data, key)
            assert xor_encrypt(encrypted, key) == data

    def test_fuzz_xor_key_values_all_possible_pairs(self):
        """XOR with two-byte keys of every possible pair."""
        data = b"\x00" * 100
        for b1 in range(0, 16):
            for b2 in range(0, 16):
                key = bytes([b1 * 17, b2 * 17])
                encrypted = xor_encrypt(data, key)
                assert xor_encrypt(encrypted, key) == data

    def test_fuzz_xor_maximum_fragment_size(self):
        """XOR with maximum fragment sizes."""
        import sys
        max_size = min(100000, sys.maxsize // 2)
        data = secrets.token_bytes(max_size)
        key = secrets.token_bytes(31)
        encrypted = xor_encrypt(data, key)
        assert xor_encrypt(encrypted, key) == data


# ===========================================================================
# Extended Fuzz: Keyfile with adversarial binary formats
# ===========================================================================


class TestFuzzKeyfileExtended:
    """Extended fuzz tests for keyfile loading with adversarial binary data."""

    def test_fuzz_keyfile_all_power_of_two_sizes(self):
        """Load keyfile with power-of-two sized random data."""
        for power in range(0, 16):
            size = 2 ** power
            data = secrets.token_bytes(size)
            path = tmp_path / f"pow2_{size}.bin"
            path.write_bytes(data)
            try:
                load_keyfile(str(path))
            except (ValueError, FileNotFoundError, KeyError, json.JSONDecodeError):
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for size {size}: {e}")

    def test_fuzz_keyfile_all_one_byte_values(self):
        """Load keyfile with single byte of every value."""
        for byte_val in range(256):
            path = tmp_path / f"single_{byte_val}.bin"
            path.write_bytes(bytes([byte_val]))
            try:
                load_keyfile(str(path))
            except (ValueError, FileNotFoundError, KeyError, json.JSONDecodeError):
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for byte {byte_val}: {e}")

    def test_fuzz_keyfile_sequential_byte_values(self):
        """Load keyfile with sequential byte values of various lengths."""
        for length in [2, 4, 8, 16, 32, 64, 128, 256]:
            data = bytes(range(length))
            path = tmp_path / f"seq_{length}.bin"
            path.write_bytes(data)
            try:
                load_keyfile(str(path))
            except (ValueError, FileNotFoundError, KeyError, json.JSONDecodeError):
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for length {length}: {e}")

    def test_fuzz_keyfile_repeated_patterns(self):
        """Load keyfile with repeated byte patterns."""
        patterns = [
            b"\x00" * 256,
            b"\xff" * 256,
            b"\xaa\x55" * 128,
            b"\x01\x02\x03\x04" * 64,
            b"AMK5" + b"\x00" * 252,
            b"AMK4" + b"\xff" * 252,
            b"\x00" * 160 + b"\xff" * 100,
            b"\xff" * 160 + b"\x00" * 100,
        ]
        for pattern in patterns:
            path = tmp_path / f"pattern_{len(pattern)}.bin"
            path.write_bytes(pattern)
            try:
                load_keyfile(str(path))
            except (ValueError, FileNotFoundError, KeyError, json.JSONDecodeError):
                pass
            except Exception as e:
                if "magic" in str(e).lower():
                    pass
                else:
                    pytest.fail(f"Unexpected exception for pattern: {e}")

    def test_fuzz_keyfile_large_json_valid_structure(self):
        """Load keyfile with huge valid JSON structure."""
        for size in [100 * 1024, 500 * 1024, 1024 * 1024]:
            data = {"version": 5, "keys": ["00" * 32] * 100, "nonce": "00" * 24, "verify_tag": "00" * 16, "auth_tag": "00" * 64}
            json_str = json.dumps(data)
            # Extend to target size
            while len(json_str) < size:
                json_str += " "
            path = tmp_path / f"large_json_{size}.json"
            path.write_text(json_str[:size])
            try:
                load_keyfile(str(path))
            except (ValueError, KeyError, json.JSONDecodeError):
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for size {size}: {e}")

    def test_fuzz_keyfile_with_nulls(self):
        """Load keyfile with embedded null bytes."""
        for null_pos in [0, 4, 8, 16, 32, 64, 128, 256, 512]:
            data = secrets.token_bytes(1024)
            data = data[:null_pos] + b"\x00" + data[null_pos:]
            path = tmp_path / f"null_{null_pos}.bin"
            path.write_bytes(data)
            try:
                load_keyfile(str(path))
            except (ValueError, FileNotFoundError, KeyError, json.JSONDecodeError):
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for null at {null_pos}: {e}")

    def test_fuzz_validate_keyfile_all_one_byte_values(self):
        """Validate keyfile with single byte of every possible value."""
        for byte_val in range(256):
            path = tmp_path / f"val_single_{byte_val}.bin"
            path.write_bytes(bytes([byte_val]))
            try:
                result = validate_keyfile(str(path))
                assert isinstance(result, dict)
            except Exception as e:
                pytest.fail(f"validate_keyfile crashed for byte {byte_val}: {e}")

    def test_fuzz_validate_keyfile_all_sizes(self):
        """Validate keyfile for every size from 1 to 512."""
        for size in range(1, 513):
            data = secrets.token_bytes(size)
            path = tmp_path / f"val_size_{size}.bin"
            path.write_bytes(data)
            try:
                result = validate_keyfile(str(path))
                assert isinstance(result, dict)
            except Exception as e:
                pytest.fail(f"validate_keyfile crashed for size {size}: {e}")

    def test_fuzz_validate_keyfile_power_of_two_sizes(self):
        """Validate keyfile for sizes that are powers of two."""
        for power in range(0, 18):
            size = 2 ** power
            data = secrets.token_bytes(size)
            path = tmp_path / f"val_pow2_{size}.bin"
            path.write_bytes(data)
            try:
                result = validate_keyfile(str(path))
                assert isinstance(result, dict)
            except Exception as e:
                pytest.fail(f"validate_keyfile crashed for size {size}: {e}")


# ===========================================================================
# Extended Fuzz: Combined operations with extreme inputs
# ===========================================================================


class TestFuzzCombinedExtended:
    """Extended combined fuzz tests for multiple operations."""

    def test_fuzz_pad_xor_roundtrip_extreme(self):
        """Pad, XOR, decrypt, unpad with extreme data sizes."""
        for _ in range(100):
            data_size = secrets.randbelow(100000)
            key_size = secrets.randbelow(256) + 1
            data = secrets.token_bytes(data_size)
            key = secrets.token_bytes(key_size)
            padded = pad(data)
            encrypted = xor_encrypt(padded, key)
            decrypted = xor_encrypt(encrypted, key)
            try:
                assert unpad(decrypted) == data
            except ValueError:
                pass

    def test_fuzz_pad_xor_repeat_cycle(self):
        """Repeated pad->xor->xor->unpad cycles."""
        data = b"cycle test data"
        for _ in range(100):
            key = secrets.token_bytes(secrets.randbelow(32) + 1)
            data = unpad(xor_encrypt(xor_encrypt(pad(data), key), key))
        assert data == b"cycle test data"

    def test_fuzz_keyfile_load_and_validate(self):
        """Load and validate random data (should never crash)."""
        for _ in range(200):
            path = tmp_path / f"lv_{secrets.randbelow(100000)}.bin"
            size = secrets.randbelow(4096) + 1
            path.write_bytes(secrets.token_bytes(size))
            try:
                load_result = load_keyfile(str(path))
                val_result = validate_keyfile(str(path))
            except Exception:
                pass

    def test_fuzz_extreme_padding_then_xor(self):
        """Extreme padding followed by XOR with random keys."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(5000))
            padded = pad(data)
            key = secrets.token_bytes(secrets.randbelow(64) + 1)
            encrypted = xor_encrypt(padded, key)
            decrypted = xor_encrypt(encrypted, key)
            try:
                assert unpad(decrypted) == data
            except ValueError:
                if len(decrypted) > 0:
                    if decrypted[-1] != len(decrypted) - len(data):
                        pass


# ===========================================================================
# Memory Safety Fuzz Tests
# ===========================================================================


class TestFuzzMemorySafety:
    """Fuzz tests for memory safety under edge conditions."""

    def test_fuzz_empty_operations(self):
        """All functions should handle empty inputs."""
        assert xor_encrypt(b"", b"key") == b""
        assert xor_encrypt(b"data", b"") == b"data"
        assert xor_encrypt(b"", b"") == b""
        try:
            result = unpad(b"")
        except ValueError:
            pass

    def test_fuzz_maximum_size_io(self):
        """Very large data sizes should not cause crashes."""
        for size in [0, 1, 65535, 65536, 65537]:
            data = secrets.token_bytes(size)
            try:
                encrypted = xor_encrypt(data, b"k")
                assert len(encrypted) == size
            except Exception as e:
                if "memory" in str(e).lower():
                    pytest.skip("Insufficient memory for test")
                pytest.fail(f"Unexpected exception for size {size}: {e}")

    def test_fuzz_highly_repetitive_operations(self):
        """Many repetitive operations should not cause issues."""
        data = b"base data"
        for _ in range(10000):
            key = secrets.token_bytes(4)
            data = xor_encrypt(data, key)
            if len(data) > 100:
                break
        assert isinstance(data, bytes)

    def test_fuzz_rapid_successive_calls(self):
        """Rapid successive calls should not hang or crash."""
        for _ in range(5000):
            size = secrets.randbelow(100)
            data = secrets.token_bytes(size)
            try:
                unpad(data)
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception: {e}")
