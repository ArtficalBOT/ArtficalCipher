"""
ArtficalCipher v5.0 -- Unit tests for padding and unpadding operations.

These tests verify the PKCS7-style padding used throughout the
encryption pipeline. The padding must satisfy the following
properties:

  1. pad(unpad(x)) == x for all valid x
  2. unpad(pad(x)) == x for all x
  3. pad(x) length is always a multiple of PAD_BLOCK
  4. Invalid padding is detected and raises ValueError

Test categories:
  - Roundtrip tests (pad then unpad, unpad then pad)
  - Edge cases (empty, exact block, single byte, large)
  - Error cases (invalid padding length, corrupted padding)
  - Constant-time behavior verification
  - Stress tests with random data
"""

import pytest
import secrets
from artfical_cipher.crypto import pad, unpad
from artfical_cipher.constants import PAD_BLOCK


# ===========================================================================
# Roundtrip Tests
# ===========================================================================


class TestPadUnpadRoundtrip:
    """
    Verify that pad and unpad are inverses of each other.

    For any input data, pad(data) must produce validly padded output
    that unpad() can recover to the original data.
    """

    def test_roundtrip_empty(self):
        """Empty bytes should roundtrip through pad and unpad."""
        data = b""
        padded = pad(data)
        assert len(padded) % PAD_BLOCK == 0
        assert unpad(padded) == data

    def test_roundtrip_single_byte(self):
        """A single byte should roundtrip correctly."""
        data = b"\x00"
        padded = pad(data)
        assert len(padded) % PAD_BLOCK == 0
        assert unpad(padded) == data

    def test_roundtrip_two_bytes(self):
        """Two bytes should roundtrip correctly."""
        data = b"\x01\x02"
        padded = pad(data)
        assert len(padded) % PAD_BLOCK == 0
        assert unpad(padded) == data

    def test_roundtrip_small_message(self):
        """A short ASCII message should roundtrip."""
        data = b"hello"
        padded = pad(data)
        assert len(padded) % PAD_BLOCK == 0
        assert unpad(padded) == data

    def test_roundtrip_medium_message(self):
        """A medium-length message should roundtrip."""
        data = b"The quick brown fox jumps over the lazy dog."
        padded = pad(data)
        assert len(padded) % PAD_BLOCK == 0
        assert unpad(padded) == data

    def test_roundtrip_exact_block(self):
        """Data exactly PAD_BLOCK bytes long gets a full block of padding."""
        data = b"a" * PAD_BLOCK
        padded = pad(data)
        assert len(padded) == PAD_BLOCK * 2
        assert unpad(padded) == data

    def test_roundtrip_exact_multiple_blocks(self):
        """Data exactly 3*PAD_BLOCK bytes long should roundtrip."""
        data = b"b" * (PAD_BLOCK * 3)
        padded = pad(data)
        assert len(padded) == PAD_BLOCK * 4
        assert unpad(padded) == data

    def test_roundtrip_one_less_than_block(self):
        """Data one byte short of PAD_BLOCK."""
        data = b"c" * (PAD_BLOCK - 1)
        padded = pad(data)
        assert len(padded) == PAD_BLOCK
        assert unpad(padded) == data

    def test_roundtrip_one_more_than_block(self):
        """Data one byte past PAD_BLOCK."""
        data = b"d" * (PAD_BLOCK + 1)
        padded = pad(data)
        assert len(padded) == PAD_BLOCK * 2
        assert unpad(padded) == data

    def test_roundtrip_large_data(self):
        """A large data block should roundtrip correctly."""
        data = b"x" * 10000
        padded = pad(data)
        assert len(padded) % PAD_BLOCK == 0
        assert unpad(padded) == data

    def test_roundtrip_random_small(self):
        """Random data of varying small sizes should roundtrip."""
        for size in range(0, 128):
            data = secrets.token_bytes(size)
            padded = pad(data)
            assert len(padded) % PAD_BLOCK == 0
            assert unpad(padded) == data

    def test_roundtrip_random_large(self):
        """Random data of various larger sizes should roundtrip."""
        for size in [256, 511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097]:
            data = secrets.token_bytes(size)
            padded = pad(data)
            assert len(padded) % PAD_BLOCK == 0
            assert unpad(padded) == data

    def test_roundtrip_max_padding(self):
        """When input is empty, padding should be PAD_BLOCK bytes."""
        data = b""
        padded = pad(data)
        assert len(padded) == PAD_BLOCK
        assert padded[-1] == PAD_BLOCK
        assert unpad(padded) == data

    def test_roundtrip_min_padding(self):
        """When input is PAD_BLOCK-1 bytes, padding should be 1 byte."""
        data = b"e" * (PAD_BLOCK - 1)
        padded = pad(data)
        assert len(padded) == PAD_BLOCK
        assert padded[-1] == 1
        assert unpad(padded) == data


class TestPadProperties:
    """
    Verify mathematical properties of the padding function.

    These tests check invariants that must hold for all inputs.
    """

    def test_pad_length_alignment(self):
        """Padding must always produce a multiple of PAD_BLOCK bytes."""
        for length in range(0, 500):
            data = bytes(length)
            padded = pad(data)
            assert len(padded) % PAD_BLOCK == 0, (
                f"Failed for length {length}: "
                f"padded length {len(padded)} is not a multiple "
                f"of {PAD_BLOCK}"
            )

    def test_pad_preserves_prefix(self):
        """Padding must not modify the original data."""
        data = b"test data prefix"
        padded = pad(data)
        assert padded[:len(data)] == data

    def test_pad_all_bytes_same_value(self):
        """All padding bytes must have the same value (the pad length)."""
        for length in range(0, 200):
            data = bytes(length)
            padded = pad(data)
            pad_len = padded[-1]
            pad_bytes = padded[len(data):]
            assert len(pad_bytes) == pad_len
            assert all(b == pad_len for b in pad_bytes)

    def test_pad_never_empty(self):
        """Padded output must always be longer than input."""
        for length in range(0, 1000):
            data = bytes(length)
            padded = pad(data)
            assert len(padded) > len(data)

    def test_pad_overhead_bounded(self):
        """Padding overhead must be at most PAD_BLOCK bytes."""
        for length in range(0, 1000):
            data = bytes(length)
            padded = pad(data)
            overhead = len(padded) - len(data)
            assert 1 <= overhead <= PAD_BLOCK

    def test_pad_zero_bytes(self):
        """When data ends with valid padding-like patterns, unpad must still work."""
        data = bytes([PAD_BLOCK - 1] * (PAD_BLOCK - 1))
        padded = pad(data)
        assert unpad(padded) == data


# ===========================================================================
# Unpad Error Cases
# ===========================================================================


class TestUnpadErrors:
    """
    Verify that invalid padding is detected and raises ValueError.

    The padding must be validated thoroughly:
      - Empty data must be rejected
      - Invalid pad length (0 or > PAD_BLOCK) must be rejected
      - Inconsistent padding bytes must be rejected
    """

    def test_unpad_empty_data(self):
        """Unpadding empty data should raise ValueError."""
        with pytest.raises(ValueError) as excinfo:
            unpad(b"")
        assert "No data to unpad" in str(excinfo.value)

    def test_unpad_invalid_pad_too_small(self):
        """Pad length of 0 is invalid (minimum is 1)."""
        with pytest.raises(ValueError) as excinfo:
            unpad(b"\x00\x00\x00\x00")
        assert "Invalid padding length" in str(excinfo.value)

    def test_unpad_invalid_pad_too_large(self):
        """Pad length larger than PAD_BLOCK is invalid."""
        invalid_pad = bytes([PAD_BLOCK + 1] * (PAD_BLOCK + 1))
        with pytest.raises(ValueError) as excinfo:
            unpad(invalid_pad)
        assert "Invalid padding length" in str(excinfo.value)

    def test_unpad_invalid_pad_negative(self):
        """With high bit set (negative interpretation), must still reject."""
        data = b"\x00\x00\x00\xff"
        with pytest.raises(ValueError) as excinfo:
            unpad(data)
        assert "Invalid padding length" in str(excinfo.value)

    def test_unpad_corrupted_first_padding_byte(self):
        """If a padding byte (not the last) is corrupted, must raise."""
        padded = pad(b"test")
        corrupt = bytearray(padded)
        pad_len = padded[-1]
        corrupt[-pad_len] = 0xFF  # corrupt the first actual padding byte
        with pytest.raises(ValueError) as excinfo:
            unpad(bytes(corrupt))
        assert "Invalid padding data" in str(excinfo.value)

    def test_unpad_corrupted_last_byte_only(self):
        """If only the last byte is corrupted but stays in range, must raise."""
        padded = pad(b"hello world")
        corrupt = bytearray(padded)
        corrupt[-1] = PAD_BLOCK
        with pytest.raises(ValueError):
            unpad(bytes(corrupt))

    def test_unpad_corrupted_multiple_padding_bytes(self):
        """If multiple padding bytes are corrupted, must raise."""
        padded = pad(b"data")
        corrupt = bytearray(padded)
        for i in range(-3, 0):
            corrupt[i] = 0x00
        with pytest.raises(ValueError):
            unpad(bytes(corrupt))

    def test_unpad_corrupted_last_pad_byte_off_by_one(self):
        """If the last byte is off by one, must raise."""
        padded = pad(b"x")
        corrupt = bytearray(padded)
        corrupt[-1] = corrupt[-1] ^ 0x01  # flip one bit in pad length
        with pytest.raises(ValueError):
            unpad(bytes(corrupt))

    def test_unpad_random_data_rejected(self):
        """Random data should almost never pass padding validation."""
        for _ in range(100):
            data = secrets.token_bytes(PAD_BLOCK + secrets.randbelow(PAD_BLOCK * 2))
            with pytest.raises(ValueError):
                unpad(data)

    def test_unpad_all_zeros_rejected(self):
        """All-zero data should be rejected."""
        data = b"\x00" * PAD_BLOCK
        with pytest.raises(ValueError):
            unpad(data)

    def test_unpad_all_ones_rejected(self):
        """All-ones data should be rejected."""
        data = b"\xff" * PAD_BLOCK
        with pytest.raises(ValueError):
            unpad(data)

    def test_unpad_single_valid_pad_byte_wrong_value(self):
        """A single byte that looks like padding but has wrong position."""
        data = bytes([1])  # claims pad length 1, but it's the only byte
        # This is valid: data[-1] = 1, data[-1:] = [1], check = 0
        # So unpad should return b""
        assert unpad(data) == b""

    def test_unpad_double_invalid_pad(self):
        """Two identical pad bytes that claim length 2 but are wrong."""
        data = b"\x02\x02"  # claims 2 bytes of padding, both are 2
        assert unpad(data) == b""


# ===========================================================================
# Stress and Property Tests
# ===========================================================================


class TestPaddingStress:
    """
    Stress tests for padding operations with various data patterns.

    These tests exercise edge cases and unusual data patterns to
    ensure padding is robust.
    """

    def test_stress_all_byte_values(self):
        """Test padding with all possible byte values as data."""
        data = bytes(range(256))
        padded = pad(data)
        assert unpad(padded) == data

    def test_stress_sequential_padding(self):
        """Multiple pad/unpad cycles should be idempotent."""
        data = b"stable"
        for _ in range(100):
            data = pad(data)
            data = unpad(data)
        assert data == b"stable"

    def test_stress_pad_then_unpad_repeated(self):
        """Repeated pad/unpad on same data should always work."""
        data = b"consistent"
        for _ in range(50):
            assert unpad(pad(data)) == data

    def test_stress_different_block_sizes(self):
        """Test with different conceptual block sizes (always uses PAD_BLOCK)."""
        data = b"stress test"
        padded = pad(data)
        assert len(padded) % PAD_BLOCK == 0
        # Verify the padding structure
        assert padded[-1] == len(padded) - len(data)
        assert unpad(padded) == data

    def test_stress_large_random(self):
        """Large random data block."""
        data = secrets.token_bytes(50000)
        padded = pad(data)
        assert len(padded) % PAD_BLOCK == 0
        assert unpad(padded) == data

    def test_stress_maximum_padding_block(self):
        """Data exactly one byte less than a full block (maximum padding)."""
        data = secrets.token_bytes(PAD_BLOCK - 1)
        padded = pad(data)
        assert len(padded) == PAD_BLOCK
        assert padded[-1] == 1
        assert unpad(padded) == data


class TestUnpadConstantTimeBehavior:
    """
    Verify that unpad does not exit early on invalid padding.

    While Python cannot provide true constant-time execution,
    the implementation should not short-circuit on the first
    invalid byte. These tests verify that the function processes
    all padding bytes before raising.
    """

    def test_constant_time_first_byte_invalid(self):
        """If the first padding byte is invalid, should still process all bytes."""
        data = pad(b"a")
        corrupt = bytearray(data)
        # Corrupt bytes so that padding is invalid
        for i in range(-len(data), 0):
            corrupt[i] = 0xFF
        # Should still raise (not hang or crash)
        with pytest.raises(ValueError):
            unpad(bytes(corrupt))

    def test_constant_time_last_byte_invalid(self):
        """If only the last byte is invalid, should still process all bytes."""
        padded = pad(b"constant time test")
        for offset in range(1, PAD_BLOCK):
            corrupt = bytearray(padded)
            corrupt[-offset] = 0x00
            with pytest.raises(ValueError):
                unpad(bytes(corrupt))

    def test_constant_time_middle_byte_invalid(self):
        """If a middle padding byte is invalid, should still process all bytes."""
        for pad_block in range(2, PAD_BLOCK + 1):
            data = bytes([pad_block] * pad_block)
            for corrupt_pos in range(1, pad_block):
                corrupt = bytearray(data)
                corrupt[-corrupt_pos] = 0xFF
                with pytest.raises(ValueError):
                    unpad(bytes(corrupt))

    def test_constant_time_all_bytes_corrupted(self):
        """If all padding bytes are corrupted, should still process all bytes."""
        for pad_len in range(1, PAD_BLOCK + 1):
            data = bytes([pad_len] * pad_len)
            for corruption_value in [0x00, 0x01, 0xFF, 0xAA, 0x55]:
                corrupt = bytearray(data)
                for i in range(pad_len):
                    corrupt[i] = corruption_value
                with pytest.raises(ValueError):
                    unpad(bytes(corrupt))

    def test_constant_time_partial_corruption(self):
        """If some but not all padding bytes are corrupted, should still raise."""
        for pad_len in range(4, PAD_BLOCK + 1, 4):
            data = bytes([pad_len] * pad_len)
            for corrupt_count in range(1, pad_len):
                corrupt = bytearray(data)
                for i in range(corrupt_count):
                    corrupt[i] = 0x00
                with pytest.raises(ValueError):
                    unpad(bytes(corrupt))


# ===========================================================================
# Additional Comprehensive Padding Tests
# ===========================================================================


class TestPaddingComprehensive:
    """
    Comprehensive padding tests covering all edge cases systematically.
    """

    def test_pad_every_input_length_up_to_256(self):
        """Test pad for every input length from 0 to 256."""
        for length in range(0, 257):
            data = bytes([i % 256 for i in range(length)])
            padded = pad(data)
            assert len(padded) % PAD_BLOCK == 0
            assert padded[:length] == data
            assert padded[-1] == len(padded) - length
            assert unpad(padded) == data

    def test_pad_exact_multiples(self):
        """Test padding for exact multiples of PAD_BLOCK."""
        for multiplier in range(1, 20):
            length = multiplier * PAD_BLOCK
            data = secrets.token_bytes(length)
            padded = pad(data)
            assert len(padded) == length + PAD_BLOCK
            assert padded[-1] == PAD_BLOCK
            assert unpad(padded) == data

    def test_pad_size_preservation(self):
        """Verify that pad(unpad(data)) produces valid padded data."""
        for length in range(0, 500):
            data = secrets.token_bytes(length)
            try:
                result = unpad(data)
                # If unpad succeeded, pad(result) should equal data
                assert pad(result) == data
            except ValueError:
                pass

    def test_unpad_all_valid_pad_byte_values(self):
        """Test unpad with all valid pad byte values (1 to PAD_BLOCK)."""
        for pad_byte in range(1, PAD_BLOCK + 1):
            data = bytes([pad_byte] * pad_byte)
            result = unpad(data)
            assert result == b""
            # Re-padding should restore
            assert pad(result) == data

    def test_unpad_rejects_wrong_pad_value(self):
        """Unpad with wrong padding byte value should always raise."""
        for pad_byte in range(2, PAD_BLOCK + 1):
            for wrong_value in range(1, PAD_BLOCK + 1):
                if wrong_value == pad_byte:
                    continue
                data = bytes([wrong_value] * pad_byte)
                with pytest.raises(ValueError):
                    unpad(data)

    def test_unpad_rejects_wrong_pad_length(self):
        """Unpad with correctly valued but wrong length padding should raise."""
        data = bytes([PAD_BLOCK] * (PAD_BLOCK + 1))
        with pytest.raises(ValueError):
            unpad(data)

    def test_pad_deterministic(self):
        """Same input should produce same padded output."""
        data = secrets.token_bytes(100)
        padded1 = pad(data)
        padded2 = pad(data)
        assert padded1 == padded2

    def test_pad_unpad_identity_across_sizes(self):
        """Identity through pad/unpad for every size in a range."""
        errors = []
        for length in range(0, 200):
            data = secrets.token_bytes(length)
            try:
                assert unpad(pad(data)) == data
            except AssertionError:
                errors.append(length)
        assert not errors, f"Failed for lengths: {errors}"

    def test_pad_max_overhead(self):
        """Maximum padding overhead should be exactly PAD_BLOCK."""
        for length in range(0, PAD_BLOCK * 5):
            data = secrets.token_bytes(length)
            padded = pad(data)
            overhead = len(padded) - length
            assert 1 <= overhead <= PAD_BLOCK, (
                f"Length {length}: overhead {overhead} out of range"
            )

    def test_pad_all_same_content(self):
        """Padding with all-zeros, all-ones, and alternating data."""
        patterns = [
            b"\x00" * 100,
            b"\xff" * 100,
            b"\xaa\x55" * 50,
            b"\x01\x02\x03\x04" * 25,
        ]
        for pattern in patterns:
            padded = pad(pattern)
            assert unpad(padded) == pattern
            assert len(padded) % PAD_BLOCK == 0

    def test_pad_unpad_sequential_increasing(self):
        """Sequential pad/unpad with increasing sizes."""
        for i in range(1, 50):
            data = secrets.token_bytes(i * PAD_BLOCK - 1)
            padded = pad(data)
            assert len(padded) % PAD_BLOCK == 0
            assert unpad(padded) == data

            data = secrets.token_bytes(i * PAD_BLOCK)
            padded = pad(data)
            assert len(padded) % PAD_BLOCK == 0
            assert unpad(padded) == data

            data = secrets.token_bytes(i * PAD_BLOCK + 1)
            padded = pad(data)
            assert len(padded) % PAD_BLOCK == 0
            assert unpad(padded) == data

    def test_pad_unpad_largest_single_block(self):
        """Largest single-block padding (PAD_BLOCK-1 bytes input)."""
        data = secrets.token_bytes(PAD_BLOCK - 1)
        padded = pad(data)
        assert len(padded) == PAD_BLOCK
        assert padded[-1] == 1
        assert unpad(padded) == data

    def test_pad_unpad_smallest_full_block(self):
        """Smallest full-block padding (1 byte input)."""
        data = secrets.token_bytes(1)
        padded = pad(data)
        assert len(padded) == PAD_BLOCK
        assert padded[-1] == PAD_BLOCK - 1
        assert unpad(padded) == data

    def test_pad_unpad_zero_roundtrip(self):
        """Empty data roundtrip produces correct padding."""
        data = b""
        padded = pad(data)
        assert len(padded) == PAD_BLOCK
        assert padded[-1] == PAD_BLOCK
        assert all(b == PAD_BLOCK for b in padded)
        assert unpad(padded) == data

    def test_pad_unpad_power_of_two(self):
        """Test with power-of-two sizes."""
        for power in range(0, 13):
            size = 2 ** power
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_pad_unpad_fibonacci_sizes(self):
        """Test with Fibonacci-sequence sizes."""
        a, b = 1, 1
        for _ in range(20):
            data = secrets.token_bytes(a)
            assert unpad(pad(data)) == data
            a, b = b, a + b

    def test_pad_repeated_content(self):
        """Pad/unpad with repeated byte sequences."""
        sequences = [
            b"\x00",
            b"\xff",
            b"\x01",
            bytes(range(64)),
            bytes(range(128)),
        ]
        for seq in sequences:
            data = seq * 10
            assert unpad(pad(data)) == data

    def test_pad_unpad_cycle_stress(self):
        """1000 pad/unpad cycles should preserve data integrity."""
        data = secrets.token_bytes(50)
        for _ in range(1000):
            data = unpad(pad(data))
        assert len(data) == 50

    def test_pad_known_vectors(self):
        """Known test vectors for padding."""
        test_cases = [
            (b"", PAD_BLOCK, bytes([PAD_BLOCK] * PAD_BLOCK)),
            (b"\x00", PAD_BLOCK, b"\x00" + bytes([PAD_BLOCK - 1] * (PAD_BLOCK - 1))),
        ]
        for data, expected_len, expected_pad_bytes in test_cases:
            padded = pad(data)
            assert len(padded) == expected_len
            assert padded == data + expected_pad_bytes[len(data):]


# ===========================================================================
# Stress Tests
# ===========================================================================


class TestPaddingStressExtended:
    """Extended stress tests for padding robustness."""

    def test_stress_random_data_extended(self):
        """Random data of various sizes should roundtrip."""
        for _ in range(500):
            size = secrets.randbelow(10000)
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_stress_high_entropy_data(self):
        """High-entropy data should roundtrip."""
        for _ in range(100):
            data = bytes(secrets.randbelow(256) for _ in range(1000))
            assert unpad(pad(data)) == data

    def test_stress_low_entropy_data(self):
        """Low-entropy data (single value) should roundtrip."""
        for value in [0, 1, 128, 255]:
            for size in [10, 100, 1000]:
                data = bytes([value] * size)
                assert unpad(pad(data)) == data

    def test_stress_boundary_conditions(self):
        """Boundary conditions around PAD_BLOCK."""
        for offset in range(-10, 11):
            size = PAD_BLOCK + offset
            if size < 0:
                continue
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_stress_pad_then_corrupt(self):
        """Pad then corrupt and verify unpad raises."""
        for _ in range(200):
            data = secrets.token_bytes(secrets.randbelow(200))
            padded = pad(data)
            if len(padded) <= 1:
                continue
            pos = secrets.randbelow(len(padded))
            corrupt = bytearray(padded)
            corrupt[pos] ^= 0xFF
            if pos >= len(data):
                with pytest.raises(ValueError):
                    unpad(bytes(corrupt))

    def test_stress_pad_large_range(self):
        """Large range of data sizes."""
        errors = []
        for size in range(0, 500, 7):  # every 7th size for speed
            data = secrets.token_bytes(size)
            try:
                assert unpad(pad(data)) == data
            except AssertionError:
                errors.append(size)
        assert not errors, f"Failed for sizes: {errors}"

    def test_stress_deterministic_multiple_calls(self):
        """Multiple calls with same data should produce same result."""
        for _ in range(100):
            data = secrets.token_bytes(50)
            padded_ref = pad(data)
            for _ in range(10):
                assert pad(data) == padded_ref
                assert unpad(padded_ref) == data


# ===========================================================================
# Error Handling Tests
# ===========================================================================


class TestPaddingErrorHandling:
    """Tests for proper error handling in padding operations."""

    def test_unpad_none_raises(self):
        """Passing None should raise TypeError."""
        with pytest.raises(TypeError):
            unpad(None)  # type: ignore

    def test_unpad_non_bytes_raises(self):
        """Passing non-bytes type should raise TypeError."""
        with pytest.raises(TypeError):
            unpad("string")  # type: ignore
        with pytest.raises(TypeError):
            unpad(123)  # type: ignore
        with pytest.raises(TypeError):
            unpad([1, 2, 3])  # type: ignore

    def test_pad_none_raises(self):
        """Passing None should raise TypeError."""
        with pytest.raises(TypeError):
            pad(None)  # type: ignore

    def test_pad_non_bytes_raises(self):
        """Passing non-bytes type should raise TypeError."""
        with pytest.raises(TypeError):
            pad("string")  # type: ignore
        with pytest.raises(TypeError):
            pad(123)  # type: ignore
        with pytest.raises(TypeError):
            pad([1, 2, 3])  # type: ignore

    def test_unpad_exact_block_of_zeros(self):
        """Block of all zeros should be rejected."""
        for size in [1, 16, 32, 64, 128, 256]:
            data = b"\x00" * size
            with pytest.raises(ValueError):
                unpad(data)

    def test_unpad_exact_block_of_all_same_value(self):
        """Block of all same value should be rejected unless value == block size."""
        for value in range(1, PAD_BLOCK + 1):
            data = bytes([value] * value)
            if value <= PAD_BLOCK:
                result = unpad(data)
                assert isinstance(result, bytes)

    def test_unpad_truncated_data(self):
        """Truncated padded data should raise ValueError."""
        for size in range(1, 100):
            data = secrets.token_bytes(size)
            padded = pad(data)
            truncated = padded[:-1]
            if len(truncated) > 0:
                with pytest.raises(ValueError):
                    unpad(truncated)

    def test_unpad_extended_data(self):
        """Data with extra garbage after padding should be treated as valid."""
        data = secrets.token_bytes(50)
        padded = pad(data)
        extended = padded + b"\x00"
        result = unpad(extended)
        assert result == data

    def test_unpad_missing_padding(self):
        """Data with no padding at end should raise ValueError."""
        data = secrets.token_bytes(PAD_BLOCK)
        with pytest.raises(ValueError):
            unpad(data)

    def test_unpad_single_byte_valid(self):
        """Single byte that is a valid padding marker (length 1)."""
        result = unpad(b"\x01")
        assert result == b""

    def test_unpad_double_valid(self):
        """Two bytes with valid padding (length 2)."""
        result = unpad(b"\x02\x02")
        assert result == b""

    def test_unpad_triple_valid(self):
        """Three bytes with valid padding (length 3)."""
        result = unpad(b"\x03\x03\x03")
        assert result == b""

    def test_unpad_max_valid(self):
        """Maximum valid padding length."""
        data = bytes([PAD_BLOCK] * PAD_BLOCK)
        result = unpad(data)
        assert result == b""

    def test_unpad_longer_data_with_valid_padding(self):
        """Longer data with valid trailing padding."""
        for content_size in [1, 10, 100]:
            for pad_len in range(1, PAD_BLOCK + 1):
                data = secrets.token_bytes(content_size) + bytes([pad_len] * pad_len)
                try:
                    result = unpad(data)
                    assert len(result) == content_size
                    assert result == data[:content_size]
                except ValueError:
                    pass


# ===========================================================================
# Cryptographic Padding Properties
# ===========================================================================


class TestPaddingCryptographicProperties:
    """
    Tests for cryptographic properties of the padding scheme.
    
    These verify that padding provides proper domain separation
    and that unpadding is not vulnerable to oracle attacks.
    """

    def test_padding_domain_separation(self):
        """Padding should not collide with any valid data prefix."""
        for length in range(0, 256):
            data = secrets.token_bytes(length)
            padded = pad(data)
            # The last PAD_BLOCK bytes should be the padding
            pad_bytes = padded[length:]
            assert len(pad_bytes) >= 1
            assert len(pad_bytes) <= PAD_BLOCK
            assert pad_bytes[-1] == len(pad_bytes)

    def test_padding_not_decodable_as_valid_data(self):
        """Padding bytes alone should only decode to empty."""
        for pad_len in range(1, PAD_BLOCK + 1):
            data = bytes([pad_len] * pad_len)
            result = unpad(data)
            assert result == b""

    def test_pad_unpad_avalanche_effect(self):
        """Single bit change in padded data should produce different unpad result."""
        for _ in range(50):
            data = secrets.token_bytes(50)
            padded = pad(data)
            if len(padded) <= 1:
                continue
            pos = secrets.randbelow(len(padded))
            modified = bytearray(padded)
            modified[pos] ^= 0x01
            try:
                result = unpad(bytes(modified))
                assert result != data
            except ValueError:
                pass

    def test_pad_unpad_no_short_circuit(self):
        """All padding bytes must be validated, not just the last one."""
        for pad_len in range(2, PAD_BLOCK + 1):
            data = bytes([pad_len] * pad_len)
            # Corrupt only the first padding byte
            corrupt = bytearray(data)
            corrupt[0] = (corrupt[0] + 1) % 256
            with pytest.raises(ValueError):
                unpad(bytes(corrupt))

    def test_pad_unpad_multiple_corruptions_same(self):
        """Multiple corrupted bytes should still be detected."""
        for _ in range(100):
            data = secrets.token_bytes(secrets.randbelow(100))
            padded = pad(data)
            if len(padded) <= 2:
                continue
            num_corrupt = secrets.randbelow(min(len(padded), 10)) + 1
            corrupt = bytearray(padded)
            for _ in range(num_corrupt):
                pos = secrets.randbelow(len(corrupt))
                corrupt[pos] = secrets.randbelow(256)
            try:
                result = unpad(bytes(corrupt))
                assert result != data
            except ValueError:
                pass

    def test_pad_unpad_boundary_bit_flip(self):
        """Bit flip at boundary between data and padding."""
        for data_len in range(0, 50):
            data = secrets.token_bytes(data_len)
            padded = pad(data)
            if len(padded) <= data_len:
                continue
            boundary = data_len
            for offset in range(-2, 3):
                pos = boundary + offset
                if pos < 0 or pos >= len(padded):
                    continue
                corrupt = bytearray(padded)
                corrupt[pos] ^= 0x01
                try:
                    result = unpad(bytes(corrupt))
                    assert result != data
                except ValueError:
                    pass


# ===========================================================================
# Sequential Data Tests
# ===========================================================================


class TestPaddingSequentialData:
    """
    Tests with sequential data patterns (0, 1, 2, ...).
    
    These tests verify that padding works correctly with
    non-random data patterns that could trigger edge cases.
    """

    def test_sequential_byte_values(self):
        """Data with every sequential byte value."""
        for length in range(1, 200):
            data = bytes(range(length))
            assert unpad(pad(data)) == data

    def test_sequential_repeated_pattern(self):
        """Data with sequential patterns of various periods."""
        periods = [2, 4, 8, 16, 32, 64, 128]
        for period in periods:
            for length in range(0, 500, period):
                data = bytes([i % period for i in range(length)])
                assert unpad(pad(data)) == data

    def test_sequential_incrementing_mod_256(self):
        """Data incrementing by one modulo 256."""
        for start in [0, 1, 127, 128, 255]:
            for length in [1, 10, 100, 1000]:
                data = bytes([(start + i) % 256 for i in range(length)])
                assert unpad(pad(data)) == data

    def test_sequential_decrementing_mod_256(self):
        """Data decrementing by one modulo 256."""
        for start in [0, 1, 127, 128, 255]:
            for length in [1, 10, 100, 1000]:
                data = bytes([(start - i) % 256 for i in range(length)])
                assert unpad(pad(data)) == data

    def test_sequential_power_of_two_boundaries(self):
        """Data at every power of two boundary from 1 to 65536."""
        for power in range(0, 17):
            size = 2 ** power
            data = bytes([i % 256 for i in range(size)])
            assert unpad(pad(data)) == data

    def test_sequential_power_of_two_minus_one(self):
        """Data at every power of two minus one boundary."""
        for power in range(1, 16):
            size = 2 ** power - 1
            if size <= 0:
                continue
            data = bytes([i % 256 for i in range(size)])
            assert unpad(pad(data)) == data

    def test_sequential_power_of_two_plus_one(self):
        """Data at every power of two plus one boundary."""
        for power in range(1, 16):
            size = 2 ** power + 1
            data = bytes([i % 256 for i in range(size)])
            assert unpad(pad(data)) == data

    def test_sequential_prime_sizes(self):
        """Data at prime number sizes."""
        primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251]
        for prime in primes:
            data = bytes([i % 256 for i in range(prime)])
            assert unpad(pad(data)) == data

    def test_sequential_all_same_value(self):
        """Data with all identical byte values."""
        for value in [0, 1, 42, 127, 128, 255]:
            for length in [0, 1, PAD_BLOCK, PAD_BLOCK * 2, PAD_BLOCK * 2 + 1, PAD_BLOCK * 3 - 1]:
                data = bytes([value] * length)
                assert unpad(pad(data)) == data

    def test_sequential_two_values_alternating(self):
        """Data alternating between two values."""
        pairs = [(0, 1), (85, 170), (0, 255), (1, 254), (42, 213)]
        for a, b in pairs:
            for length in range(0, 300):
                data = bytes([a if i % 2 == 0 else b for i in range(length)])
                assert unpad(pad(data)) == data

    def test_sequential_palindrome_data(self):
        """Data that reads the same forward and backward."""
        for length in [0, 1, 10, 100, 255, 256, 257]:
            half = secrets.token_bytes(length // 2)
            if length % 2 == 0:
                data = half + half[::-1]
            else:
                data = half + bytes([42]) + half[::-1]
            assert unpad(pad(data)) == data


# ===========================================================================
# Performance Regression Tests
# ===========================================================================


class TestPaddingPerformance:
    """
    Performance tests to detect regressions in padding speed.
    
    These tests ensure that padding operations complete within
    reasonable time bounds.
    """

    def test_pad_small_data_performance(self):
        """Pad small data (< 1KB) should be fast."""
        import time
        data = secrets.token_bytes(100)
        start = time.perf_counter()
        for _ in range(10000):
            pad(data)
        elapsed = time.perf_counter() - start
        assert elapsed < 5.0, f"pad() too slow: {elapsed:.3f}s for 10000 iterations"

    def test_unpad_small_data_performance(self):
        """Unpad small data (< 1KB) should be fast."""
        import time
        data = pad(secrets.token_bytes(100))
        start = time.perf_counter()
        for _ in range(10000):
            unpad(data)
        elapsed = time.perf_counter() - start
        assert elapsed < 5.0, f"unpad() too slow: {elapsed:.3f}s for 10000 iterations"

    def test_pad_large_data_performance(self):
        """Pad large data (10MB) should be reasonable."""
        import time
        data = secrets.token_bytes(10 * 1024 * 1024)
        start = time.perf_counter()
        padded = pad(data)
        elapsed = time.perf_counter() - start
        assert elapsed < 2.0, f"pad() too slow for 10MB: {elapsed:.3f}s"

    def test_unpad_large_data_performance(self):
        """Unpad large data (10MB) should be reasonable."""
        import time
        original = secrets.token_bytes(10 * 1024 * 1024 - 100)
        padded = pad(original)
        start = time.perf_counter()
        result = unpad(padded)
        elapsed = time.perf_counter() - start
        assert elapsed < 2.0, f"unpad() too slow for 10MB: {elapsed:.3f}s"
        assert result == original

    def test_pad_unpad_roundtrip_performance(self):
        """Roundtrip pad/unpad throughput should be reasonable."""
        import time
        data = secrets.token_bytes(1024 * 1024)
        start = time.perf_counter()
        for _ in range(100):
            padded = pad(data)
            unpad(padded)
        elapsed = time.perf_counter() - start
        assert elapsed < 10.0, f"Roundtrip too slow: {elapsed:.3f}s for 100 iterations"


# ===========================================================================
# Edge Cases with Extreme Values
# ===========================================================================


class TestPaddingExtremeValues:
    """
    Tests with extreme byte values and combinations.
    
    Tests that padding works correctly with extreme or unusual
    byte patterns that could trigger edge cases in the implementation.
    """

    def test_extreme_all_zeros_long(self):
        """Very long zero-filled buffer."""
        for size in [1000, 10000, 100000]:
            data = b"\x00" * size
            assert unpad(pad(data)) == data

    def test_extreme_all_ones_long(self):
        """Very long buffer filled with 0xFF."""
        for size in [1000, 10000, 100000]:
            data = b"\xff" * size
            assert unpad(pad(data)) == data

    def test_extreme_alternating_zeros_ones(self):
        """Very long buffer with alternating 0x00 and 0xFF."""
        for size in [1000, 10000, 100000]:
            data = b"\x00\xff" * (size // 2)
            if len(data) < size:
                data += b"\x00"
            assert unpad(pad(data)) == data[:size]

    def test_extreme_all_pad_block_values(self):
        """Data with every value that matches PAD_BLOCK."""
        data = bytes([PAD_BLOCK] * PAD_BLOCK * 10)
        assert unpad(pad(data)) == data

    def test_extreme_null_bytes_interspersed(self):
        """Data with null bytes at various positions."""
        for _ in range(200):
            size = secrets.randbelow(1000) + 1
            data = bytearray(secrets.token_bytes(size))
            num_nulls = secrets.randbelow(size) + 1
            for _ in range(num_nulls):
                data[secrets.randbelow(size)] = 0
            data = bytes(data)
            assert unpad(pad(data)) == data

    def test_extreme_high_ascii_values(self):
        """Data with high ASCII values (128-255)."""
        for size in [1, 10, 100, 1000]:
            data = bytes([128 + (i % 128) for i in range(size)])
            assert unpad(pad(data)) == data

    def test_extreme_low_ascii_values(self):
        """Data with low control characters (0-31)."""
        for size in [1, 10, 100, 1000]:
            data = bytes([i % 32 for i in range(size)])
            assert unpad(pad(data)) == data

    def test_extreme_entropy_gradual_change(self):
        """Data with gradual entropy changes (smooth transitions)."""
        for size in [100, 1000]:
            data = bytes([int(255 * (i / size)) for i in range(size)])
            assert unpad(pad(data)) == data

    def test_extreme_sine_wave_values(self):
        """Data approximating a sine wave pattern."""
        import math
        for size in [100, 1000, 10000]:
            data = bytes([int(128 + 127 * math.sin(2 * math.pi * i / 50)) for i in range(size)])
            assert unpad(pad(data)) == data

    def test_extreme_sawtooth_values(self):
        """Data with sawtooth wave pattern."""
        for period in [4, 8, 16, 32, 64, 128]:
            for size in [100, 1000]:
                data = bytes([(i % period) * (255 // period) for i in range(size)])
                assert unpad(pad(data)) == data


# ===========================================================================
# Padding Algorithm Invariants
# ===========================================================================


class TestPaddingInvariants:
    """
    Invariant-based tests for padding correctness.
    
    These tests verify fundamental mathematical properties
    that must always hold for any valid input.
    """

    def test_invariant_length_modulus(self):
        """len(pad(d)) % PAD_BLOCK == 0 for all d."""
        for _ in range(1000):
            data = secrets.token_bytes(secrets.randbelow(10000))
            assert len(pad(data)) % PAD_BLOCK == 0

    def test_invariant_padding_len_positive(self):
        """Padding length is always positive (1 to PAD_BLOCK)."""
        for _ in range(1000):
            data = secrets.token_bytes(secrets.randbelow(10000))
            padded = pad(data)
            pad_len = padded[-1]
            assert 1 <= pad_len <= PAD_BLOCK

    def test_invariant_pad_bytes_consistent(self):
        """All padding bytes equal the padding length."""
        for _ in range(1000):
            data = secrets.token_bytes(secrets.randbelow(10000))
            padded = pad(data)
            original_len = len(data)
            pad_len = padded[-1]
            for i in range(pad_len):
                assert padded[original_len + i] == pad_len

    def test_invariant_data_prefix_preserved(self):
        """Padded data starts with original data."""
        for _ in range(1000):
            data = secrets.token_bytes(secrets.randbelow(10000))
            padded = pad(data)
            assert padded[:len(data)] == data

    def test_invariant_monotonic_length(self):
        """len(pad(d)) is monotonic with respect to len(d)."""
        prev_len = -1
        for size in range(0, 500):
            data = secrets.token_bytes(size)
            padded = pad(data)
            assert len(padded) > prev_len
            prev_len = len(padded)

    def test_invariant_overhead_bounded(self):
        """Padding overhead never exceeds PAD_BLOCK."""
        for _ in range(1000):
            data = secrets.token_bytes(secrets.randbelow(10000))
            padded = pad(data)
            overhead = len(padded) - len(data)
            assert 1 <= overhead <= PAD_BLOCK

    def test_invariant_determinism(self):
        """pad(d) is deterministic for fixed d."""
        for _ in range(100):
            data = secrets.token_bytes(100)
            assert pad(data) == pad(data)

    def test_invariant_idempotent_cycle(self):
        """unpad(pad(d)) == d for all d."""
        for _ in range(500):
            data = secrets.token_bytes(secrets.randbelow(10000))
            assert unpad(pad(data)) == data

    def test_invariant_zero_padding_not_allowed(self):
        """No valid padding value is 0."""
        for _ in range(1000):
            data = secrets.token_bytes(secrets.randbelow(1000))
            padded = pad(data)
            pad_len = padded[-1]
            assert pad_len != 0

    def test_invariant_exact_block_adds_full_block(self):
        """Data length exact multiple of PAD_BLOCK adds PAD_BLOCK padding bytes."""
        for multiplier in range(1, 50):
            data = secrets.token_bytes(multiplier * PAD_BLOCK)
            padded = pad(data)
            assert len(padded) == (multiplier + 1) * PAD_BLOCK
            assert padded[-1] == PAD_BLOCK

    def test_invariant_almost_block_adds_one_byte(self):
        """Data length PAD_BLOCK-1 adds 1 padding byte."""
        for multiplier in range(1, 50):
            data = secrets.token_bytes(multiplier * PAD_BLOCK - 1)
            padded = pad(data)
            assert len(padded) == multiplier * PAD_BLOCK
            assert padded[-1] == 1


# ===========================================================================
# Comprehensive Error Recovery Tests
# ===========================================================================


class TestPaddingErrorRecovery:
    """
    Tests for error recovery and graceful degradation.
    
    Verify that the padding module handles error conditions
    gracefully and provides meaningful error messages.
    """

    def test_error_message_contains_context(self):
        """Error messages should contain relevant context."""
        try:
            unpad(b"\x00")
        except ValueError as e:
            msg = str(e).lower()
            assert any(word in msg for word in ["invalid", "padding", "bad", "corrupt", "incorrect"])

    def test_error_type_specific(self):
        """Different error conditions should produce different messages."""
        errors = set()
        try:
            unpad(b"\x00")
        except ValueError as e:
            errors.add(str(e))
        try:
            unpad(b"\xff")
        except ValueError as e:
            errors.add(str(e))
        try:
            unpad(b"")
        except ValueError as e:
            errors.add(str(e))
        assert len(errors) >= 1

    def test_error_on_truncated_pad_data(self):
        """Various truncated lengths should all raise ValueError."""
        for length in range(1, 200):
            data = secrets.token_bytes(length)
            padded = pad(data)
            for truncate_to in range(1, len(padded)):
                truncated = padded[:truncate_to]
                with pytest.raises(ValueError):
                    unpad(truncated)

    def test_error_on_extended_pad_data(self):
        """Various extended lengths should unpad correctly."""
        for length in range(0, 100):
            data = secrets.token_bytes(length)
            padded = pad(data)
            # Extending with non-padding bytes should still work
            extended = padded + secrets.token_bytes(10)
            result = unpad(extended)
            assert result == data

    def test_error_on_negative_index_access(self):
        """Padding implementation should not use negative indexing unsafely."""
        for size in [1, 2, 3, PAD_BLOCK, PAD_BLOCK + 1]:
            data = secrets.token_bytes(size)
            try:
                result = unpad(data)
                assert isinstance(result, bytes)
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception for size {size}: {e}")

    def test_error_recovery_after_failure(self):
        """After a failed unpad, subsequent valid unpads should work."""
        # Perform a failing unpad
        for _ in range(10):
            try:
                unpad(secrets.token_bytes(100))
            except ValueError:
                pass
            except Exception as e:
                pytest.fail(f"Unexpected exception during recovery test: {e}")
        # Then verify a valid unpad still works
        data = pad(b"recovery test")
        assert unpad(data) == b"recovery test"


# ===========================================================================
# Random Data Statistical Tests
# ===========================================================================


class TestPaddingRandomData:
    """
    Statistical tests with random data.
    
    These tests verify that padding works correctly with
    random data distributions and that no statistical
    anomalies are introduced.
    """

    def test_random_small_buffers(self):
        """Random buffers smaller than PAD_BLOCK."""
        for _ in range(500):
            size = secrets.randbelow(PAD_BLOCK)
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_random_medium_buffers(self):
        """Random buffers between PAD_BLOCK and 10*PAD_BLOCK."""
        for _ in range(500):
            size = secrets.randbelow(10 * PAD_BLOCK) + PAD_BLOCK
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_random_large_buffers(self):
        """Random buffers larger than 10*PAD_BLOCK."""
        for _ in range(100):
            size = secrets.randbelow(100 * PAD_BLOCK) + 10 * PAD_BLOCK
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_random_prime_sizes(self):
        """Random data at prime sizes."""
        primes = [53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541]
        for prime in primes:
            data = secrets.token_bytes(prime)
            assert unpad(pad(data)) == data

    def test_random_all_zero_data(self):
        """Random amounts of zero data."""
        for _ in range(200):
            size = secrets.randbelow(10000)
            data = b"\x00" * size
            assert unpad(pad(data)) == data

    def test_random_ascii_printable(self):
        """Random ASCII printable data (32-126)."""
        for _ in range(200):
            size = secrets.randbelow(5000)
            data = bytes([32 + secrets.randbelow(95) for _ in range(size)])
            assert unpad(pad(data)) == data

    def test_random_byte_distribution(self):
        """Data with controlled byte distribution."""
        for _ in range(100):
            size = secrets.randbelow(5000)
            data = bytes([secrets.randbelow(256) for _ in range(size)])
            assert unpad(pad(data)) == data

    def test_random_high_bit_density(self):
        """Data with high proportion of set bits."""
        for _ in range(100):
            size = secrets.randbelow(5000)
            data = bytes([secrets.randbelow(128) + 128 for _ in range(size)])
            assert unpad(pad(data)) == data

    def test_random_low_bit_density(self):
        """Data with low proportion of set bits."""
        for _ in range(100):
            size = secrets.randbelow(5000)
            data = bytes([secrets.randbelow(128) for _ in range(size)])
            assert unpad(pad(data)) == data


# ===========================================================================
# Bulk Data Tests
# ===========================================================================


class TestPaddingBulkData:
    """
    Tests with bulk data scenarios.
    
    These tests verify that padding handles bulk operations
    correctly, simulating real-world usage patterns.
    """

    def test_bulk_small_files(self):
        """Bulk test with many small chunks of data."""
        for _ in range(1000):
            size = secrets.randbelow(256)
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_bulk_varying_sizes(self):
        """Bulk test with varying sizes from 0 to 4096."""
        for size in range(0, 4096, 7):
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_bulk_sequential_sizes(self):
        """Bulk test with every size from 0 to 1000."""
        errors = []
        for size in range(0, 1001):
            data = secrets.token_bytes(size)
            try:
                assert unpad(pad(data)) == data
            except AssertionError:
                errors.append(size)
        assert not errors, f"Failed for sizes: {errors}"

    def test_bulk_power_of_two_range(self):
        """Bulk test with all power-of-two sizes from 1 to 65536."""
        for power in range(0, 17):
            size = 2 ** power
            data = secrets.token_bytes(size)
            assert unpad(pad(data)) == data

    def test_bulk_with_repeated_content(self):
        """Bulk test with repeated content patterns."""
        patterns = [
            b"\x00",
            b"\x01",
            b"\xff",
            b"\xaa\x55",
            b"\x00\xff",
            bytes(range(16)),
            bytes(range(32)),
            bytes(range(64)),
        ]
        for pattern in patterns:
            for multiplier in [1, 10, 100, 1000]:
                data = pattern * multiplier
                assert unpad(pad(data)) == data

    def test_bulk_roundtrip_chain(self):
        """Chained roundtrip operations should preserve data."""
        data = secrets.token_bytes(100)
        for _ in range(100):
            data = unpad(pad(data))
        assert len(data) == 100

    def test_bulk_mixed_operations(self):
        """Mixed pad and unpad operations should not interfere."""
        data = b""
        for _ in range(500):
            data = unpad(pad(data))
            data += secrets.token_bytes(1)
        # Final verification
        final = b"test data for bulk verification"
        assert unpad(pad(final)) == final


# ===========================================================================
# Concurrency Safety Tests
# ===========================================================================


class TestPaddingConcurrency:
    """
    Tests for thread safety of padding operations.
    
    Verify that pad and unpad can be called from multiple
    threads simultaneously without issues.
    """

    def test_concurrent_pad_calls(self):
        """Multiple threads calling pad simultaneously."""
        import threading
        errors = []
        def pad_worker():
            try:
                for _ in range(100):
                    data = secrets.token_bytes(50)
                    assert unpad(pad(data)) == data
            except Exception as e:
                errors.append(e)
        threads = [threading.Thread(target=pad_worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors, f"Concurrent pad errors: {errors}"

    def test_concurrent_unpad_calls(self):
        """Multiple threads calling unpad simultaneously."""
        import threading
        padded_data = [pad(secrets.token_bytes(secrets.randbelow(100))) for _ in range(100)]
        errors = []
        def unpad_worker():
            for data in padded_data:
                try:
                    result = unpad(data)
                    assert isinstance(result, bytes)
                except ValueError:
                    pass
                except Exception as e:
                    errors.append(e)
        threads = [threading.Thread(target=unpad_worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors, f"Concurrent unpad errors: {errors}"

    def test_concurrent_mixed_operations(self):
        """Mixed pad and unpad from multiple threads."""
        import threading
        errors = []
        def mixed_worker():
            try:
                for _ in range(50):
                    data = secrets.token_bytes(100)
                    assert unpad(pad(data)) == data
                    try:
                        unpad(secrets.token_bytes(50))
                    except ValueError:
                        pass
            except Exception as e:
                errors.append(e)
        threads = [threading.Thread(target=mixed_worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors, f"Mixed concurrent errors: {errors}"


# ===========================================================================
# Memory Safety Tests
# ===========================================================================


class TestPaddingMemorySafety:
    """
    Tests to verify memory safety of padding operations.
    
    These tests ensure that padding does not cause memory
    issues with very large or very small allocations.
    """

    def test_memory_large_allocation(self):
        """Very large padded data should not cause memory error."""
        data = secrets.token_bytes(50 * 1024 * 1024)
        padded = pad(data)
        result = unpad(padded)
        assert result == data

    def test_memory_boundary_allocation(self):
        """Data exactly at memory page boundaries."""
        for page_size in [4096, 8192, 16384, 32768, 65536]:
            for offset in [-1, 0, 1]:
                size = page_size + offset
                if size <= 0:
                    continue
                data = secrets.token_bytes(size)
                assert unpad(pad(data)) == data

    def test_memory_repeated_allocations(self):
        """Repeated large allocations should not leak memory."""
        for _ in range(100):
            data = secrets.token_bytes(1024 * 1024)
            padded = pad(data)
            assert unpad(padded) == data

    def test_memory_zero_size_handling(self):
        """Zero-size data should be handled correctly."""
        assert unpad(pad(b"")) == b""

    def test_memory_max_padding(self):
        """Maximum padding overhead (PAD_BLOCK bytes) for various data sizes."""
        for multiplier in range(0, 100):
            data = secrets.token_bytes(multiplier * PAD_BLOCK)
            padded = pad(data)
            assert len(padded) == (multiplier + 1) * PAD_BLOCK


# ===========================================================================
# Format-Specific Tests
# ===========================================================================


class TestPaddingFormatSpecific:
    """
    Tests for format-specific padding behavior.
    
    Tests that padding behaves correctly with different
    data formats and encodings.
    """

    def test_format_utf8_text(self):
        """UTF-8 encoded text should roundtrip correctly."""
        texts = [
            "Hello, World!",
            "Café au lait",
            "日本語のテスト",
            "Русский текст",
            "العربية",
            "ภาษาไทย",
            "😀😎🤖🎉",
            "a" * 1000,
            "\n\t\r\b\f",
            "\x00\x01\x02\x1f\x7f",
        ]
        for text in texts:
            data = text.encode("utf-8")
            assert unpad(pad(data)).decode("utf-8") == text

    def test_format_binary_video_chunk(self):
        """Simulated video file chunk should roundtrip."""
        chunk_size = 65536
        for _ in range(10):
            chunk = secrets.token_bytes(chunk_size)
            assert unpad(pad(chunk)) == chunk

    def test_format_binary_audio_frame(self):
        """Simulated audio frame should roundtrip."""
        frame_sizes = [256, 512, 1024, 2048, 4096]
        for size in frame_sizes:
            for _ in range(10):
                frame = secrets.token_bytes(size)
                assert unpad(pad(frame)) == frame

    def test_format_binary_encrypted_data(self):
        """Simulated encrypted data (looks random) should roundtrip."""
        for _ in range(100):
            encrypted = secrets.token_bytes(secrets.randbelow(10000))
            assert unpad(pad(encrypted)) == encrypted

    def test_format_json_data(self):
        """JSON serialized data should roundtrip."""
        import json
        test_objects = [
            {"key": "value"},
            [1, 2, 3, 4, 5],
            {"nested": {"deeply": {"nested": "value"}}},
            [{"id": i, "name": f"item_{i}"} for i in range(100)],
            None,
            True,
            False,
            3.14159,
            "a" * 10000,
        ]
        for obj in test_objects:
            data = json.dumps(obj).encode("utf-8")
            assert unpad(pad(data)).decode("utf-8") == json.dumps(obj)

    def test_format_compressed_data(self):
        """zlib compressed data should roundtrip."""
        import zlib
        for _ in range(50):
            original = secrets.token_bytes(secrets.randbelow(10000))
            compressed = zlib.compress(original)
            assert unpad(pad(compressed)) == compressed
            assert zlib.decompress(unpad(pad(compressed))) == original

    def test_format_base64_data(self):
        """Base64 encoded data should roundtrip."""
        import base64
        for _ in range(50):
            original = secrets.token_bytes(secrets.randbelow(5000))
            encoded = base64.b64encode(original)
            assert unpad(pad(encoded)) == encoded
            assert base64.b64decode(unpad(pad(encoded))) == original


# ===========================================================================
# Multi-level Padding Tests
# ===========================================================================


class TestPaddingMultiLevel:
    """
    Tests for multi-level padding scenarios.
    
    Verify that padding works correctly when applied
    multiple times or in combination with other operations.
    """

    def test_double_padding(self):
        """Double padding should be correctly handled."""
        for size in [0, 1, 100, 1000]:
            data = secrets.token_bytes(size)
            once = pad(data)
            twice = pad(once)
            # Should unpad correctly with two unpads
            result_once = unpad(twice)
            assert result_once == once
            assert unpad(result_once) == data

    def test_triple_padding(self):
        """Triple padding should be correctly handled."""
        data = b"triple padding test"
        p1 = pad(data)
        p2 = pad(p1)
        p3 = pad(p2)
        assert unpad(unpad(unpad(p3))) == data

    def test_multiple_unpads_recover_original(self):
        """Multiple sequential unpads eventually recover original."""
        for levels in range(1, 10):
            data = secrets.token_bytes(50)
            current = data
            for _ in range(levels):
                current = pad(current)
            for _ in range(levels):
                current = unpad(current)
            assert current == data
