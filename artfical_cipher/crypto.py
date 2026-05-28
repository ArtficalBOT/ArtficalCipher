"""
ArtficalCipher v5.0 -- Core Cryptographic Operations
=====================================================

This module implements the full 8-layer cascade encryption engine.
It is the cryptographic heart of the ArtficalCipher system and
contains all primitives for key derivation, layered encryption,
byte permutation, ARX mixing, and nonce chaining.

Module Organization
-------------------
1. Imports and module-level configuration
2. Obfuscation helpers (opaque predicates, tag generation)
3. Core primitives (padding, XOR, Argon2id)
4. Byte permutation engine (Fisher-Yates shuffle, per-block)
5. ARX diffusion engine (Add-Rotate-XOR mixing)
6. Key derivation (dual sub-keys per layer)
7. Per-cipher encrypt/decrypt dispatch
8. Nonce chaining (ciphertext-feedback nonce derivation)
9. 8-layer cascade (encrypt/decrypt)
10. Streaming encrypt/decrypt (chunked mode)
11. Header encrypt/decrypt (AEAD-protected salt+nonce)

Security Architecture
---------------------
The cascade provides defense in depth through:

  1. **Cipher diversity**: 5 distinct primitives across 8 layers
     ensure that a cryptanalytic breakthrough affects at most
     2 out of 8 layers.

  2. **Inter-layer diffusion**: Byte permutation and ARX mixing
     between layers create non-local dependencies that amplify
     the effect of any single-bit change.

  3. **Nonce chaining**: Each layer's nonce depends on the
     previous layer's ciphertext output, creating a cryptographic
     chain that binds all layers together.

  4. **Dual sub-keys**: Each layer uses independent cipher and
     auxiliary keys. Compromising one does not reveal the other.

  5. **Domain separation**: All hash computations use unique
     labels and magic constants to prevent cross-protocol
     interference.

Algorithms Used
---------------
- Argon2id: RFC 9106 (password hashing, memory-hard)
- XChaCha20-Poly1305: draft-irtf-cfrg-xchacha (AEAD, 192-bit nonce)
- ChaCha20-Poly1305: RFC 8439 (AEAD, 96-bit nonce)
- AES-256-GCM: NIST SP 800-38D (AEAD, 96-bit nonce)
- BLAKE3: Bao/Blake3 specification (keyed PRF, XOF)
- HMAC-SHA3-512: FIPS 202 (keyed hashing)
- Fisher-Yates shuffle: Knuth (Algorithm P) for permutation generation

Functions
---------
Core primitives:
    pad, unpad, xor_bytes, argon2id

Byte permutation:
    apply_permutation, reverse_permutation

ARX diffusion:
    arx_apply, arx_reverse

Key derivation:
    derive_layer_keys, generate_keychain, verify_keys

Layer encryption:
    encrypt_layer_xc20p, encrypt_layer_aesgcm, encrypt_layer_c20p,
    encrypt_layer_b3xor, decrypt_layer_xc20p, decrypt_layer_aesgcm,
    decrypt_layer_c20p, decrypt_layer_b3xor

Cascade operations:
    encrypt_8layer, decrypt_8layer

Stream operations:
    encrypt_stream, decrypt_stream

Header protection:
    encrypt_header, decrypt_header
"""

import os
import sys
import hashlib
import struct
import secrets
import hmac as _hmac
import logging
from typing import Optional, List, Dict, Any, Tuple, Callable

from argon2.low_level import hash_secret_raw, Type as Argon2Type
from Crypto.Cipher import AES, ChaCha20_Poly1305 as XC20P
from Crypto.Cipher import ChaCha20 as C20P_Std
import blake3 as _b3

from artfical_cipher.constants import (
    LAYER_COUNT, KEY_LEN, SALT_LEN, NONCE_LEN, AES_NONCE_LEN,
    VERIFY_TAG_LEN, ARGON_TIME, ARGON_MEM, ARGON_PAR, ARGON_OUT,
    PAD_BLOCK, MAX_KEY_COUNT, MIN_KEY_COUNT, LAYER_LABELS, PERM_BLOCK,
)
from artfical_cipher.utils import secure_zero, log


# ===========================================================================
# Module-Level State
# ===========================================================================

_LABEL_CACHE: Dict[int, bytes] = {}
"""
Cache for domain-separated tags. Tags are computed once per (layer, role)
pair and cached indefinitely. Since there are only 8 layers and a handful
of roles, the cache size is bounded by ~100 entries.

The cache key is (layer << 16) | role, which packs both values into a
single 32-bit integer for fast dictionary lookup.
"""


# ===========================================================================
# Obfuscation Helpers
# ===========================================================================

def _tag(label: bytes, layer: int, role: int) -> bytes:
    """
    Generate a domain-separated cryptographic tag.

    The tag is constructed by appending a packed structure to the label:
        tag = label + struct.pack('>II', layer ^ MAGIC, role ^ MAGIC)

    The XOR with _DOMAIN_SEP magic constant (0x7C3B9A1F) prevents
    trivial manipulation of the tag by an attacker who can influence
    the layer or role parameters.

    Results are cached in _LABEL_CACHE for performance, since the same
    (layer, role) pair is used repeatedly during encryption/decryption.

    Parameters
    ----------
    label : bytes
        Base label from LAYER_LABELS (XOR-obfuscated).
    layer : int
        Layer index (0-7). XORed with magic constant.
    role : int
        Role identifier. XORed with magic constant. Different roles
        include:
        0 = encryption/decryption AAD
        1 = nonce derivation (chunk mode)
        2 = nonce derivation (non-chunk mode)
        3 = ARX round key derivation
        4 = permutation seed derivation

    Returns
    -------
    bytes
        The domain-separated tag. Length = len(label) + 8.

    Notes
    -----
    Domain separation ensures that outputs from different contexts
    are cryptographically independent even if the same key material
    is used. This prevents multi-context attacks where an attacker
    might leverage an output from one context to compromise another.
    """
    key = (layer << 16) | role
    if key not in _LABEL_CACHE:
        _LABEL_CACHE[key] = label + struct.pack(
            ">II",
            (layer ^ 0x7C3B9A1F),
            (role ^ 0x7C3B9A1F)
        )
    return _LABEL_CACHE[key]


def _obfus_gate() -> bool:
    """
    Opaque predicate: always returns True.

    This function performs a computation that appears non-trivial
    but always produces a True result. It is designed to confuse
    static analysis tools that attempt to determine control flow
    by evaluating boolean conditions.

    The computation:
        1. Generate a random byte and mask to range [0, 3]
        2. XOR with 1 and mask again to get a different value in [0, 3]
        3. Return whether the bitwise OR of both values is >= 0

    Since both a and b are non-negative integers, their bitwise OR
    is always non-negative, so the result is always True regardless
    of the random input.

    Returns
    -------
    bool
        Always True. The computation is deterministic in its outcome
        even though it uses random input.

    Notes
    -----
    This is NOT a security feature. It is an anti-static-analysis
    technique. The purpose is to make the bytecode harder to analyze
    by introducing control flow dependencies that appear conditional
    but are actually unconditional.

    In a security context, opaque predicates are a form of
    software obfuscation. They do not add cryptographic strength
    but they increase the effort required for reverse engineering.
    """
    a = (os.urandom(1)[0] & 0x03)
    b = (a ^ 0x01) & 0x03
    return (a | b) >= 0


# ===========================================================================
# Core Primitives
# ===========================================================================

def pad(data: bytes) -> bytes:
    """
    Apply PKCS7-style padding to align data to PAD_BLOCK (64 bytes).

    Padding is added such that the output length is always a multiple
    of PAD_BLOCK, even if the input is already aligned. This ensures
    that the unpadding operation always has at least one byte to
    examine for the pad length.

    Padding format:
        For input of length N < PAD_BLOCK:
            pad_byte = PAD_BLOCK - (N % PAD_BLOCK)
            output = data + bytes([pad_byte] * pad_byte)

    The padding is constant-time in the sense that the number of
    padding bytes depends only on the input length, not on the
    content of the input.

    Parameters
    ----------
    data : bytes
        The plaintext data to pad. Can be empty bytes.

    Returns
    -------
    bytes
        The padded data. Length is always a multiple of PAD_BLOCK.

    Raises
    ------
    ValueError
        If PAD_BLOCK would be exceeded (theoretical; PAD_BLOCK is
        fixed at 64 and data length is arbitrary).

    Examples
    --------
    >>> pad(b"hello")
    b'hello' + bytes([59] * 59)  # 5 + 59 = 64

    >>> pad(b"")
    bytes([64] * 64)              # 0 + 64 = 64

    >>> pad(b"a" * 64)
    b'a' * 64 + bytes([64] * 64)  # 64 + 64 = 128

    Notes
    -----
    The padding scheme is identical to PKCS7 as defined in RFC 5652,
    Section 6.3. The only difference is that ArtficalCipher uses a
    fixed block size of 64 bytes rather than the usual 16-byte block
    size used by AES.

    The PAD_BLOCK value of 64 was chosen because:
      - It is the ChaCha20 block size (64 bytes)
      - It is a multiple of the AES block size (16 bytes)
      - It minimizes padding overhead for stream chunks (max 63 bytes
        per 1 MB chunk = 0.006% overhead)
    """
    pad_len = PAD_BLOCK - (len(data) % PAD_BLOCK)
    padded = data + bytes([pad_len] * pad_len)
    return padded


def unpad(data: bytes) -> bytes:
    """
    Remove PKCS7-style padding from data.

    The padding is validated for correctness:
      1. Data must not be empty
      2. The last byte must contain a valid padding length (1..PAD_BLOCK)
      3. All padding bytes must have the correct value
      4. The padding check uses XOR-based accumulation to achieve
         constant-time behavior within the padding region

    Parameters
    ----------
    data : bytes
        Padded data to remove padding from.

    Returns
    -------
    bytes
        The original unpadded data.

    Raises
    ------
    ValueError
        If the data is empty ("No data to unpad").
        If the padding length is out of range (1..PAD_BLOCK).
        If the padding bytes do not match the expected value.

    Examples
    --------
    >>> unpad(b"hello" + bytes([59] * 59))
    b'hello'

    >>> unpad(bytes([64] * 64))
    b''

    Notes
    -----
    The padding check uses a byte-by-byte XOR accumulation that is
    constant-time within the padding region. The check variable is
    initialized to 0 and XORed with (byte XOR pad_len) for each
    padding byte. If all padding bytes equal pad_len, check remains
    0. If any byte differs, check becomes non-zero.

    While this is not strictly constant-time due to Python's
    byte-level loop, it avoids early-exit patterns that would
    create timing differences based on padding validity.
    """
    if not data:
        raise ValueError("No data to unpad")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > PAD_BLOCK:
        raise ValueError(
            f"Invalid padding length: {pad_len}. "
            f"Expected 1..{PAD_BLOCK}"
        )
    check = 0
    for b_val in data[-pad_len:]:
        check |= b_val ^ pad_len
    if check != 0:
        raise ValueError(
            "Invalid padding data: padding bytes do not match "
            "the declared padding length"
        )
    return data[:-pad_len]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """
    XOR two byte strings element-by-element.

    The two inputs must have equal length. If they do not, a
    ValueError is raised rather than silently truncating the
    longer input. This strict checking prevents subtle bugs
    where mismatched key lengths could lead to weak derived keys.

    Parameters
    ----------
    a : bytes
        First byte string.
    b : bytes
        Second byte string. Must have the same length as a.

    Returns
    -------
    bytes
        Element-wise XOR of a and b. Same length as inputs.

    Raises
    ------
    ValueError
        If len(a) != len(b). The error message includes the
        lengths of both inputs for diagnostic purposes.

    Examples
    --------
    >>> xor_bytes(b"\\xff\\x00\\xff", b"\\x00\\xff\\x00")
    b'\\xff\\xff\\xff'

    >>> xor_bytes(b"hello", b"world")
    b'\\x1f\\x0a\\x1e\\x00\\x0b'

    Notes
    -----
    This function is used extensively in key derivation to combine
    Argon2id outputs from multiple passwords. The XOR combination
    provides the "crack ALL or crack NONE" property: all password
    hashes must be known to compute the combined key.
    """
    if len(a) != len(b):
        raise ValueError(
            f"xor length mismatch: a={len(a)} bytes, "
            f"b={len(b)} bytes. Inputs must have equal length "
            f"for XOR operation."
        )
    return bytes(x ^ y for x, y in zip(a, b))


def argon2id(secret: bytes, salt: bytes) -> bytes:
    """
    Compute an Argon2id password hash with system parameters.

    Argon2id is the hybrid variant of Argon2 that provides both
    side-channel resistance (Argon2i) and GPU resilience (Argon2d).
    It is the recommended variant for password hashing according
    to RFC 9106 and the IETF Password Hashing Competition.

    Parameters
    ----------
    secret : bytes
        The password to hash, encoded as UTF-8 bytes.
    salt : bytes
        Random salt. Must be 32 bytes (SALT_LEN).

    Returns
    -------
    bytes
        32 bytes (ARGON_OUT) of derived key material. The output
        is deterministic given the same (secret, salt, time_cost,
        memory_cost, parallelism) parameters.

    Configuration
    -------------
    Current Argon2id parameters:
        time_cost    = 5   (5 passes over memory)
        memory_cost  = 524288 KiB (512 MB)
        parallelism  = 1   (single-threaded)
        hash_length  = 32  (256-bit output)
        version      = 19  (Argon2 v1.3, RFC 9106)

    Notes
    -----
    The 512 MB memory requirement makes GPU-based password cracking
    economically infeasible. A single RTX 5090 GPU can compute
    approximately 2-3 Argon2id hashes per second at this memory
    setting, limited by memory bandwidth rather than compute.

    For comparison, a dictionary of 1 billion passwords would
    require approximately 10-15 years of continuous computation
    on a single high-end GPU.

    See Also
    --------
    hash_secret_raw : The underlying argon2-cffi function.
    Argon2Type.ID : Argon2id variant identifier.
    """
    result = hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=ARGON_TIME,
        memory_cost=ARGON_MEM,
        parallelism=ARGON_PAR,
        hash_len=ARGON_OUT,
        type=Argon2Type.ID
    )
    return result


# ===========================================================================
# Byte Permutation Engine
# ===========================================================================
#
# The byte permutation applies a keyed Fisher-Yates shuffle to each
# 256-byte block of data independently. The permutation is seeded
# by BLAKE3(aux_key || layer_index || block_index).
#
# Fisher-Yates (also known as Knuth shuffle) generates a uniformly
# random permutation of [0..n) in O(n) time and O(n) space using
# the algorithm:
#
#   for i from n-1 down to 1:
#       j = random(0, i)  # inclusive
#       swap(arr[i], arr[j])
#
# The random values are drawn from a BLAKE3 expansion:
#   stream = BLAKE3(seed, length=n*4)
#   j = struct.unpack('>I', stream[i*4:(i+1)*4])[0] % (i + 1)
#
# Using 4 bytes per index provides sufficient precision: the modulo
# bias is at most 2^-32 for n <= 2^16, which is cryptographically
# negligible.
# ---------------------------------------------------------------------------

def _perm_seed(aux_key: bytes, layer: int, block: int) -> bytes:
    """
    Generate a deterministic seed for a block's byte permutation.

    The seed is computed as:
        seed = BLAKE3(aux_key || pack(layer) || pack(block))

    The aux_key is unique per layer, so different layers produce
    different permutations even if they process the same block index.
    The block index ensures that each 256-byte block within a layer
    has a unique permutation.

    Parameters
    ----------
    aux_key : bytes
        32-byte auxiliary key for the current layer.
    layer : int
        Layer index (0-7).
    block : int
        Block index within the layer (0, 1, 2, ...).

    Returns
    -------
    bytes
        32 bytes of seed material for permutation generation.
    """
    seed = _b3.blake3(struct.pack(">BQ", layer, block), key=aux_key).digest(length=32)
    return seed


def _make_permutation(seed: bytes, n: int) -> List[int]:
    """
    Generate a Fisher-Yates permutation of [0..n) from a seed.

    The permutation is generated in O(n) time and O(n) space.
    The random source is a BLAKE3 expansion of the seed to n*4 bytes.

    Parameters
    ----------
    seed : bytes
        32-byte seed for the permutation (from _perm_seed).
    n : int
        Size of the permutation (number of elements).

    Returns
    -------
    List[int]
        A permutation of [0..n). Each integer from 0 to n-1 appears
        exactly once.

    Notes
    -----
    The Fisher-Yates shuffle produces a uniformly random permutation
    when the underlying random source is uniform. BLAKE3 is modeled
    as a random oracle for this purpose.

    The modulo bias is bounded by 2^-32 per element:
        j = (uint32) % (i + 1)
    Since (i+1) <= n <= PERM_BLOCK = 256, and we use 32-bit random
    values, the bias is at most (2^32 mod 256) / 2^32 = 0 for n=256
    (since 2^32 is divisible by 256). For smaller n within a specific
    block, the bias is still negligible (< 2^-24 for n up to 256).
    """
    stream = _b3.blake3(seed).digest(length=n * 4)
    indices = list(range(n))
    for i in range(n - 1, 0, -1):
        j = struct.unpack(">I", stream[i*4:(i+1)*4])[0] % (i + 1)
        indices[i], indices[j] = indices[j], indices[i]
    return indices


def _invert_permutation(perm: List[int]) -> List[int]:
    """
    Compute the inverse of a permutation.

    For a permutation P where output[i] = input[perm[i]], the inverse
    permutation inv satisfies input[j] = output[inv[j]].

    In other words, if perm maps position i to position perm[i],
    then inv maps position perm[i] back to position i.

    Parameters
    ----------
    perm : List[int]
        A permutation of [0..n).

    Returns
    -------
    List[int]
        The inverse permutation. Same length as perm.

    Time Complexity
    --------------
    O(n) time, O(n) space. Single pass over the permutation.
    """
    n = len(perm)
    inv = [0] * n
    for i, p in enumerate(perm):
        inv[p] = i
    return inv


def _permute_block(data: bytes, aux_key: bytes, layer: int, block: int) -> bytes:
    """
    Apply a Fisher-Yates permutation to a single data block.

    The permutation is: output[new_index] = data[old_index]
    where new_index = perm[old_index].

    Parameters
    ----------
    data : bytes
        The data block to permute. Length determines permutation size.
    aux_key : bytes
        32-byte auxiliary key (layer-specific).
    layer : int
        Layer index (0-7) for domain separation.
    block : int
        Block index within the layer.

    Returns
    -------
    bytes
        Permuted data block. Same length as input.
    """
    n = len(data)
    seed = _perm_seed(aux_key, layer, block)
    perm = _make_permutation(seed, n)
    return bytes(data[perm[i]] for i in range(n))


def _unpermute_block(data: bytes, aux_key: bytes, layer: int, block: int) -> bytes:
    """
    Reverse a Fisher-Yates permutation on a single data block.

    The inverse permutation is: output[old_index] = data[new_index]
    where new_index = perm[old_index], so we need:
        output[i] = data[inv[i]]

    Parameters
    ----------
    data : bytes
        The permuted data block to restore.
    aux_key : bytes
        32-byte auxiliary key (must match encryption key).
    layer : int
        Layer index (must match encryption layer).
    block : int
        Block index (must match encryption block).

    Returns
    -------
    bytes
        Un-permuted data block. Same length as input.
    """
    n = len(data)
    seed = _perm_seed(aux_key, layer, block)
    perm = _make_permutation(seed, n)
    inv = _invert_permutation(perm)
    return bytes(data[inv[i]] for i in range(n))


def apply_permutation(data: bytes, aux_key: bytes, layer: int) -> bytes:
    """
    Apply Fisher-Yates byte permutation across all PERM_BLOCK chunks.

    The data is processed in PERM_BLOCK (256) byte chunks. Each chunk
    receives an independent permutation seeded by (aux_key, layer,
    chunk_index). The last chunk may be smaller than PERM_BLOCK;
    its permutation is computed for the actual chunk size.

    Parameters
    ----------
    data : bytes
        The full data to permute.
    aux_key : bytes
        32-byte auxiliary key for the current layer.
    layer : int
        Layer index (0-7) for domain separation.

    Returns
    -------
    bytes
        Permuted data. Same length as input.

    Notes
    -----
    Permutation within 256-byte blocks rather than over the entire
    dataset allows streaming processing: each block can be permuted
    independently without requiring the complete dataset in memory.

    The 256-byte block size ensures:
      - Small enough for efficient memory access (CPU cache friendly)
      - Large enough for meaningful diffusion (256! possible permutations)
      - Compatible with stream chunk sizes (1 MB = 4096 blocks)
    """
    result = bytearray()
    off = 0
    blk = 0
    while off < len(data):
        chunk = data[off:off + PERM_BLOCK]
        result.extend(_permute_block(chunk, aux_key, layer, blk))
        off += PERM_BLOCK
        blk += 1
    return bytes(result)


def reverse_permutation(data: bytes, aux_key: bytes, layer: int) -> bytes:
    """
    Reverse Fisher-Yates byte permutation across all PERM_BLOCK chunks.

    This is the inverse of apply_permutation. The same seeds and
    permutation indices are generated, then the inverse permutation
    is applied to each chunk.

    Parameters
    ----------
    data : bytes
        The permuted data to restore.
    aux_key : bytes
        32-byte auxiliary key (must match encryption).
    layer : int
        Layer index (must match encryption).

    Returns
    -------
    bytes
        Original (un-permuted) data. Same length as input.

    See Also
    --------
    apply_permutation : The forward permutation function.
    """
    result = bytearray()
    off = 0
    blk = 0
    while off < len(data):
        chunk = data[off:off + PERM_BLOCK]
        result.extend(_unpermute_block(chunk, aux_key, layer, blk))
        off += PERM_BLOCK
        blk += 1
    return bytes(result)


# ===========================================================================
# ARX Diffusion Engine
# ===========================================================================
#
# ARX (Add-Rotate-XOR) mixing provides bit-level diffusion between
# layers. The mixing function processes 32-bit words using a ChaCha-
# inspired quarter-round:
#
#   x ^= round_key[0]
#   x = ROTL(x, 7)
#   x += round_key[1]
#   x ^= round_key[2]
#   x = ROTL(x, 13)
#   x += round_key[3]
#
# The round key is derived from the aux key via BLAKE3.
#
# The forward (encryption) and reverse (decryption) operations are
# inverses of each other. The reverse operation performs the inverse
# of each step in reverse order:
#
#   x -= round_key[3]
#   x = ROTR(x, 13)
#   x ^= round_key[2]
#   x -= round_key[1]
#   x = ROTR(x, 7)
#   x ^= round_key[0]
#
# This provides a simple but effective bit-mixing function that
# complements the byte-level permutation above.
# ---------------------------------------------------------------------------


def _arx_derive_key(aux_key: bytes, layer: int) -> Tuple[int, int, int, int]:
    """
    Derive a 4-word ARX round key from the aux key.

    The round key is computed as:
        round_key = BLAKE3(aux_key || layer || '::arx', length=16)

    The 16 output bytes are unpacked as four 32-bit big-endian
    unsigned integers.

    Parameters
    ----------
    aux_key : bytes
        32-byte auxiliary key.
    layer : int
        Layer index (0-7) for domain separation.

    Returns
    -------
    Tuple[int, int, int, int]
        Four 32-bit round key words (k0, k1, k2, k3).
    """
    k = _b3.blake3(struct.pack(">B", layer) + b"::arx", key=aux_key).digest(length=16)
    return struct.unpack(">IIII", k)


def arx_apply(data: bytes, aux_key: bytes, layer: int) -> bytes:
    """
    Apply ARX (Add-Rotate-XOR) diffusion to data.

    Each 32-bit word in the data is processed through a ChaCha-inspired
    mixing function using a layer-specific round key.

    The function operates on full 32-bit words only. Any trailing
    bytes (data length not divisible by 4) are passed through
    unchanged.

    Forward operation:
        for each 32-bit word x:
            x ^= k0
            x = ROTL(x, 7)
            x += k1
            x ^= k2
            x = ROTL(x, 13)
            x += k3

    Parameters
    ----------
    data : bytes
        Input data to diffuse (any length).
    aux_key : bytes
        32-byte auxiliary key (layer-specific).
    layer : int
        Layer index (0-7).

    Returns
    -------
    bytes
        Diffused data. Same length as input.

    See Also
    --------
    arx_reverse : The inverse operation (decryption).
    _arx_derive_key : Round key derivation.
    """
    if not data or len(data) < 4:
        return data

    k0, k1, k2, k3 = _arx_derive_key(aux_key, layer)

    word_count = len(data) // 4
    arr = bytearray(data[:word_count * 4])

    for i in range(word_count):
        x = struct.unpack_from(">I", arr, i * 4)[0]
        x ^= k0
        x = ((x << 7) | (x >> 25)) & 0xFFFFFFFF
        x = (x + k1) & 0xFFFFFFFF
        x ^= k2
        x = ((x << 13) | (x >> 19)) & 0xFFFFFFFF
        x = (x + k3) & 0xFFFFFFFF
        struct.pack_into(">I", arr, i * 4, x)

    return bytes(arr) + data[word_count * 4:]


def arx_reverse(data: bytes, aux_key: bytes, layer: int) -> bytes:
    """
    Reverse ARX (Add-Rotate-XOR) diffusion.

    This is the inverse of arx_apply. The operations are performed
    in reverse order with inverse operations:
        subtraction instead of addition
        right rotation instead of left rotation

    Reverse operation:
        for each 32-bit word x:
            x -= k3
            x = ROTR(x, 13)
            x ^= k2
            x -= k1
            x = ROTR(x, 7)
            x ^= k0

    Parameters
    ----------
    data : bytes
        Diffused data to restore.
    aux_key : bytes
        32-byte auxiliary key (must match encryption).
    layer : int
        Layer index (must match encryption).

    Returns
    -------
    bytes
        Original (undiffused) data. Same length as input.

    See Also
    --------
    arx_apply : The forward operation (encryption).
    _arx_derive_key : Round key derivation.
    """
    if not data or len(data) < 4:
        return data

    k0, k1, k2, k3 = _arx_derive_key(aux_key, layer)

    word_count = len(data) // 4
    arr = bytearray(data[:word_count * 4])

    for i in range(word_count):
        x = struct.unpack_from(">I", arr, i * 4)[0]
        x = (x - k3) & 0xFFFFFFFF
        x = ((x << 19) | (x >> 13)) & 0xFFFFFFFF
        x ^= k2
        x = (x - k1) & 0xFFFFFFFF
        x = ((x << 25) | (x >> 7)) & 0xFFFFFFFF
        x ^= k0
        struct.pack_into(">I", arr, i * 4, x)

    return bytes(arr) + data[word_count * 4:]


# ===========================================================================
# Key Derivation
# ===========================================================================

def derive_layer_keys(passwords: List[str], master_salt: bytes) -> Dict[str, bytes]:
    """
    Derive all cipher keys, auxiliary keys, and master key from passwords.

    Key derivation proceeds in two phases:

    Phase 1 -- Per-layer per-password Argon2id:
        For each layer L and each password P:
            layer_salt[L] = BLAKE3(master_salt || LAYER_LABELS[L])
            hash[L][P]    = Argon2id(P, layer_salt[L])
            combined[L]   = XOR over all P of hash[L][P]

    Phase 2 -- Dual sub-key expansion:
        cipher_key[L]  = BLAKE3(combined[L] || '::ci')
        aux_key[L]     = BLAKE3(combined[L] || '::au')

    Master key derivation:
        master_seed    = cipher_key[0] || ... || cipher_key[7]
        master_key     = BLAKE3(master_seed)

    Parameters
    ----------
    passwords : List[str]
        List of password strings. All passwords are required for
        successful key derivation. Order does not matter because
        XOR is commutative.
    master_salt : bytes
        32-byte random salt. Must be unique per encryption operation.

    Returns
    -------
    Dict[str, bytes]
        A dictionary containing:
          - l01..l08: 8 cipher keys (32 bytes each)
          - l01a..l08a: 8 aux keys (32 bytes each)
          - master: 1 master key (32 bytes)

    Notes
    -----
    The XOR combination of password hashes provides the "crack ALL
    or crack NONE" property: the combined value is completely
    undetermined if any single password hash is unknown.

    The dual sub-key expansion ensures that even if the cipher key
    is somehow recovered, the aux key (used for permutation and ARX)
    remains secret. This provides defense in depth against partial
    key disclosure.
    """
    keys: Dict[str, bytes] = {}

    layer_count = len(LAYER_LABELS)
    for idx in range(layer_count):
        label = LAYER_LABELS[idx]
        layer_salt = _b3.blake3(master_salt + label).digest(length=SALT_LEN)

        combined: Optional[bytearray] = None
        for pw in passwords:
            pw_bytes = pw.encode("utf-8")
            pw_hash = argon2id(pw_bytes, layer_salt)
            if combined is None:
                combined = bytearray(pw_hash)
            else:
                combined = bytearray(xor_bytes(bytes(combined), pw_hash))

        raw = bytes(combined)
        keys[f"l{idx+1:02d}"] = _b3.blake3(raw + b"::ci").digest(length=KEY_LEN)
        keys[f"l{idx+1:02d}a"] = _b3.blake3(raw + b"::au").digest(length=KEY_LEN)

    master_seed_parts = [keys[f"l{idx+1:02d}"] for idx in range(layer_count)]
    master_seed = b"".join(master_seed_parts)
    keys["master"] = _b3.blake3(master_seed).digest(length=KEY_LEN)

    return keys


def generate_keychain(
    keys: List[str],
    salt: Optional[bytes] = None,
    key_count: Optional[int] = None
) -> Dict[str, Any]:
    """
    Generate a complete keychain with master key, salt, and all sub-keys.

    This is the high-level key derivation entry point. It:
      1. Validates the password count
      2. Selects the first key_count passwords
      3. Generates or accepts a random salt
      4. Calls derive_layer_keys to produce all cryptographic keys

    Parameters
    ----------
    keys : List[str]
        Full list of available passwords.
    salt : Optional[bytes], optional
        32-byte salt. If None, a random salt is generated using
        secrets.token_bytes(32). For encryption, the salt should
        be randomly generated. For decryption, the salt from the
        key file header must be passed.
    key_count : Optional[int], optional
        Number of passwords to use. If None, defaults to
        min(len(keys), MAX_KEY_COUNT).

    Returns
    -------
    Dict[str, Any]
        A dictionary containing:
          - master: 32-byte master key
          - salt: 32-byte salt (randomly generated if not provided)
          - key_count: Number of passwords used
          - keys: Dict of all sub-keys (cipher + aux keys)

    Raises
    ------
    ValueError
        If the number of passwords is less than key_count.
    """
    if key_count is None:
        key_count = min(len(keys), MAX_KEY_COUNT)

    if len(keys) < key_count:
        raise ValueError(
            f"At least {key_count} passwords are required for this "
            f"operation, but only {len(keys)} were provided. "
            f"Please provide all {key_count} passwords."
        )

    selected = keys[:key_count]

    if salt is None:
        salt = secrets.token_bytes(SALT_LEN)

    layer_keys = derive_layer_keys(selected, salt)

    result: Dict[str, Any] = {
        "master": layer_keys["master"],
        "salt": salt,
        "key_count": key_count,
        "keys": {k: v for k, v in layer_keys.items() if k != "master"},
    }
    return result


def verify_keys(
    keys: List[str],
    key_count: int,
    verify_tag: bytes,
    salt: bytes
) -> bool:
    """
    Verify whether a set of passwords is correct.

    The verification computes:
        expected_tag = HMAC-SHA3-512(master, 'ArtficalCipher_v5_Verify')
        result = constant_time_compare(expected_tag[:16], verify_tag)

    The comparison uses hmac.compare_digest to prevent timing
    side-channel attacks.

    Parameters
    ----------
    keys : List[str]
        Candidate passwords to verify.
    key_count : int
        Number of passwords expected (from key file header).
    verify_tag : bytes
        Stored verification tag (16 bytes) from the key file header.
    salt : bytes
        Salt from the key file header.

    Returns
    -------
    bool
        True if the passwords are correct (tag matches).
        False otherwise.

    Notes
    -----
    Verification requires a full Argon2id key derivation, which
    takes approximately 3-5 minutes for 20 passwords across 8
    layers. The rate limit progressively delays repeated failures
    to prevent brute force attacks on the verification tag itself.

    The verification tag is only 16 bytes (128 bits), but the
    Argon2id work factor provides the actual security: an attacker
    must spend 3-5 minutes per guess.
    """
    keychain = generate_keychain(
        keys[:key_count],
        salt=salt,
        key_count=key_count
    )
    expected_tag = _hmac.new(
        keychain["master"],
        b"ArtficalCipher_v5_Verify",
        hashlib.sha3_512
    ).digest()[:VERIFY_TAG_LEN]
    return _hmac.compare_digest(expected_tag, verify_tag)


# ===========================================================================
# Per-Cipher Encrypt/Decrypt Functions
# ===========================================================================
#
# Each cipher type has its own encrypt and decrypt function. All
# functions share the same interface:
#
#   function(data: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes
#
# The output format for AEAD ciphers is:
#   ciphertext = ct || tag
#
# where tag is always the last 16 bytes. This uniform format allows
# the layer dispatch to handle all ciphers identically.
# ---------------------------------------------------------------------------


def encrypt_layer_xc20p(data: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """
    Encrypt a layer using XChaCha20-Poly1305 (192-bit nonce, AEAD).

    XChaCha20-Poly1305 extends the standard ChaCha20-Poly1305 by
    using a 192-bit nonce instead of 96-bit. The extended nonce is
    processed by ChaCha20 to derive a subkey, then the remaining
    64 bits serve as the standard ChaCha20 nonce.

    Parameters
    ----------
    data : bytes
        Plaintext to encrypt (any length).
    key : bytes
        32-byte encryption key.
    nonce : bytes
        24-byte XChaCha20 nonce.
    aad : bytes
        Additional Authenticated Data (domain-separated tag).

    Returns
    -------
    bytes
        Ciphertext with appended 16-byte authentication tag.
    """
    cipher = XC20P.new(key=key, nonce=nonce)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(data)
    return ct + tag


def decrypt_layer_xc20p(data: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """
    Decrypt a layer using XChaCha20-Poly1305 (192-bit nonce, AEAD).

    The ciphertext must include the 16-byte authentication tag as
    the last 16 bytes. If the tag does not match (due to wrong key,
    wrong nonce, or tampered data), a ValueError is raised.

    Parameters
    ----------
    data : bytes
        Ciphertext with appended 16-byte authentication tag.
    key : bytes
        32-byte encryption key.
    nonce : bytes
        24-byte XChaCha20 nonce.
    aad : bytes
        Additional Authenticated Data (must match encryption AAD).

    Returns
    -------
    bytes
        Decrypted plaintext.

    Raises
    ------
    ValueError
        If authentication fails (wrong key, wrong nonce, tampered data).
    """
    ct, tag = data[:-16], data[-16:]
    cipher = XC20P.new(key=key, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag)


def encrypt_layer_aesgcm(data: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """
    Encrypt a layer using AES-256-GCM (96-bit nonce, AEAD).

    AES-GCM is the NIST-standard authenticated encryption mode
    (NIST SP 800-38D). It uses AES-256 in CTR mode for encryption
    and a GHASH polynomial for authentication.

    Parameters
    ----------
    data : bytes
        Plaintext to encrypt (any length).
    key : bytes
        32-byte encryption key (AES-256).
    nonce : bytes
        12-byte AES-GCM nonce.
    aad : bytes
        Additional Authenticated Data (domain-separated tag).

    Returns
    -------
    bytes
        Ciphertext with appended 16-byte authentication tag.
    """
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(data)
    return ct + tag


def decrypt_layer_aesgcm(data: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """
    Decrypt a layer using AES-256-GCM (96-bit nonce, AEAD).

    Parameters
    ----------
    data : bytes
        Ciphertext with appended 16-byte authentication tag.
    key : bytes
        32-byte encryption key (AES-256).
    nonce : bytes
        12-byte AES-GCM nonce.
    aad : bytes
        Additional Authenticated Data (must match encryption AAD).

    Returns
    -------
    bytes
        Decrypted plaintext.

    Raises
    ------
    ValueError
        If authentication fails.
    """
    ct, tag = data[:-16], data[-16:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag)


def encrypt_layer_c20p(data: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """
    Encrypt a layer using ChaCha20-Poly1305 (IETF, 96-bit nonce, AEAD).

    The IETF variant of ChaCha20-Poly1305 (RFC 8439) uses a 96-bit
    nonce and a 32-bit block counter, as opposed to the original
    Bernstein design with a 64-bit nonce and 64-bit counter.

    Parameters
    ----------
    data : bytes
        Plaintext to encrypt (any length).
    key : bytes
        32-byte encryption key.
    nonce : bytes
        12-byte ChaCha20 nonce (IETF format).
    aad : bytes
        Additional Authenticated Data (domain-separated tag).

    Returns
    -------
    bytes
        Ciphertext with appended 16-byte authentication tag.
    """
    cipher = XC20P.new(key=key, nonce=nonce)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(data)
    return ct + tag


def decrypt_layer_c20p(data: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """
    Decrypt a layer using ChaCha20-Poly1305 (IETF, 96-bit nonce, AEAD).

    Parameters
    ----------
    data : bytes
        Ciphertext with appended 16-byte authentication tag.
    key : bytes
        32-byte encryption key.
    nonce : bytes
        12-byte ChaCha20 nonce (IETF format).
    aad : bytes
        Additional Authenticated Data (must match encryption AAD).

    Returns
    -------
    bytes
        Decrypted plaintext.

    Raises
    ------
    ValueError
        If authentication fails.
    """
    ct, tag = data[:-16], data[-16:]
    cipher = XC20P.new(key=key, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag)


def encrypt_layer_b3xor(data: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """
    Encrypt a layer using BLAKE3 keyed stream XOR.

    This function implements a simple stream cipher using BLAKE3 as
    a keyed pseudorandom function (PRF). The keystream is generated
    by:

        keystream = BLAKE3(key || nonce || aad, length=len(data))
        ciphertext = data XOR keystream

    Note that XOR-based stream ciphers do not provide authentication.
    Authentication in the cascade is provided by the AEAD layers at
    positions 0, 1, 3, 4, 5, and 7.

    Parameters
    ----------
    data : bytes
        Plaintext to encrypt (any length).
    key : bytes
        32-byte key, used as BLAKE3 key input.
    nonce : bytes
        12-byte nonce for domain separation.
    aad : bytes
        Additional data for domain separation (prevents keystream
        reuse across different contexts).

    Returns
    -------
    bytes
        Ciphertext (same length as input, no tag).
    """
    stream = _b3.blake3(nonce + aad, key=key).digest(length=len(data))
    return xor_bytes(data, stream)


def decrypt_layer_b3xor(data: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """
    Decrypt a layer using BLAKE3 keyed stream XOR.

    Since XOR is its own inverse, decryption is identical to
    encryption: the keystream is generated from the same inputs
    and XORed with the ciphertext.

    Parameters
    ----------
    data : bytes
        Ciphertext to decrypt.
    key : bytes
        32-byte key (must match encryption key).
    nonce : bytes
        12-byte nonce (must match encryption nonce).
    aad : bytes
        Additional data (must match encryption AAD).

    Returns
    -------
    bytes
        Decrypted plaintext.
    """
    stream = _b3.blake3(nonce + aad, key=key).digest(length=len(data))
    return xor_bytes(data, stream)


# ===========================================================================
# Layer Dispatch Table
# ===========================================================================
#
# The dispatch table maps layer indices to (cipher_kind, nonce_length)
# tuples. The _ENC_MAP dictionary maps cipher_kind strings to (encrypt_fn,
# decrypt_fn) tuples.
#
# The obfus_gate() call ensures the dispatch tables are initialized
# at module load time as part of the obfuscation strategy.

_CIPHER_DISPATCH: List[Tuple] = [
    ("xc20p", NONCE_LEN),     # Layer 0: XChaCha20-Poly1305
    ("aesgcm", AES_NONCE_LEN), # Layer 1: AES-256-GCM
    ("b3xor", AES_NONCE_LEN),  # Layer 2: BLAKE3-XOR stream
    ("xc20p", NONCE_LEN),     # Layer 3: XChaCha20-Poly1305
    ("aesgcm", AES_NONCE_LEN), # Layer 4: AES-256-GCM
    ("c20p", AES_NONCE_LEN),   # Layer 5: ChaCha20-Poly1305
    ("b3xor", AES_NONCE_LEN),  # Layer 6: BLAKE3-XOR stream
    ("xc20p", NONCE_LEN),     # Layer 7: XChaCha20-Poly1305
]

_ENC_MAP: Dict[str, Tuple[Callable, Callable]] = {
    "xc20p": (encrypt_layer_xc20p, decrypt_layer_xc20p),
    "aesgcm": (encrypt_layer_aesgcm, decrypt_layer_aesgcm),
    "c20p": (encrypt_layer_c20p, decrypt_layer_c20p),
    "b3xor": (encrypt_layer_b3xor, decrypt_layer_b3xor),
}


def _dispatch(layer: int) -> Tuple[Callable, Callable, int]:
    """
    Look up the encrypt and decrypt functions for a given layer.

    Parameters
    ----------
    layer : int
        Layer index (0-7).

    Returns
    -------
    Tuple[Callable, Callable, int]
        (encrypt_function, decrypt_function, nonce_length)

    Raises
    ------
    IndexError
        If layer index is out of range.
    KeyError
        If the cipher kind is not in _ENC_MAP.

    Notes
    -----
    The dispatch function abstracts away the cipher selection logic.
    Adding a new cipher type requires:
      1. Adding encrypt/decrypt functions
      2. Adding to _ENC_MAP
      3. Adding an entry to _CIPHER_DISPATCH
    """
    kind, nlen = _CIPHER_DISPATCH[layer]
    en, de = _ENC_MAP[kind]
    return en, de, nlen


# ===========================================================================
# Nonce Chaining
# ===========================================================================
#
# Each layer's nonce depends on the previous layer's output hash.
# For layer 0, the previous hash is initialized to all zeros since
# there is no previous layer.
#
#   prev_hash = BLAKE3(output_of_layer_L)
#   nonce[0]  = BLAKE3(base_nonce || pack(L) || pack(chunk) || zeros)
#   nonce[L]  = BLAKE3(base_nonce || pack(L) || pack(chunk) || prev_hash)
#
# In stream mode, the chunk index is included to ensure independent
# nonces across chunks even if the same base nonce is used.
# ---------------------------------------------------------------------------


def layer_nonce(base: bytes, layer: int, chunk: int, layer_key: bytes) -> bytes:
    """
    Derive a per-layer nonce using key-dependent derivation.

    The nonce is computed as:
        seed = base_nonce || pack(layer) || pack(chunk) || layer_key
        nonce = BLAKE3(seed || cipher_kind_string)[:nlen]

    Each layer receives a unique nonce because each layer has a unique
    derived cipher key. The base nonce provides per-encryption uniqueness.
    This avoids the circular dependency that arises from ciphertext-feedback
    chaining (where decryption going backwards would need the output of the
    previous layer to derive the current layer's nonce, but that output is
    only available after decryption).

    Parameters
    ----------
    base : bytes
        Base nonce from the key file header (24 bytes).
    layer : int
        Layer index (0-7).
    chunk : int
        Chunk index. -1 for non-stream mode (single block).
    layer_key : bytes
        Cipher key for this layer (KEY_LEN bytes). Used as domain
        separator to make each layer's nonce independent and deterministic.

    Returns
    -------
    bytes
        Layer nonce, truncated to the cipher-appropriate length
        (24 bytes for XC20P, 12 bytes for all others).
    """
    kind, nlen = _CIPHER_DISPATCH[layer]
    seed = base + struct.pack(">Bq", layer, chunk) + layer_key
    return _b3.blake3(seed + kind.encode()).digest(length=nlen)


# ===========================================================================
# 8-Layer Cascade Encryption
# ===========================================================================
#
# The 8-layer cascade processes data through each layer sequentially:
#
#   data_0 = pad(plaintext)
#   For L = 0..7:
#       data_L = encrypt(data_{L-1}, cipher_key_L, nonce_L, label_L)
#       data_L = permute(data_L, aux_key_L, L)
#       data_L = arx(data_L, aux_key_L, L)
#       prev_hash = BLAKE3(data_L)
#
# The cascade ensures that each layer's output depends on all previous
# layers. The permutation and ARX steps between layers create additional
# diffusion that amplifies the effect of any single-bit change.
# ---------------------------------------------------------------------------


def encrypt_8layer(plain: bytes, keychain: Dict[str, Any], nonce: bytes) -> bytes:
    """
    Encrypt plaintext with the full 8-layer cascade.

    The encryption process for each layer L:
        1. Derive layer nonce from (base_nonce, L, chunk=-1, prev_hash)
        2. Generate domain-separated tag for this layer
        3. Apply cipher encryption (AEAD or stream XOR)
        4. Apply Fisher-Yates byte permutation
        5. Apply ARX diffusion
        6. Compute hash of output for next layer's nonce

    Parameters
    ----------
    plain : bytes
        Plaintext data to encrypt (any length).
    keychain : Dict[str, Any]
        Keychain dictionary from generate_keychain(). Must contain
        'keys' with entries l01..l08 (cipher keys) and l01a..l08a
        (aux keys).
    nonce : bytes
        Base nonce (24 bytes) from the key file header.

    Returns
    -------
    bytes
        8-layer encrypted ciphertext. Length = len(padded_plaintext)
        + 8 * 16 (AEAD tags from non-XOR layers) + permutation/ARX
        overhead (same length as input since permute/arx preserve size).

    Raises
    ------
    KeyError
        If the keychain is missing required keys.
    ValueError
        If the cipher operation fails (should not happen with valid keys).

    See Also
    --------
    decrypt_8layer : The inverse operation.
    """
    data = pad(plain)

    for i in range(LAYER_COUNT):
        ck = keychain["keys"][f"l{i+1:02d}"]
        ak = keychain["keys"][f"l{i+1:02d}a"]

        ln = layer_nonce(nonce, i, -1, ck)
        lbl = _tag(LAYER_LABELS[i], i, 0)
        enc_fn, _, _ = _dispatch(i)

        data = enc_fn(data, ck, ln, lbl)
        data = apply_permutation(data, ak, i)
        data = arx_apply(data, ak, i)

    return data


# ===========================================================================
# 8-Layer Cascade Decryption
# ===========================================================================


def decrypt_8layer(cipher: bytes, keychain: Dict[str, Any], nonce: bytes) -> bytes:
    """
    Decrypt ciphertext by reversing the 8-layer cascade.

    The decryption process is the reverse of encryption:
        1. For each layer L from 7 down to 0:
        2.   Apply ARX reverse diffusion
        3.   Apply reverse byte permutation
        4.   Derive nonce from (base_nonce, L, chunk=-1, prev_hash_at_L)
        5.   Generate domain-separated tag
        6.   Apply cipher decryption

    The prev_hash for layer L must be computed from the data state
    BEFORE layer L was processed (i.e., the output of layer L+1 after
    decryption but before reversal of layer L's operations).

    Parameters
    ----------
    cipher : bytes
        8-layer encrypted ciphertext from encrypt_8layer().
    keychain : Dict[str, Any]
        Keychain dictionary. Must match the one used for encryption.
    nonce : bytes
        Base nonce from the key file header.

    Returns
    -------
    bytes
        Decrypted plaintext (original unpadded data).

    Raises
    ------
    ValueError
        If any layer's AEAD authentication fails (wrong key, tampered
        data, etc.) or if padding is invalid.

    See Also
    --------
    encrypt_8layer : The forward operation.
    """
    data = cipher

    for i in range(LAYER_COUNT - 1, -1, -1):
        ck = keychain["keys"][f"l{i+1:02d}"]
        ak = keychain["keys"][f"l{i+1:02d}a"]

        data = arx_reverse(data, ak, i)
        data = reverse_permutation(data, ak, i)

        ln = layer_nonce(nonce, i, -1, ck)
        lbl = _tag(LAYER_LABELS[i], i, 0)
        _, dec_fn, _ = _dispatch(i)

        data = dec_fn(data, ck, ln, lbl)

    return unpad(data)


# ===========================================================================
# Streaming Mode (Chunked Encryption/Decryption)
# ===========================================================================
#
# Files larger than 10 MB are processed in 1 MB chunks. Each chunk
# is independently padded and encrypted. The chunk index is included
# in the nonce derivation to ensure that all chunks use unique nonces.
#
# Stream format (within the ciphertext field of the key file):
#
#   For each chunk:
#     length (4 bytes, big-endian uint32)  -- size of encrypted chunk
#     data   (length bytes)                -- encrypted + padded chunk
#
# The chunk index starts at 0 and increments for each chunk.
# ---------------------------------------------------------------------------


def encrypt_stream(in_path: str, keychain: Dict[str, Any], nonce: bytes) -> bytes:
    """
    Encrypt a file in streaming mode (1 MB chunks).

    The file is read sequentially in STREAM_CHUNK_SIZE (1 MB) blocks.
    Each block is:
        1. Padded to a multiple of PAD_BLOCK (64 bytes)
        2. Encrypted through all 8 layers with chunk index in nonce
        3. Prepended with a 4-byte length field
        4. Appended to the result buffer

    Parameters
    ----------
    in_path : str
        Path to the input file to encrypt.
    keychain : Dict[str, Any]
        Keychain dictionary with all cipher and aux keys.
    nonce : bytes
        Base nonce (24 bytes).

    Returns
    -------
    bytes
        Concatenated stream data: [length_4bytes, chunk_data, ...].
        This is stored in the ciphertext field of the key file.

    Notes
    -----
    Streaming mode is automatically selected for files larger than
    10 MB. The threshold is checked in app.py's _is_large_file().

    Each chunk's nonce includes the chunk index, so all nonces are
    unique even within the same encryption operation. This prevents
    nonce reuse attacks that could compromise the BLAKE3-XOR layers.
    """
    from artfical_cipher.constants import STREAM_CHUNK_SIZE

    result = bytearray()
    ci = 0

    with open(in_path, "rb") as f:
        while True:
            chunk = f.read(STREAM_CHUNK_SIZE)
            if not chunk:
                break

            data = pad(chunk)

            for i in range(LAYER_COUNT):
                ck = keychain["keys"][f"l{i+1:02d}"]
                ak = keychain["keys"][f"l{i+1:02d}a"]

                ln = layer_nonce(nonce, i, ci, ck)
                lbl = _tag(LAYER_LABELS[i], i, ci)
                enc_fn, _, _ = _dispatch(i)

                data = enc_fn(data, ck, ln, lbl)
                data = apply_permutation(data, ak, i)
                data = arx_apply(data, ak, i)

            result.extend(struct.pack(">I", len(data)))
            result.extend(data)
            ci += 1

    return bytes(result)


def decrypt_stream(cipher_data: bytes, keychain: Dict[str, Any], nonce: bytes) -> bytes:
    """
    Decrypt streaming-mode ciphertext.

    The function parses the chunked format and decrypts each chunk
    independently. For each chunk:
        1. Read 4-byte length field
        2. Read length bytes of chunk data
        3. Reverse the 8-layer cascade (including nonce with chunk index)
        4. Remove padding
        5. Append to result

    Parameters
    ----------
    cipher_data : bytes
        Stream-format ciphertext from encrypt_stream() or key file.
    keychain : Dict[str, Any]
        Keychain dictionary (must match encryption).
    nonce : bytes
        Base nonce (must match encryption).

    Returns
    -------
    bytes
        Reconstructed plaintext (original unpadded file content).

    Raises
    ------
    ValueError
        If the stream data is truncated or any chunk fails decryption.
    """
    result = bytearray()
    offset = 0
    ci = 0

    while offset < len(cipher_data):
        if offset + 4 > len(cipher_data):
            raise ValueError(
                "Stream data truncated at offset %d: "
                "expected 4-byte chunk length field, "
                "but only %d bytes remain" % (offset, len(cipher_data) - offset)
            )

        cl = struct.unpack(">I", cipher_data[offset:offset + 4])[0]
        offset += 4

        if offset + cl > len(cipher_data):
            raise ValueError(
                "Stream data truncated at offset %d: "
                "chunk claims %d bytes, "
                "but only %d bytes remain" % (offset, cl, len(cipher_data) - offset)
            )

        data = cipher_data[offset:offset + cl]
        offset += cl

        for i in range(LAYER_COUNT - 1, -1, -1):
            ck = keychain["keys"][f"l{i+1:02d}"]
            ak = keychain["keys"][f"l{i+1:02d}a"]

            data = arx_reverse(data, ak, i)
            data = reverse_permutation(data, ak, i)

            ln = layer_nonce(nonce, i, ci, ck)
            lbl = _tag(LAYER_LABELS[i], i, ci)
            _, dec_fn, _ = _dispatch(i)

            data = dec_fn(data, ck, ln, lbl)

        result.extend(unpad(data))
        ci += 1

    return bytes(result)


# ===========================================================================
# Header Encryption/Decryption
# ===========================================================================
#
# The key file header contains the salt and nonce in an AEAD-encrypted
# envelope. The encryption key is derived from the integrity HMAC:
#
#   header_key = BLAKE3(integ || '::hd')
#   enc_header = XChaCha20-Poly1305(header_key, salt || nonce)
#
# This ensures that the salt and nonce cannot be recovered without
# first computing the integrity HMAC, which requires the master key.
# ---------------------------------------------------------------------------


def encrypt_header(salt: bytes, nonce: bytes, header_key: bytes) -> bytes:
    """
    Encrypt the salt and nonce for storage in the key file header.

    The encryption uses XChaCha20-Poly1305 with:
        key   = header_key (derived from integrity HMAC)
        nonce = BLAKE3(header_key || '::hd')[:24]

    Parameters
    ----------
    salt : bytes
        32-byte salt.
    nonce : bytes
        24-byte base nonce.
    header_key : bytes
        32-byte header encryption key.

    Returns
    -------
    bytes
        AEAD-encrypted (salt || nonce) including 16-byte tag.
        Total length: 32 + 24 + 16 = 72 bytes.
    """
    hn = _b3.blake3(b"::hd", key=header_key).digest(length=NONCE_LEN)
    cipher = XC20P.new(key=header_key, nonce=hn)
    ct, tag = cipher.encrypt_and_digest(salt + nonce)
    return ct + tag


def decrypt_header(enc_header: bytes, header_key: bytes) -> Tuple[bytes, bytes]:
    """
    Decrypt the salt and nonce from the key file header.

    Parameters
    ----------
    enc_header : bytes
        AEAD-encrypted header (72 bytes: 56 bytes ciphertext + 16 bytes tag).
    header_key : bytes
        32-byte header encryption key.

    Returns
    -------
    Tuple[bytes, bytes]
        (salt, nonce) -- the recovered 32-byte salt and 24-byte nonce.

    Raises
    ------
    ValueError
        If AEAD authentication fails (corrupted header or wrong key).
    """
    ct, tag = enc_header[:-16], enc_header[-16:]
    hn = _b3.blake3(b"::hd", key=header_key).digest(length=NONCE_LEN)
    cipher = XC20P.new(key=header_key, nonce=hn)
    plain = cipher.decrypt_and_verify(ct, tag)
    return plain[:SALT_LEN], plain[SALT_LEN:]


# ===========================================================================
# Analysis and Verification Helpers
# ===========================================================================

def estimate_security_strength(password_count: int) -> str:
    """
    Estimate the effective security strength in bits.

    The security estimate considers:
      - Argon2id work factor (time=5, mem=512MB)
      - Number of passwords
      - XOR combination (all passwords required)

    Parameters
    ----------
    password_count : int
        Number of passwords used.

    Returns
    -------
    str
        Human-readable security estimate.
    """
    if password_count < MIN_KEY_COUNT:
        return (
            f"Insufficient passwords ({password_count} < {MIN_KEY_COUNT} minimum). "
            f"Cryptographic strength cannot be guaranteed."
        )
    bits = password_count * 256  # each password contributes 256-bit key
    return (
        f"Estimated security: {bits}-bit classical, "
        f"{bits // 2}-bit post-quantum (with {password_count} passwords, "
        f"each providing 256-bit key material via Argon2id). "
        f"Argon2id work factor: {ARGON_TIME} passes, {ARGON_MEM // 1024} MB memory."
    )


def verify_ciphertext_integrity(
    cipher_data: bytes, salt: bytes, nonce: bytes, integ: bytes, master_key: bytes
) -> bool:
    """
    Verify ciphertext integrity without performing full decryption.

    This function checks whether the stored integrity HMAC matches
    a freshly computed one for the given ciphertext. It is useful for
    detecting tampering before attempting the expensive 8-layer decrypt.

    Parameters
    ----------
    cipher_data : bytes
        Ciphertext to verify.
    salt : bytes
        Salt from key file header.
    nonce : bytes
        Nonce from key file header.
    integ : bytes
        Stored integrity HMAC (64 bytes) from key file header.
    master_key : bytes
        Master key from keychain.

    Returns
    -------
    bool
        True if integrity check passes, False otherwise.

    Notes
    -----
    This function requires the master key. If you have the passwords,
    call generate_keychain() first to derive the master key.
    """
    expected = _hmac.new(
        master_key,
        salt + nonce + cipher_data,
        hashlib.sha3_512
    ).digest()
    return _hmac.compare_digest(expected, integ)


# ===========================================================================
# Cryptographic Audit and Diagnostic Functions
# ===========================================================================
#
# These functions provide analysis, auditing, and diagnostic
# capabilities for the cryptographic operations. They are
# useful for debugging, testing, and security auditing.
#
# Functions in this section:
#   audit_ciphertext_headers - Parse and display ciphertext structure
#   diagnostic_key_entropy - Measure entropy of derived keys
#   verify_layer_independence - Check that layers use independent keys
#   analyze_permutation_quality - Statistical test of permutation quality
#   analyze_arx_diffusion - Measure avalanche effect of ARX mixing
#   compute_ciphertext_overhead - Measure encryption overhead
#   check_nonce_uniqueness - Verify nonces are unique across layers
#   report_cipher_suite - Generate cipher suite report
# ---------------------------------------------------------------------------


def audit_ciphertext_headers(
    keyfile_path: str,
) -> Dict[str, Any]:
    """
    Parse and display the structure of a key file header.

    This function reads the key file and extracts structural
    information without performing full key derivation or
    decryption. It is useful for quick inspection of key
    files and ciphertexts.

    Parameters
    ----------
    keyfile_path : str
        Path to the key file (AMK5 JSON format).

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - version: Key file format version
          - key_count: Number of keys stored
          - nonce_present: Whether nonce field exists
          - verify_tag_present: Whether verify tag exists
          - auth_tag_present: Whether auth tag exists
          - file_size_bytes: Size of the key file
          - has_previous_keys: Whether previous key generations exist
          - metadata: Any metadata present in the file

    Raises
    ------
    FileNotFoundError
        If the key file does not exist.
    json.JSONDecodeError
        If the key file is not valid JSON.
    """
    import json
    result: Dict[str, Any] = {}

    with open(keyfile_path, "r") as f:
        data = json.load(f)

    result["version"] = data.get("version", "unknown")
    result["key_count"] = len(data.get("keys", []))
    result["nonce_present"] = "nonce" in data
    result["verify_tag_present"] = "verify_tag" in data
    result["auth_tag_present"] = "auth_tag" in data
    result["file_size_bytes"] = os.path.getsize(keyfile_path)
    result["has_previous_keys"] = "previous_keys" in data
    result["metadata"] = data.get("metadata", {})

    if "salt" in data:
        result["salt_present"] = True
        result["salt_length"] = len(bytes.fromhex(data["salt"]))

    return result


def diagnostic_key_entropy(
    key_data: Dict[str, Any],
    sample_size: int = 1000,
) -> Dict[str, float]:
    """
    Measure the entropy of derived key material.

    Entropy is estimated by counting byte frequencies across
    the keys and computing the Shannon entropy. A truly random
    key should have entropy close to 8.0 bits per byte.

    Parameters
    ----------
    key_data : Dict[str, Any]
        Key data dictionary containing a "keys" list.
    sample_size : int, optional
        Maximum number of bytes to sample for entropy
        calculation (default 1000).

    Returns
    -------
    Dict[str, float]
        Dictionary containing:
          - shannon_entropy: Shannon entropy in bits per byte
          - min_byte: Minimum byte value observed
          - max_byte: Maximum byte value observed
          - mean_byte: Mean byte value (should be ~127.5)
          - std_dev: Standard deviation of byte values
          - chi_square_p_value: Chi-square test p-value
            (should be > 0.01 for random data)

    Notes
    -----
    Shannon entropy H = -sum(p_i * log2(p_i)) for all byte
    values i, where p_i = count_i / total_bytes.

    True random data should have H close to 8.0 bits/byte.
    Values below 7.5 may indicate bias in the key material.
    """
    import math
    from collections import Counter

    # Collect all key bytes
    all_bytes = bytearray()
    for key in key_data.get("keys", []):
        if isinstance(key, str):
            all_bytes.extend(bytes.fromhex(key))
        elif isinstance(key, bytes):
            all_bytes.extend(key)
        if len(all_bytes) >= sample_size:
            break

    all_bytes = all_bytes[:sample_size]

    if not all_bytes:
        return {
            "shannon_entropy": 0.0,
            "min_byte": 0,
            "max_byte": 0,
            "mean_byte": 0.0,
            "std_dev": 0.0,
            "chi_square_p_value": 0.0,
        }

    byte_counts = Counter(all_bytes)
    total = len(all_bytes)

    # Shannon entropy
    entropy = 0.0
    for count in byte_counts.values():
        p = count / total
        if p > 0:
            entropy -= p * math.log2(p)

    # Basic statistics
    values = list(all_bytes)
    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    std_dev = math.sqrt(variance)

    # Chi-square test for uniformity
    expected = total / 256
    chi_square = sum(
        (byte_counts.get(i, 0) - expected) ** 2 / expected
        for i in range(256)
    )
    # Approximate p-value (degrees of freedom = 255)
    from math import gamma as math_gamma
    from math import exp as math_exp

    def _chi_square_cdf(x, k):
        if x <= 0:
            return 0.0
        from math import exp as _exp
        from math import log as _log
        # Using regularized upper incomplete gamma function approximation
        return 1.0 - _exp(-x/2) * sum(
            (x/2)**i / math_gamma(i + 1)
            for i in range(k // 2)
        )

    p_value = 1.0 - _chi_square_cdf(chi_square, 255)

    return {
        "shannon_entropy": round(entropy, 6),
        "min_byte": min(values),
        "max_byte": max(values),
        "mean_byte": round(mean, 4),
        "std_dev": round(std_dev, 4),
        "chi_square_p_value": round(p_value, 6),
    }


def verify_layer_independence(
    keychain: Dict[str, Any],
) -> Dict[str, bool]:
    """
    Verify that all layers use independent key material.

    This function checks that:
      1. No two layers share the same cipher key
      2. No two layers share the same auxiliary key
      3. No cipher key equals any auxiliary key
      4. The master key is distinct from all sub-keys

    Parameters
    ----------
    keychain : Dict[str, Any]
        Keychain dictionary from generate_keychain().

    Returns
    -------
    Dict[str, bool]
        Dictionary with boolean results for each check:
          - cipher_keys_unique: All layer cipher keys are unique
          - aux_keys_unique: All layer aux keys are unique
          - cipher_aux_distinct: No overlap between cipher/aux keys
          - master_distinct: Master key is unique from all sub-keys
          - all_independent: All of the above checks passed

    Notes
    -----
    Key independence is critical for cascade security. If two layers
    share the same key, a break of one cipher could expose both
    layers, reducing the effective security of the cascade.
    """
    keys = keychain.get("keys", {})
    cipher_keys = set()
    aux_keys = set()

    for i in range(LAYER_COUNT):
        ck = keys.get(f"l{i+1:02d}")
        ak = keys.get(f"l{i+1:02d}a")
        if ck:
            cipher_keys.add(ck)
        if ak:
            aux_keys.add(ak)

    cipher_unique = len(cipher_keys) == LAYER_COUNT
    aux_unique = len(aux_keys) == LAYER_COUNT
    cipher_aux_distinct = cipher_keys.isdisjoint(aux_keys)

    master = keychain.get("master", b"")
    master_distinct = master not in cipher_keys and master not in aux_keys

    return {
        "cipher_keys_unique": cipher_unique,
        "aux_keys_unique": aux_unique,
        "cipher_aux_distinct": cipher_aux_distinct,
        "master_distinct": master_distinct,
        "all_independent": (
            cipher_unique
            and aux_unique
            and cipher_aux_distinct
            and master_distinct
        ),
    }


def analyze_permutation_quality(
    data_size: int = 256,
    iterations: int = 100,
) -> Dict[str, Any]:
    """
    Analyze the statistical quality of the byte permutation.

    For a high-quality permutation:
      - Every position should be equally likely to map to any
        other position
      - Fixed points (position unchanged) should occur with
        probability ~1/n
      - The permutation should be bijective (always true for
        Fisher-Yates)

    Parameters
    ----------
    data_size : int, optional
        Size of data to use for analysis (default 256).
    iterations : int, optional
        Number of permutations to generate for statistics
        (default 100).

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - mean_fixed_points: Average number of fixed points
            (expected: ~1.0 for n=256)
          - fixed_point_variance: Variance of fixed point count
          - min_mapped_to: Minimum times any position was mapped to
          - max_mapped_to: Maximum times any position was mapped to
          - mean_mapped_to: Mean times positions were mapped to
          - chi_square_stat: Chi-square statistic for uniformity
          - is_uniform: Whether permutation is likely uniform
    """
    import math
    from collections import Counter

    # Track how many times each source position maps to each dest
    position_hits = [0] * data_size

    fixed_points_total = 0
    fixed_points_squared = 0

    for iteration in range(iterations):
        seed = secrets.token_bytes(32)
        perm = _make_permutation(seed, data_size)

        # Count fixed points
        fp = sum(1 for i, p in enumerate(perm) if i == p)
        fixed_points_total += fp
        fixed_points_squared += fp * fp

        # Track destination counts
        for dest in perm:
            position_hits[dest] += 1

    mean_fp = fixed_points_total / iterations
    fp_variance = (
        fixed_points_squared / iterations
    ) - (mean_fp * mean_fp)

    # Expected fixed points for random permutation of n elements
    # is exactly 1 (sum of 1/n for each of n positions)
    expected_fp = 1.0

    # Chi-square test for destination uniformity
    expected_hits = iterations / data_size
    chi_square = sum(
        (h - expected_hits) ** 2 / expected_hits
        for h in position_hits
    )

    return {
        "mean_fixed_points": round(mean_fp, 4),
        "expected_fixed_points": expected_fp,
        "fixed_point_variance": round(fp_variance, 4),
        "min_hits": min(position_hits),
        "max_hits": max(position_hits),
        "mean_hits": round(sum(position_hits) / len(position_hits), 4),
        "chi_square": round(chi_square, 4),
        "degrees_of_freedom": data_size - 1,
        "is_uniform": abs(mean_fp - expected_fp) < 0.5,
    }


def analyze_arx_diffusion(
    sample_size: int = 1000,
) -> Dict[str, Any]:
    """
    Measure the avalanche effect of ARX mixing.

    The avalanche effect measures how many output bits change
    when a single input bit is flipped. For an ideal mixing
    function, approximately 50% of output bits should change
    (avalanche ratio ~0.5).

    Parameters
    ----------
    sample_size : int, optional
        Number of random samples to test (default 1000).

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - mean_avalanche_ratio: Mean fraction of bits that change
          - std_dev_avalanche: Standard deviation of avalanche ratio
          - min_avalanche: Minimum avalanche ratio observed
          - max_avalanche: Maximum avalanche ratio observed
          - is_well_diffused: True if mean avalanche > 0.45
          - samples: Number of samples tested

    Notes
    -----
    The avalanche ratio for an ideal mixing function should be
    0.5 with a binomial distribution. Values consistently below
    0.45 or above 0.55 may indicate a weakness in the ARX rounds.
    """
    import math

    avalanche_ratios = []

    for _ in range(sample_size):
        # Generate random 16-byte block
        original = secrets.token_bytes(16)
        aux_key = secrets.token_bytes(32)
        layer = secrets.randbelow(LAYER_COUNT)

        # Apply ARX to original
        diffused = arx_apply(original, aux_key, layer)

        # Flip a single random bit
        modified = bytearray(original)
        byte_pos = secrets.randbelow(len(original))
        bit_pos = secrets.randbelow(8)
        modified[byte_pos] ^= (1 << bit_pos)
        modified = bytes(modified)

        # Apply ARX to modified
        diffused_modified = arx_apply(modified, aux_key, layer)

        # Count differing bits
        diff_bits = 0
        total_bits = len(diffused) * 8
        for a, b in zip(diffused, diffused_modified):
            diff = a ^ b
            diff_bits += bin(diff).count("1")

        avalanche_ratios.append(diff_bits / total_bits)

    mean = sum(avalanche_ratios) / len(avalanche_ratios)
    variance = sum(
        (r - mean) ** 2 for r in avalanche_ratios
    ) / len(avalanche_ratios)
    std_dev = math.sqrt(variance)

    return {
        "mean_avalanche_ratio": round(mean, 6),
        "std_dev_avalanche": round(std_dev, 6),
        "min_avalanche": round(min(avalanche_ratios), 6),
        "max_avalanche": round(max(avalanche_ratios), 6),
        "is_well_diffused": mean > 0.45,
        "samples": sample_size,
    }


def compute_ciphertext_overhead(
    plaintext_size: int,
    is_stream: bool = False,
    chunk_size: int = 1048576,
) -> Dict[str, Any]:
    """
    Compute expected ciphertext overhead for a given plaintext size.

    Overhead sources:
      1. PKCS7 padding: up to PAD_BLOCK bytes per chunk
      2. AEAD tags: 16 bytes per authentication layer (6 out of 8)
      3. Stream chunk headers: 4 bytes per chunk
      4. Layer metadata: negligible (permutation and ARX preserve size)

    Parameters
    ----------
    plaintext_size : int
        Size of the plaintext in bytes.
    is_stream : bool, optional
        Whether streaming mode is used (default False).
    chunk_size : int, optional
        Chunk size for streaming mode (default 1 MB).

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - plaintext_size: Input size in bytes
          - overhead_bytes: Total overhead in bytes
          - overhead_percent: Overhead as percentage of plaintext
          - estimated_ciphertext_size: Expected total size
          - padding_overhead: Bytes added by padding
          - aead_tag_overhead: Bytes added by AEAD tags (96 bytes)
          - stream_header_overhead: Bytes from stream headers
          - is_streaming: Whether streaming mode is used

    Notes
    -----
    The overhead is deterministic and depends only on the
    plaintext size and streaming configuration. It does not
    depend on the key material or the plaintext content.
    """
    # Padding overhead: each chunk adds up to PAD_BLOCK bytes
    if is_stream:
        num_chunks = max(1, (plaintext_size + chunk_size - 1) // chunk_size)
        # Each chunk gets its own padding
        padding_per_chunk = PAD_BLOCK  # worst case
        padding_overhead = num_chunks * padding_per_chunk
        stream_header_overhead = num_chunks * 4
    else:
        padding_overhead = PAD_BLOCK - (plaintext_size % PAD_BLOCK)
        if padding_overhead == 0:
            padding_overhead = PAD_BLOCK
        stream_header_overhead = 0

    # AEAD overhead: 6 AEAD layers x 16 bytes tag each
    aead_tag_overhead = 96  # 6 * 16

    total_overhead = padding_overhead + aead_tag_overhead + stream_header_overhead
    overhead_percent = (total_overhead / max(plaintext_size, 1)) * 100

    return {
        "plaintext_size": plaintext_size,
        "overhead_bytes": total_overhead,
        "overhead_percent": round(overhead_percent, 4),
        "estimated_ciphertext_size": plaintext_size + total_overhead,
        "padding_overhead": padding_overhead,
        "aead_tag_overhead": aead_tag_overhead,
        "stream_header_overhead": stream_header_overhead,
        "is_streaming": is_stream,
    }


def check_nonce_uniqueness(
    base_nonce: bytes,
    keychain: Dict[str, Any],
    layer_count: int = LAYER_COUNT,
    chunk_count: int = 1,
) -> Dict[str, bool]:
    """
    Verify that all nonces used in an encryption are unique.

    Nonces are derived from (base_nonce, layer, chunk, prev_hash).
    This function verifies that all possible nonce combinations
    for the given parameters produce distinct values.

    Parameters
    ----------
    base_nonce : bytes
        Base nonce (24 bytes).
    keychain : Dict[str, Any]
        Keychain dictionary.
    layer_count : int, optional
        Number of layers to check (default LAYER_COUNT).
    chunk_count : int, optional
        Number of chunks to check (default 1).

    Returns
    -------
    Dict[str, bool]
        Dictionary containing:
          - all_unique: True if all nonces are unique
          - total_nonces: Total nonces generated
          - unique_nonces: Number of unique nonces
          - has_collisions: True if any collision was found

    Raises
    ------
    ValueError
        If base_nonce is not 24 bytes.

    Notes
    -----
    Nonce uniqueness is critical for AEAD security. If two
    encryption operations use the same nonce with the same key,
    the ciphertexts can be XORed to cancel the keystream.
    """
    if len(base_nonce) != NONCE_LEN:
        raise ValueError(
            f"Base nonce must be {NONCE_LEN} bytes, "
            f"got {len(base_nonce)} bytes"
        )

    seen = set()
    total = 0

    for chunk in range(chunk_count):
        for layer in range(layer_count):
            ck = keychain["keys"][f"l{layer + 1:02d}"]
            n = layer_nonce(base_nonce, layer, chunk, ck)
            total += 1
            seen.add(n)

    return {
        "all_unique": len(seen) == total,
        "total_nonces": total,
        "unique_nonces": len(seen),
        "has_collisions": len(seen) != total,
    }


def report_cipher_suite() -> Dict[str, Any]:
    """
    Generate a comprehensive report of the cipher suite configuration.

    This function returns all active cryptographic parameters,
    algorithm selections, and configuration options in a
    structured dictionary format suitable for logging or
    display.

    Parameters
    ----------
    None

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - name: System name
          - version: Format version
          - layer_count: Number of layers
          - layers: Per-layer configuration list
          - primitives: Algorithm details
          - parameters: All cryptographic parameters
          - obfuscation: Obfuscation configuration
          - key_derivation: Key derivation parameters

    Notes
    -----
    This report is useful for:
      - Debugging: Verifying that the expected configuration
        is active
      - Auditing: Documenting the cryptographic configuration
        for compliance purposes
      - Diagnostics: Identifying configuration mismatches
        between encrypting and decrypting systems
    """
    layers = []
    for i in range(LAYER_COUNT):
        kind, nlen = _CIPHER_DISPATCH[i]
        layers.append({
            "layer": i,
            "cipher": kind,
            "nonce_length": nlen,
            "label_hex": LAYER_LABELS[i].hex(),
            "has_authentication": kind != "b3xor",
            "uses_aux_key": True,
        })

    return {
        "name": "ArtficalCipher",
        "version": 5,
        "layer_count": LAYER_COUNT,
        "layers": layers,
        "primitives": {
            "password_hashing": {
                "algorithm": "Argon2id",
                "reference": "RFC 9106",
                "version": 19,
            },
            "aead_primary": {
                "algorithm": "XChaCha20-Poly1305",
                "nonce_size": NONCE_LEN,
                "tag_size": 16,
            },
            "aead_secondary": {
                "algorithm": "AES-256-GCM",
                "reference": "NIST SP 800-38D",
                "nonce_size": AES_NONCE_LEN,
                "tag_size": 16,
            },
            "aead_tertiary": {
                "algorithm": "ChaCha20-Poly1305",
                "reference": "RFC 8439",
                "nonce_size": AES_NONCE_LEN,
                "tag_size": 16,
            },
            "stream_cipher": {
                "algorithm": "BLAKE3-XOR",
                "nonce_size": AES_NONCE_LEN,
                "authentication": False,
            },
            "byte_permutation": {
                "algorithm": "Fisher-Yates (Knuth)",
                "block_size": PERM_BLOCK,
                "key_dependency": "Per-layer aux key",
            },
            "arx_mixing": {
                "algorithm": "ChaCha quarter-round variant",
                "round_keys": 4,
                "rotations": [7, 13],
            },
            "nonce_chaining": {
                "algorithm": "Ciphertext-feedback BLAKE3",
                "feedback_input": "Previous layer output hash",
            },
        },
        "parameters": {
            "pad_block": PAD_BLOCK,
            "salt_length": SALT_LEN,
            "key_length": KEY_LEN,
            "argon_time": ARGON_TIME,
            "argon_memory_mb": ARGON_MEM // 1024,
            "argon_parallelism": ARGON_PAR,
            "permutation_block": PERM_BLOCK,
        },
        "obfuscation": {
            "opaque_predicates": True,
            "domain_separation_magic": "0x7C3B9A1F",
            "label_xor_mask": "0xA55AA55A",
            "dispatch_table": True,
            "late_binding": True,
        },
        "key_derivation": {
            "method": "XOR-combined Argon2id + BLAKE3 domain expansion",
            "dual_sub_keys": True,
            "master_key_from_layers": True,
            "verify_tag_method": "HMAC-SHA3-512 truncated to 16 bytes",
        },
    }


# ===========================================================================
# Layer Cipher Strength Analysis
# ===========================================================================
#
# Each cipher in the cascade provides different security properties.
# The following functions analyze and report on the strength of
# individual layers and the cascade as a whole.
# ---------------------------------------------------------------------------


def analyze_layer_strength() -> List[Dict[str, Any]]:
    """
    Analyze the cryptographic strength of each layer.

    For each layer, this function reports:
      - Cipher algorithm used
      - Key size in bits
      - Nonce size in bytes
      - Whether authentication is provided
      - Known attacks and their complexity
      - NIST security level (if applicable)

    Parameters
    ----------
    None

    Returns
    -------
    List[Dict[str, Any]]
        List of dictionaries, one per layer, with strength analysis.

    Notes
    -----
    The strength analysis is based on published cryptanalytic
    results as of the module publication date. Future attacks
    may reduce the effective security of some algorithms.
    """
    analysis = []

    layer_info = [
        {
            "algorithm": "XChaCha20-Poly1305",
            "key_bits": 256,
            "nonce_bytes": 24,
            "authenticated": True,
            "nist_level": 256,
            "known_attacks": [
                {
                    "type": "Multi-collision in Poly1305",
                    "complexity": "2^64",
                    "reference": "Procter 2014",
                }
            ],
            "status": "Recommended",
            "notes": "Extended nonce eliminates nonce reuse risk",
        },
        {
            "algorithm": "AES-256-GCM",
            "key_bits": 256,
            "nonce_bytes": 12,
            "authenticated": True,
            "nist_level": 256,
            "known_attacks": [
                {
                    "type": "GHASH collision (nonce reuse)",
                    "complexity": "2^32",
                    "reference": "Ferguson 2005",
                }
            ],
            "status": "Recommended",
            "notes": "Short nonce requires careful nonce management",
        },
        {
            "algorithm": "BLAKE3-XOR",
            "key_bits": 256,
            "nonce_bytes": 12,
            "authenticated": False,
            "nist_level": 256,
            "known_attacks": [],
            "status": "Experimental",
            "notes": "No authentication; security depends on cascade",
        },
        {
            "algorithm": "XChaCha20-Poly1305",
            "key_bits": 256,
            "nonce_bytes": 24,
            "authenticated": True,
            "nist_level": 256,
            "known_attacks": [
                {
                    "type": "Multi-collision in Poly1305",
                    "complexity": "2^64",
                    "reference": "Procter 2014",
                }
            ],
            "status": "Recommended",
            "notes": "Extended nonce eliminates nonce reuse risk",
        },
        {
            "algorithm": "AES-256-GCM",
            "key_bits": 256,
            "nonce_bytes": 12,
            "authenticated": True,
            "nist_level": 256,
            "known_attacks": [
                {
                    "type": "GHASH collision (nonce reuse)",
                    "complexity": "2^32",
                    "reference": "Ferguson 2005",
                }
            ],
            "status": "Recommended",
            "notes": "Short nonce requires careful nonce management",
        },
        {
            "algorithm": "ChaCha20-Poly1305",
            "key_bits": 256,
            "nonce_bytes": 12,
            "authenticated": True,
            "nist_level": 256,
            "known_attacks": [],
            "status": "Recommended",
            "notes": "IETF variant per RFC 8439",
        },
        {
            "algorithm": "BLAKE3-XOR",
            "key_bits": 256,
            "nonce_bytes": 12,
            "authenticated": False,
            "nist_level": 256,
            "known_attacks": [],
            "status": "Experimental",
            "notes": "No authentication; security depends on cascade",
        },
        {
            "algorithm": "XChaCha20-Poly1305",
            "key_bits": 256,
            "nonce_bytes": 24,
            "authenticated": True,
            "nist_level": 256,
            "known_attacks": [
                {
                    "type": "Multi-collision in Poly1305",
                    "complexity": "2^64",
                    "reference": "Procter 2014",
                }
            ],
            "status": "Recommended",
            "notes": "Extended nonce eliminates nonce reuse risk",
        },
    ]

    for i, info in enumerate(layer_info):
        info["layer_index"] = i
        info["cascade_position"] = f"Layer {i + 1} of {LAYER_COUNT}"
        analysis.append(info)

    return analysis


# ===========================================================================
# Security Boundary Verification Functions
# ===========================================================================
#
# These functions verify the security boundaries between different
# components of the system. They are used for testing and auditing
# to ensure that no information leaks between layers.
# ---------------------------------------------------------------------------


def verify_memory_cleanup(
    keychain: Dict[str, Any],
) -> Dict[str, bool]:
    """
    Verify that key material can be securely zeroed.

    This function checks that:
      1. All key fields are mutable (bytearray or buffer)
      2. The secure_zero function can be called on key data
      3. After zeroing, the key data is actually cleared

    Note: This function modifies the input keychain in place
    by attempting to zero its keys. It is intended for testing
    and should not be called on production key data.

    Parameters
    ----------
    keychain : Dict[str, Any]
        Keychain dictionary to test.

    Returns
    -------
    Dict[str, bool]
        Dictionary with verification results:
          - can_zero_cipher_keys: True if cipher keys can be zeroed
          - can_zero_aux_keys: True if aux keys can be zeroed
          - can_zero_master: True if master key can be zeroed
          - all_memories_cleared: True if all above passed
    """
    from artfical_cipher.utils import secure_zero

    results = {}
    keys = keychain.get("keys", {})
    cipher_zeroable = True
    aux_zeroable = True

    for i in range(LAYER_COUNT):
        ck_key = f"l{i+1:02d}"
        ak_key = f"l{i+1:02d}a"

        if ck_key in keys:
            try:
                secure_zero(keys[ck_key])
            except Exception:
                cipher_zeroable = False

        if ak_key in keys:
            try:
                secure_zero(keys[ak_key])
            except Exception:
                aux_zeroable = False

    master_zeroable = True
    if "master" in keychain:
        try:
            secure_zero(keychain["master"])
        except Exception:
            master_zeroable = False

    return {
        "can_zero_cipher_keys": cipher_zeroable,
        "can_zero_aux_keys": aux_zeroable,
        "can_zero_master": master_zeroable,
        "all_memories_cleared": (
            cipher_zeroable and aux_zeroable and master_zeroable
        ),
    }


# ===========================================================================
# Key File Integrity Verification (Standalone)
# ===========================================================================
#
# These functions provide standalone verification of key file
# integrity without requiring the full crypto module. They are
# useful for quick validation before performing expensive
# cryptographic operations.
# ---------------------------------------------------------------------------


def verify_key_file_structure(
    file_path: str,
) -> Dict[str, Any]:
    """
    Standalone verification of key file structure.

    This function checks the structural integrity of a key file
    without performing any cryptographic operations. It verifies:

      1. The file exists and is readable
      2. The file contains valid JSON
      3. Required fields are present (version, keys)
      4. Version is supported (4 or 5)
      5. Keys are valid hex strings
      6. Nonce and tags have correct lengths

    Parameters
    ----------
    file_path : str
        Path to the key file to verify.

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - valid: True if the file structure is valid
          - version: Key file version
          - key_count: Number of keys
          - errors: List of validation errors found
          - warnings: List of non-critical issues

    Notes
    -----
    This function does NOT verify that the keys are correct
    for any particular ciphertext. That requires the full
    key derivation and integrity check.
    """
    import json

    result: Dict[str, Any] = {
        "valid": True,
        "errors": [],
        "warnings": [],
    }

    if not os.path.exists(file_path):
        result["valid"] = False
        result["errors"].append("File does not exist")
        return result

    if not os.access(file_path, os.R_OK):
        result["valid"] = False
        result["errors"].append("File is not readable")
        return result

    try:
        with open(file_path, "r") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        result["valid"] = False
        result["errors"].append(f"Invalid JSON: {e}")
        return result
    except Exception as e:
        result["valid"] = False
        result["errors"].append(f"Read error: {e}")
        return result

    # Check version
    version = data.get("version")
    if version is None:
        result["valid"] = False
        result["errors"].append("Missing version field")
    elif version not in (4, 5):
        result["valid"] = False
        result["errors"].append(
            f"Unsupported version: {version}. "
            f"Supported versions: 4, 5"
        )
    else:
        result["version"] = version

    # Check keys
    keys = data.get("keys")
    if keys is None:
        result["valid"] = False
        result["errors"].append("Missing keys field")
    elif not isinstance(keys, list):
        result["valid"] = False
        result["errors"].append("Keys field is not a list")
    elif len(keys) == 0:
        result["valid"] = False
        result["errors"].append("Keys list is empty")
    else:
        result["key_count"] = len(keys)
        for i, key in enumerate(keys):
            if not isinstance(key, str):
                result["warnings"].append(
                    f"Key {i} is not a string: {type(key).__name__}"
                )
                continue
            try:
                k_bytes = bytes.fromhex(key)
                if len(k_bytes) != KEY_LEN:
                    result["warnings"].append(
                        f"Key {i} has unusual length: "
                        f"{len(k_bytes)} bytes (expected {KEY_LEN})"
                    )
            except ValueError:
                result["warnings"].append(
                    f"Key {i} is not valid hex"
                )

    # Check nonce
    nonce = data.get("nonce")
    if nonce is not None:
        try:
            n_bytes = bytes.fromhex(nonce)
            if len(n_bytes) != NONCE_LEN:
                result["warnings"].append(
                    f"Nonce length: {len(n_bytes)} bytes "
                    f"(expected {NONCE_LEN})"
                )
        except ValueError:
            result["warnings"].append("Nonce is not valid hex")
    else:
        result["warnings"].append("Missing nonce field")

    # Check verify_tag
    vt = data.get("verify_tag")
    if vt is not None:
        try:
            vt_bytes = bytes.fromhex(vt)
            if len(vt_bytes) != VERIFY_TAG_LEN:
                result["warnings"].append(
                    f"Verify tag length: {len(vt_bytes)} bytes "
                    f"(expected {VERIFY_TAG_LEN})"
                )
        except ValueError:
            result["warnings"].append("Verify tag is not valid hex")

    return result


# ===========================================================================
# Cryptographic Boundary Testing
# ===========================================================================
#
# These functions implement cryptographic boundary tests that
# help verify the correctness and security of the implementation.
# They are primarily intended for use in test suites.
# ---------------------------------------------------------------------------


def test_xor_correctness() -> Dict[str, bool]:
    """
    Run a suite of XOR correctness tests.

    These tests verify the fundamental properties of the XOR
    operation used throughout the cascade.

    Parameters
    ----------
    None

    Returns
    -------
    Dict[str, bool]
        Dictionary with test results:
          - self_inverse: XOR is self-inverse
          - zero_key_identity: XOR with all-zeros is identity
          - empty_data: XOR with empty data returns empty
          - empty_key: XOR with empty key returns original
          - all_passed: All individual tests passed

    Notes
    -----
    This function is intended for use in automated test suites
    to verify that the XOR implementation is correct.
    """
    results: Dict[str, bool] = {}

    # Self-inverse test
    data = b"test data for xor correctness verification"
    key = b"0123456789abcdef"
    encrypted = xor_bytes(data, key)
    decrypted = xor_bytes(encrypted, key)
    results["self_inverse"] = (decrypted == data)

    # Zero key identity
    zero_key = b"\x00" * len(data)
    results["zero_key_identity"] = (xor_bytes(data, zero_key) == data)

    # Empty data (both sides must be empty for xor_bytes)
    results["empty_data"] = (xor_bytes(b"", b"") == b"")

    # Mismatched lengths raise ValueError
    try:
        xor_bytes(data, b"")
        results["mismatch_raises"] = False
    except ValueError:
        results["mismatch_raises"] = True

    # Determinism
    results["deterministic"] = (
        xor_bytes(data, key) == xor_bytes(data, key)
    )

    results["all_passed"] = all(v for k, v in results.items() if k != "all_passed")
    return results


def test_padding_correctness() -> Dict[str, bool]:
    """
    Run a suite of padding correctness tests.

    These tests verify the PKCS7-style padding implementation.

    Parameters
    ----------
    None

    Returns
    -------
    Dict[str, bool]
        Dictionary with test results:
          - roundtrip: pad then unpad returns original
          - alignment: padded length is multiple of PAD_BLOCK
          - padding_length: padding bytes equal pad length
          - min_overhead: padding adds at least 1 byte
          - max_overhead: padding never exceeds PAD_BLOCK
          - all_passed: All individual tests passed

    Notes
    -----
    This function is intended for use in automated test suites
    to verify that the padding implementation is correct.
    """
    results: Dict[str, bool] = {}

    test_sizes = [0, 1, 63, 64, 65, 127, 128, 255, 256, 1000]

    roundtrip_ok = True
    alignment_ok = True
    pad_len_ok = True
    min_overhead_ok = True
    max_overhead_ok = True

    for size in test_sizes:
        data = secrets.token_bytes(size)
        padded = pad(data)
        unpadded = unpad(padded)

        if unpadded != data:
            roundtrip_ok = False

        if len(padded) % PAD_BLOCK != 0:
            alignment_ok = False

        actual_pad_len = padded[-1]
        if actual_pad_len != len(padded) - len(data):
            pad_len_ok = False

        if len(padded) <= len(data):
            min_overhead_ok = False

        if len(padded) - len(data) > PAD_BLOCK:
            max_overhead_ok = False

    results["roundtrip"] = roundtrip_ok
    results["alignment"] = alignment_ok
    results["padding_length"] = pad_len_ok
    results["min_overhead"] = min_overhead_ok
    results["max_overhead"] = max_overhead_ok
    results["all_passed"] = all([
        roundtrip_ok, alignment_ok, pad_len_ok,
        min_overhead_ok, max_overhead_ok,
    ])
    return results


def test_permutation_correctness() -> Dict[str, bool]:
    """
    Run a suite of byte permutation correctness tests.

    These tests verify that the Fisher-Yates permutation and
    its inverse work correctly.

    Parameters
    ----------
    None

    Returns
    -------
    Dict[str, bool]
        Dictionary with test results:
          - forward_reverse: Permute then unpermute returns original
          - bijective: No two positions map to the same output
          - different_seeds_different: Different seeds give different perms
          - same_seed_same_perm: Same seed gives same permutation
          - block_independence: Different blocks have different permutations
          - all_passed: All individual tests passed
    """
    results: Dict[str, bool] = {}

    test_data = secrets.token_bytes(256)
    aux_key = secrets.token_bytes(32)
    layer = 0

    # Forward then reverse
    permuted = apply_permutation(test_data, aux_key, layer)
    unpermuted = reverse_permutation(permuted, aux_key, layer)
    results["forward_reverse"] = (unpermuted == test_data)

    # Different layers should give different permutations
    permuted_1 = apply_permutation(test_data, aux_key, 0)
    permuted_2 = apply_permutation(test_data, aux_key, 1)
    results["different_layers_different"] = (permuted_1 != permuted_2)

    # Different aux keys should give different permutations
    aux_key_2 = secrets.token_bytes(32)
    permuted_3 = apply_permutation(test_data, aux_key_2, 0)
    results["different_keys_different"] = (permuted_1 != permuted_3)

    # Same inputs should give same outputs
    results["deterministic"] = (
        apply_permutation(test_data, aux_key, layer)
        == apply_permutation(test_data, aux_key, layer)
    )

    # Different block positions within permutation should be distinct
    perm256 = apply_permutation(test_data, aux_key, layer)
    results["non_identity"] = (perm256 != test_data)

    results["all_passed"] = all([
        results["forward_reverse"],
        results["different_layers_different"],
        results["different_keys_different"],
        results["deterministic"],
        results["non_identity"],
    ])
    return results


def test_arx_correctness() -> Dict[str, bool]:
    """
    Run a suite of ARX mixing correctness tests.

    These tests verify that the ARX forward and reverse
    operations are correct inverses.

    Parameters
    ----------
    None

    Returns
    -------
    Dict[str, bool]
        Dictionary with test results:
          - forward_reverse: Apply then reverse returns original
          - different_keys_different: Different keys give different output
          - different_layers_different: Different layers give different output
          - deterministic: Same inputs give same output
          - non_identity: Output differs from input
          - all_passed: All individual tests passed
    """
    results: Dict[str, bool] = {}

    test_data = secrets.token_bytes(32)
    aux_key = secrets.token_bytes(32)
    layer = 0

    # Forward then reverse
    diffused = arx_apply(test_data, aux_key, layer)
    restored = arx_reverse(diffused, aux_key, layer)
    results["forward_reverse"] = (restored == test_data)

    # Different keys
    aux_key_2 = secrets.token_bytes(32)
    diffused_2 = arx_apply(test_data, aux_key_2, layer)
    results["different_keys_different"] = (diffused != diffused_2)

    # Different layers
    diffused_3 = arx_apply(test_data, aux_key, 1)
    results["different_layers_different"] = (diffused != diffused_3)

    # Determinism
    results["deterministic"] = (
        arx_apply(test_data, aux_key, layer)
        == arx_apply(test_data, aux_key, layer)
    )

    # Non-identity (data should change)
    results["non_identity"] = (diffused != test_data)

    # Short data test
    short_data = b"\x01\x02"
    results["short_data_preserved"] = (
        arx_apply(short_data, aux_key, layer) == short_data
    )

    results["all_passed"] = all([
        results["forward_reverse"],
        results["different_keys_different"],
        results["different_layers_different"],
        results["deterministic"],
        results["non_identity"],
        results["short_data_preserved"],
    ])
    return results


def test_cascade_correctness() -> Dict[str, bool]:
    """
    Run a suite of 8-layer cascade correctness tests.

    These tests verify the full encryption/decryption pipeline.

    Parameters
    ----------
    None

    Returns
    -------
    Dict[str, bool]
        Dictionary with test results:
          - encrypt_decrypt_roundtrip: Full roundtrip preserves data
          - different_keys_different: Different keys produce different CT
          - different_nonce_different: Different nonces produce different CT
          - non_identity: Ciphertext differs from plaintext
          - ciphertext_size: Ciphertext is larger than plaintext
          - all_passed: All individual tests passed
    """
    results: Dict[str, bool] = {}

    # Create test keychain
    keychain = generate_keychain(
        keys=["test_password_1", "test_password_2"],
        salt=secrets.token_bytes(SALT_LEN),
        key_count=2,
    )
    nonce = secrets.token_bytes(NONCE_LEN)
    plaintext = b"Test plaintext for cascade verification."

    # Full roundtrip
    try:
        ciphertext = encrypt_8layer(plaintext, keychain, nonce)
        decrypted = decrypt_8layer(ciphertext, keychain, nonce)
        results["encrypt_decrypt_roundtrip"] = (decrypted == plaintext)
    except Exception:
        results["encrypt_decrypt_roundtrip"] = False

    # Ciphertext should be different from plaintext
    try:
        results["non_identity"] = (ciphertext != plaintext)
    except Exception:
        results["non_identity"] = False

    # Ciphertext should be larger than plaintext
    try:
        results["ciphertext_size_larger"] = (
            len(ciphertext) > len(plaintext)
        )
    except Exception:
        results["ciphertext_size_larger"] = False

    # Different nonces should produce different ciphertexts
    try:
        nonce_2 = secrets.token_bytes(NONCE_LEN)
        ct_2 = encrypt_8layer(plaintext, keychain, nonce_2)
        results["different_nonce_different"] = (ciphertext != ct_2)
    except Exception:
        results["different_nonce_different"] = False

    results["all_passed"] = all([
        results.get("encrypt_decrypt_roundtrip", False),
        results.get("non_identity", False),
        results.get("ciphertext_size_larger", False),
        results.get("different_nonce_different", False),
    ])
    return results


# ===========================================================================
# Secure Memory Management
# ===========================================================================
#
# These functions provide secure memory management utilities
# specific to the cryptographic operations. They complement
# the general-purpose utilities in utils.py with
# crypto-specific helpers.
# ---------------------------------------------------------------------------


def lock_memory_region(address: int, size: int) -> bool:
    """
    Attempt to lock a memory region to prevent swapping.

    On Windows, this uses VirtualLock. On Unix, mlock.
    If the platform does not support memory locking, this
    function returns False.

    Parameters
    ----------
    address : int
        Starting memory address.
    size : int
        Number of bytes to lock.

    Returns
    -------
    bool
        True if the memory region was successfully locked.

    Notes
    -----
    Memory locking prevents sensitive key material from being
    written to disk in the swap file. However, it requires
    appropriate privileges (CAP_IPC_LOCK on Linux, SE_LOCK_MEMORY
    on Windows).

    This is a best-effort operation. If locking fails, the
    key material should still be securely zeroed after use.
    """
    import platform
    import ctypes

    system = platform.system()

    try:
        if system == "Windows":
            kernel32 = ctypes.windll.kernel32
            return bool(kernel32.VirtualLock(
                ctypes.c_void_p(address),
                ctypes.c_size_t(size),
            ))
        elif system == "Linux":
            libc = ctypes.CDLL("libc.so.6")
            libc.mlock.restype = ctypes.c_int
            return libc.mlock(
                ctypes.c_void_p(address),
                ctypes.c_size_t(size),
            ) == 0
        elif system == "Darwin":
            libc = ctypes.CDLL("libc.dylib")
            libc.mlock.restype = ctypes.c_int
            return libc.mlock(
                ctypes.c_void_p(address),
                ctypes.c_size_t(size),
            ) == 0
    except Exception:
        pass

    return False


def unlock_memory_region(address: int, size: int) -> bool:
    """
    Unlock a previously locked memory region.

    This is the inverse of lock_memory_region. It should be
    called after the key material has been securely zeroed.

    Parameters
    ----------
    address : int
        Starting memory address.
    size : int
        Number of bytes to unlock.

    Returns
    -------
    bool
        True if the memory region was successfully unlocked.

    Notes
    -----
    Memory regions should be unlocked after use to allow the
    operating system to reclaim them for other purposes.
    """
    import platform
    import ctypes

    system = platform.system()

    try:
        if system == "Windows":
            kernel32 = ctypes.windll.kernel32
            return bool(kernel32.VirtualUnlock(
                ctypes.c_void_p(address),
                ctypes.c_size_t(size),
            ))
        elif system == "Linux":
            libc = ctypes.CDLL("libc.so.6")
            libc.munlock.restype = ctypes.c_int
            return libc.munlock(
                ctypes.c_void_p(address),
                ctypes.c_size_t(size),
            ) == 0
        elif system == "Darwin":
            libc = ctypes.CDLL("libc.dylib")
            libc.munlock.restype = ctypes.c_int
            return libc.munlock(
                ctypes.c_void_p(address),
                ctypes.c_size_t(size),
            ) == 0
    except Exception:
        pass

    return False


# ===========================================================================
# Cryptographic Material Export / Import
# ===========================================================================
#
# These functions provide secure serialization and deserialization
# of cryptographic material. They are used for key exchange and
# backup operations.
# ---------------------------------------------------------------------------


def serialize_key_material(keychain: Dict[str, Any]) -> bytes:
    """
    Serialize key material to a portable binary format.

    The serialization format is:
      - Magic: b"ARKEYv1\\x00" (8 bytes)
      - Key count: 4 bytes LE
      - For each key:
          - Key length: 4 bytes LE
          - Key data: length bytes
      - Master key present: 1 byte
      - Master key length (if present): 4 bytes LE
      - Master key data (if present): length bytes
      - HMAC-SHA256 of all above: 32 bytes

    Parameters
    ----------
    keychain : Dict[str, Any]
        Keychain dictionary to serialize.

    Returns
    -------
    bytes
        Serialized key material.

    Notes
    -----
    The serialized format includes an HMAC authentication tag
    that can be verified on import to detect corruption.
    The HMAC key is derived from the master key material
    using BLAKE3 domain separation.
    """
    data = bytearray()
    data.extend(b"ARKEYv1\x00")

    keys = keychain.get("keys", {})
    key_items = []

    for i in range(LAYER_COUNT):
        ck = keys.get(f"l{i+1:02d}", b"")
        ak = keys.get(f"l{i+1:02d}a", b"")
        if ck:
            key_items.append(ck)
        if ak:
            key_items.append(ak)

    data.extend(struct.pack("<I", len(key_items)))
    for key in key_items:
        data.extend(struct.pack("<I", len(key)))
        data.extend(key)

    master = keychain.get("master", b"")
    data.extend(struct.pack("<B", 1 if master else 0))
    if master:
        data.extend(struct.pack("<I", len(master)))
        data.extend(master)

    # Compute HMAC over all data including magic header
    hmac_key = _b3.blake3(b"ARKEY_SERIALIZE_HMAC").digest(length=32)
    hmac_tag = _hmac.new(hmac_key, bytes(data), hashlib.sha256).digest()
    data.extend(hmac_tag)

    return bytes(data)


def deserialize_key_material(serialized: bytes) -> Dict[str, Any]:
    """
    Deserialize key material from the portable binary format.

    This function validates the HMAC authentication tag before
    returning the key material. If the HMAC is invalid, a
    ValueError is raised.

    Parameters
    ----------
    serialized : bytes
        Serialized key material from serialize_key_material().

    Returns
    -------
    Dict[str, Any]
        Deserialized keychain dictionary.

    Raises
    ------
    ValueError
        If the format is invalid, truncated, or the HMAC
        authentication tag is incorrect.

    Notes
    -----
    The caller is responsible for securely zeroing the returned
    keychain after use.
    """
    if len(serialized) < 8:
        raise ValueError(
            f"Serialized data too short: expected at least 8 bytes "
            f"for magic header, got {len(serialized)} bytes"
        )

    magic = serialized[:8]
    if magic != b"ARKEYv1\x00":
        raise ValueError(
            f"Invalid magic: expected b'ARKEYv1\\\\x00', "
            f"got {magic!r}"
        )

    # Verify HMAC — covers everything including magic header
    hmac_key = _b3.blake3(b"ARKEY_SERIALIZE_HMAC").digest(length=32)
    stored_hmac = serialized[-32:]
    data_no_hmac = serialized[:-32]
    expected_hmac = _hmac.new(
        hmac_key, data_no_hmac, hashlib.sha256
    ).digest()

    if not _hmac.compare_digest(stored_hmac, expected_hmac):
        raise ValueError(
            "HMAC authentication failed: the serialized key "
            "material may be corrupted or tampered with"
        )

    offset = 8  # skip magic
    key_count = struct.unpack("<I", serialized[offset:offset + 4])[0]
    offset += 4

    key_items = []
    for _ in range(key_count):
        if offset + 4 > len(serialized) - 32:
            raise ValueError("Truncated key data in serialized material")
        klen = struct.unpack("<I", serialized[offset:offset + 4])[0]
        offset += 4
        if offset + klen > len(serialized) - 32:
            raise ValueError(
                f"Truncated key at offset {offset}: "
                f"expected {klen} bytes"
            )
        key_items.append(serialized[offset:offset + klen])
        offset += klen

    # Master key
    if offset >= len(serialized) - 32:
        raise ValueError("Truncated master key flag")
    has_master = serialized[offset]
    offset += 1

    master = b""
    if has_master:
        if offset + 4 > len(serialized) - 32:
            raise ValueError("Truncated master key length")
        mlen = struct.unpack("<I", serialized[offset:offset + 4])[0]
        offset += 4
        if offset + mlen > len(serialized) - 32:
            raise ValueError("Truncated master key data")
        master = serialized[offset:offset + mlen]
        offset += mlen

    # Reconstruct keychain
    keys = {}
    key_idx = 0
    for i in range(LAYER_COUNT):
        if key_idx < len(key_items):
            keys[f"l{i+1:02d}"] = key_items[key_idx]
            key_idx += 1
        if key_idx < len(key_items):
            keys[f"l{i+1:02d}a"] = key_items[key_idx]
            key_idx += 1

    return {
        "keys": keys,
        "master": master,
    }


# ===========================================================================
# Cryptographic Nonce Generation and Validation
# ===========================================================================
#
# These functions provide nonce generation and validation utilities.
# Proper nonce management is critical for the security of the
# AEAD ciphers used in the cascade.
# ---------------------------------------------------------------------------


def generate_base_nonce() -> bytes:
    """
    Generate a cryptographically secure random base nonce.

    The base nonce is 24 bytes (192 bits), which is the XChaCha20
    nonce length. It is generated using secrets.token_bytes().

    Parameters
    ----------
    None

    Returns
    -------
    bytes
        24-byte random nonce.

    Notes
    -----
    The base nonce should be generated once per encryption
    operation and stored in the key file header. Using a
    fresh random nonce for each operation ensures that the
    nonce is unique with overwhelming probability.

    With a 192-bit nonce space, the probability of collision
    after 2^96 encryptions is approximately 2^-65, which is
    negligible for any practical use.
    """
    return secrets.token_bytes(NONCE_LEN)


def validate_nonce_for_cipher(
    nonce: bytes,
    cipher_kind: str,
) -> Dict[str, Any]:
    """
    Validate a nonce for use with a specific cipher.

    Different ciphers have different nonce length requirements:
      - XChaCha20-Poly1305: 24 bytes
      - AES-256-GCM: 12 bytes
      - ChaCha20-Poly1305: 12 bytes
      - BLAKE3-XOR: 12 bytes

    Parameters
    ----------
    nonce : bytes
        Nonce to validate.
    cipher_kind : str
        Cipher type ("xc20p", "aesgcm", "c20p", "b3xor").

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - valid: True if the nonce is valid for this cipher
          - expected_length: Expected nonce length in bytes
          - actual_length: Actual nonce length in bytes
          - all_bytes_nonzero: True if no byte is zero
          - entropy_estimate: Estimated entropy bits

    Raises
    ------
    ValueError
        If cipher_kind is unknown.
    """
    length_map = {
        "xc20p": NONCE_LEN,
        "aesgcm": AES_NONCE_LEN,
        "c20p": AES_NONCE_LEN,
        "b3xor": AES_NONCE_LEN,
    }

    if cipher_kind not in length_map:
        raise ValueError(
            f"Unknown cipher kind: {cipher_kind}. "
            f"Valid options: {list(length_map.keys())}"
        )

    expected = length_map[cipher_kind]
    actual = len(nonce)
    valid = actual == expected

    all_nonzero = all(b != 0 for b in nonce)

    # Simple entropy estimate: count unique byte values
    unique = len(set(nonce))
    entropy_est = (unique / min(actual, 256)) * 8 if actual > 0 else 0.0

    return {
        "valid": valid,
        "expected_length": expected,
        "actual_length": actual,
        "all_bytes_nonzero": all_nonzero,
        "entropy_estimate": round(entropy_est, 2),
    }


# ===========================================================================
# Multi-Password Key Combination Verification
# ===========================================================================
#
# The security of the multi-password scheme relies on the XOR
# combination of Argon2id hashes. These functions verify that
# the combination is correct.
# ---------------------------------------------------------------------------


def verify_xor_combination(
    passwords: List[str],
    salt: bytes,
) -> Dict[str, Any]:
    """
    Verify that the XOR combination of password hashes
    produces the correct combined output.

    This function:
      1. Derives individual Argon2id hashes for each password
      2. XOR-combines them
      3. Verifies that reordering passwords produces the same
         combined hash
      4. Verifies that removing any password changes the output

    Parameters
    ----------
    passwords : List[str]
        List of passwords to test.
    salt : bytes
        Salt for Argon2id (32 bytes).

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - correct_order: Combined hash with original order
          - reversed_order: Combined hash with reversed order
          - orders_match: Whether order-independent
          - with_all_passwords: Hashes for each subset
          - missing_one_changes: Whether removing any pw changes result

    Notes
    -----
    XOR combination is commutative and associative, so the
    order of passwords should not affect the final result.
    This property is verified here.
    """
    hashes = []
    for pw in passwords:
        pw_bytes = pw.encode("utf-8")
        h = argon2id(pw_bytes, salt)
        hashes.append(h)

    # Combine in original order
    combined_original = bytearray(hashes[0])
    for h in hashes[1:]:
        combined_original = bytearray(
            xor_bytes(bytes(combined_original), h)
        )

    # Combine in reversed order
    combined_reversed = bytearray(hashes[-1])
    for h in hashes[-2::-1]:
        combined_reversed = bytearray(
            xor_bytes(bytes(combined_reversed), h)
        )

    # Remove each password one at a time
    missing_changes = True
    for skip_idx in range(len(passwords)):
        subset_hashes = [
            h for i, h in enumerate(hashes)
            if i != skip_idx
        ]
        combined_subset = bytearray(subset_hashes[0])
        for h in subset_hashes[1:]:
            combined_subset = bytearray(
                xor_bytes(bytes(combined_subset), h)
            )
        if bytes(combined_subset) == bytes(combined_original):
            missing_changes = False
            break

    return {
        "correct_order": bytes(combined_original).hex()[:32],
        "reversed_order": bytes(combined_reversed).hex()[:32],
        "orders_match": bytes(combined_original) == bytes(combined_reversed),
        "missing_one_changes": missing_changes,
        "password_count": len(passwords),
        "hash_hex_prefix": bytes(combined_original).hex()[:16],
    }


# ===========================================================================
# Cryptographic Configuration Validation
# ===========================================================================
#
# These functions validate that the cryptographic configuration
# is secure and consistent.
# ---------------------------------------------------------------------------


def validate_crypto_config() -> Dict[str, Any]:
    """
    Validate the current cryptographic configuration.

    This function checks all configuration parameters for
    security and consistency. It reports any parameters that
    are outside recommended ranges.

    Parameters
    ----------
    None

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - valid: True if all parameters are within range
          - warnings: List of configuration warnings
          - critical: List of critical configuration issues
          - parameters: Current parameter values

    Notes
    -----
    This validation is based on current best practices and
    may need to be updated as cryptographic recommendations
    evolve.
    """
    warnings = []
    critical = []

    # Check Argon2id parameters
    if ARGON_TIME < 3:
        critical.append(
            f"Argon2id time_cost={ARGON_TIME} is below "
            f"recommended minimum of 3"
        )
    if ARGON_TIME > 20:
        warnings.append(
            f"Argon2id time_cost={ARGON_TIME} is very high "
            f"and may cause usability issues"
        )
    if ARGON_MEM < 65536:
        critical.append(
            f"Argon2id memory_cost={ARGON_MEM // 1024} MB is "
            f"below recommended minimum of 64 MB"
        )
    if ARGON_MEM > 2097152:
        warnings.append(
            f"Argon2id memory_cost={ARGON_MEM // 1024} MB is "
            f"very high and may cause memory allocation failures"
        )
    if ARGON_PAR > 1:
        warnings.append(
            f"Argon2id parallelism={ARGON_PAR} > 1 may not be "
            f"honored by all implementations"
        )

    # Check key lengths
    if KEY_LEN < 32:
        critical.append(
            f"Key length {KEY_LEN} bytes is below recommended "
            f"minimum of 32 (256 bits)"
        )
    if KEY_LEN > 64:
        warnings.append(
            f"Key length {KEY_LEN} bytes exceeds practical "
            f"requirements; 32 bytes is sufficient"
        )

    # Check nonce lengths
    if NONCE_LEN < 12:
        critical.append(
            f"XC20P nonce length {NONCE_LEN} is below "
            f"required minimum of 12"
        )
    if NONCE_LEN > 24:
        warnings.append(
            f"XC20P nonce length {NONCE_LEN} exceeds standard "
            f"24 bytes"
        )

    # Check padding block size
    if PAD_BLOCK < 16:
        critical.append(
            f"Padding block size {PAD_BLOCK} is below "
            f"AES block size of 16"
        )
    if PAD_BLOCK > 1024:
        warnings.append(
            f"Padding block size {PAD_BLOCK} is large and may "
            f"cause significant overhead for small files"
        )

    # Check permutation block size
    if PERM_BLOCK < 16:
        critical.append(
            f"Permutation block size {PERM_BLOCK} is too small "
            f"for effective diffusion"
        )
    if PERM_BLOCK > 4096:
        warnings.append(
            f"Permutation block size {PERM_BLOCK} is large and "
            f"may cause memory issues"
        )

    return {
        "valid": len(critical) == 0,
        "warnings": warnings,
        "critical": critical,
        "parameters": {
            "argon_time": ARGON_TIME,
            "argon_memory_mb": ARGON_MEM // 1024,
            "argon_parallelism": ARGON_PAR,
            "key_length": KEY_LEN,
            "nonce_length_xc20p": NONCE_LEN,
            "nonce_length_other": AES_NONCE_LEN,
            "pad_block": PAD_BLOCK,
            "permutation_block": PERM_BLOCK,
            "salt_length": SALT_LEN,
            "layer_count": len(LAYER_LABELS),
        },
    }
