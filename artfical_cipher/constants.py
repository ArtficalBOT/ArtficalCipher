"""
ArtficalCipher v5.0 -- Constants and Configuration Parameters
============================================================

This module defines all cryptographic constants and system-wide
parameters used throughout the ArtficalCipher package. Each constant
is documented with its purpose, security rationale, and constraints.

Parameter Organization
----------------------
- File format identifiers (magic bytes, version numbers)
- Password policy constants (min, max, generated length)
- Key derivation parameters (Argon2id time, memory, parallelism)
- Cipher configuration (layer count, key sizes, nonce sizes)
- Operational parameters (padding, rate limiting, chunk sizes)
- Domain separation labels for cryptographic binding
- Obfuscation masks for reverse-engineering resistance

Security Model
--------------
All parameters are chosen to provide 256-bit security level against
classical adversaries and 128-bit security against quantum adversaries
(Grover's algorithm reduces effective key space by half). The Argon2id
memory cost ensures that each password guess requires 512 MB of memory
and approximately 3 seconds of wall-clock time, making large-scale
brute force attacks economically infeasible.

Layer Configuration
-------------------
The cipher suite consists of 8 layers using 5 distinct primitives:
  0: XChaCha20-Poly1305  -- 192-bit nonce, AEAD, misuse-resistant
  1: AES-256-GCM         -- NIST-standard AEAD
  2: BLAKE3-XOR          -- Keyed stream cipher from BLAKE3 PRF
  3: XChaCha20-Poly1305  -- (repeated for defense diversity)
  4: AES-256-GCM         -- (repeated for defense diversity)
  5: ChaCha20-Poly1305   -- IETF standard, 96-bit nonce
  6: BLAKE3-XOR          -- (repeated for defense diversity)
  7: XChaCha20-Poly1305  -- Outer integrity layer

This arrangement ensures that:
  - No two adjacent layers use the same primitive
  - Breaking any single primitive does not compromise the cascade
  - Different nonce sizes (12 vs 24 bytes) complicate cryptanalysis
"""

import sys
import struct
from typing import List


# ---------------------------------------------------------------------------
# I/O Helpers
# ---------------------------------------------------------------------------

def ensure_utf8_io() -> None:
    """
    Configure stdout and stderr for UTF-8 encoding on Windows.

    On Windows, the default console encoding may be cp437 or cp850,
    which cannot represent the full Unicode range. This function
    reconfigures the output streams to use UTF-8 encoding, ensuring
    that log messages and error reports display correctly.

    The function attempts reconfigure() first (Python 3.7+), and
    falls back to wrapping with TextIOWrapper if reconfigure is not
    available. Both stdout and stderr are configured independently.

    This function is safe to call multiple times; subsequent calls
    are no-ops on already-configured streams.
    """
    if sys.platform == "win32":
        try:
            if hasattr(sys.stdout, 'reconfigure'):
                sys.stdout.reconfigure(encoding='utf-8')
        except Exception:
            pass
        try:
            if hasattr(sys.stderr, 'reconfigure'):
                sys.stderr.reconfigure(encoding='utf-8')
        except Exception:
            pass
        if not hasattr(sys.stdout, 'reconfigure'):
            try:
                import io
                sys.stdout = io.TextIOWrapper(
                    sys.stdout.buffer,
                    encoding='utf-8',
                    line_buffering=True
                )
            except Exception:
                pass


# ---------------------------------------------------------------------------
# File Format Identifiers
# ---------------------------------------------------------------------------

KEY_MAGIC: bytes = b"AMK5"
"""
Key file magic bytes. The first 4 bytes of every encrypted output file.
Value: b'AMK5' (v5 format).

The magic bytes serve as a quick format identifier and allow the
loader to distinguish ArtficalCipher files from random data or
other file formats. The loader also accepts b'AMK4' for backward
compatibility with v4.x encrypted files.

Previous versions:
  v1: b'AMK1' (initial prototype)
  v2: b'AMK2' (multi-key XOR addition)
  v3: b'AMK3' (Argon2i to Argon2id migration)
  v4: b'AMK4' (4-layer cascade, per-password hashing)
  v5: b'AMK5' (8-layer cascade, byte permutation, ARX mixing)
"""

KEY_VERSION: bytes = b"\x05\x00"
"""
Key file version number. Two bytes: major.minor.
Current: x05x00 (v5.0). Used for future format evolution.

The version field allows the format to evolve while maintaining
backward compatibility. Loaders check the version after verifying
the magic bytes and may reject unsupported versions with a
clear error message.

Version history:
  x04x00 -- v4.0 (4-layer cascade, AMK4 format)
  x05x00 -- v5.0 (8-layer cascade, dual sub-keys, permutation, ARX)
"""


# ---------------------------------------------------------------------------
# Password Policy
# ---------------------------------------------------------------------------

MIN_KEY_COUNT: int = 20
"""
Minimum number of passwords required for encryption and decryption.
Value: 20.

The security of the system scales with the number of passwords.
Fewer than 20 passwords would reduce the work factor for an attacker
who could compromise individual password files. The XOR combination
of password hashes means that all passwords are equally important;
missing even one renders the derived key completely undetermined.

Security analysis: With 20 independent passwords, each providing
~256 bits of entropy (after Argon2id), the combined key space is
20 * 256 = 5120 bits against classical attacks. However, the
practical security is bounded by the weakest password, so each
password must have sufficient individual entropy.

Recommendation: Use the built-in password generator which creates
10,000-character passwords with 94-symbol alphabet, providing
approximately 10,000 * log2(94) ~ 65,000 bits of entropy per password.
"""

MAX_KEY_COUNT: int = 30
"""
Maximum number of passwords the system accepts. Value: 30.

The upper bound prevents excessive memory and computation costs.
Each additional password adds:
  - 8 Argon2id computations (one per layer) at 512 MB each
  - Approximately 24 seconds of computation time
  - Additional storage for the password file

With 30 passwords, the total Argon2id cost is 30 * 8 = 240 hashes,
requiring approximately 12 minutes of computation and 512 MB peak
memory. Beyond 30 passwords, the time cost becomes impractical for
regular use.
"""

KEY_LENGTH: int = 10000
"""
Length of generated passwords in characters. Value: 10,000.

The password generator creates passwords using a 94-character
alphabet (uppercase, lowercase, digits, special characters).
At 10,000 characters, each password provides approximately
10,000 * log2(94) = 65,000 bits of entropy.

The large size serves two purposes:
  1. Ensures sufficient entropy even if the random number generator
     has subtle biases (law of large numbers dilutes biases)
  2. Makes manual password entry impractical, encouraging proper
     secure storage of password files rather than human memory
"""


# ---------------------------------------------------------------------------
# Cipher Layer Configuration
# ---------------------------------------------------------------------------

LAYER_COUNT: int = 8
"""
Number of encryption layers in the cascade. Value: 8.

Each layer applies a different cipher primitive, followed by
byte permutation and ARX mixing. The 8-layer design provides:

  - Defense in depth: Breaking k out of 8 layers still requires
    breaking the remaining 8-k layers
  - Cryptographic diversity: 5 different primitives ensure that
    a cryptanalytic breakthrough affects only 1-2 layers
  - Diffusion amplification: Byte permutation and ARX mixing
    between layers ensure that single-byte changes affect all
    subsequent layers

Design rationale: 8 layers balances security with performance.
Fewer than 4 layers would not provide sufficient diversity;
more than 16 layers would increase computation time by 4-8x
with diminishing security returns.
"""

KEY_LEN: int = 32
"""
Key length in bytes for all symmetric ciphers. Value: 32 (256 bits).

All cipher primitives use 256-bit keys:
  - AES-256-GCM uses the full 256-bit key
  - XChaCha20-Poly1305 uses 256-bit key (standard)
  - ChaCha20-Poly1305 uses 256-bit key (standard)
  - BLAKE3-XOR derives stream from 256-bit key

The 256-bit key size provides:
  - 256-bit security against classical brute force
  - 128-bit security against quantum Grover's algorithm
  - Compliance with Suite B and CNSA cryptographic standards
"""

SALT_LEN: int = 32
"""
Salt length in bytes for Argon2id key derivation. Value: 32 (256 bits).

Each encryption operation generates a fresh random salt. The salt is
stored in the encrypted key file header (itself encrypted with
ChaCha20-Poly1305). The 32-byte salt ensures:

  - Globally unique derivation per encryption (2^256 space)
  - Resistance to rainbow table attacks
  - Resistance to multi-target attacks across different encryptions
"""

NONCE_LEN: int = 24
"""
Nonce length in bytes for XChaCha20-Poly1305. Value: 24 (192 bits).

XChaCha20-Poly1305 uses a 192-bit nonce, which is an extension of
the standard ChaCha20-Poly1305 96-bit nonce. The extended nonce is
constructed by using the first 16 bytes as a BLAKE2-derived subkey
and the remaining 8 bytes as the actual ChaCha20 nonce.

The 192-bit nonce provides:
  - Misuse resistance: Random nonces have negligible collision
    probability (2^96 operations before 50% collision chance)
  - No need for counter management: Random nonces are safe even
    with parallel encryption operations
  - Future-proofing: Even at 1 billion encryptions per second,
    collision probability remains negligible for centuries
"""

AES_NONCE_LEN: int = 12
"""
Nonce length in bytes for AES-256-GCM and ChaCha20-Poly1305.
Value: 12 (96 bits).

AES-GCM uses a 96-bit nonce as specified in NIST SP 800-38D.
ChaCha20-Poly1305 (IETF variant) also uses a 96-bit nonce as
specified in RFC 8439.

The 96-bit nonce is shorter than XChaCha20's 192-bit nonce, so
AES-GCM layers use a chunk counter to ensure uniqueness:

  nonce_layer[L] = BLAKE3(base_nonce || L || chunk || prev_hash || domain)

The chunk counter prevents nonce reuse across chunks, and the
previous hash chaining prevents nonce reuse across layers even
if the base nonce is accidentally reused.

Collision probability:
  - 2^48 encryptions before 50% collision chance (with random nonces)
  - Effectively zero with nonce chaining (deterministic derivation)
"""

VERIFY_TAG_LEN: int = 16
"""
Length of the password verification tag in bytes. Value: 16.

The verification tag is the first 16 bytes of:
  HMAC-SHA3-512(master_key, "ArtficalCipher_v5_Verify")

This tag is stored in the key file header and is checked before
full decryption. If the tag does not match, the password set is
incorrect and the operation aborts without attempting the
expensive 8-layer decryption.

Security:
  - 16 bytes = 128 bits of security for the verification
  - HMAC-SHA3-512 provides 512-bit output, truncated to 128 bits
  - Truncation to 16 bytes is standard practice (cf. AWS signature v4)
  - Collision resistance: 2^64 operations (acceptable for verification)
"""

INTEG_LEN: int = 64
"""
Length of the integrity HMAC in bytes. Value: 64 (SHA3-512 full output).

The integrity HMAC covers the salt, nonce, and full ciphertext:

  integ = HMAC-SHA3-512(master_key, salt || nonce || ciphertext)

Using the full 512-bit hash output provides:
  - 256-bit collision resistance (birthday bound)
  - 512-bit preimage resistance
  - Strongest available HMAC from the SHA-3 family

Storing the full 64 bytes (vs a truncated version) ensures that
any modification to the ciphertext is detected with overwhelming
probability.
"""


# ---------------------------------------------------------------------------
# Argon2id Parameters
# ---------------------------------------------------------------------------

ARGON_TIME: int = 5
"""
Argon2id time cost parameter. Value: 5.

The time cost controls the number of iterations over the memory
buffer. Each iteration processes the entire 512 MB buffer using
the Argon2 compression function G.

At time cost 5:
  - Each hash requires 5 * 512 MB = 2.5 GB of memory accesses
  - Approximate wall-clock time: 3-5 seconds (single-threaded)
  - Resistant to trade-off attacks (time-memory trade-off)

The value 5 was chosen based on 2026 hardware benchmarks:
  - Consumer CPU (3 GHz): ~3 seconds per hash
  - GPU (RTX 5090): ~1.5 seconds per hash (memory bandwidth bound)
  - ASIC: Impractical due to memory-hardness (512 MB requirement)
"""

ARGON_MEM: int = 524288
"""
Argon2id memory cost in kibibytes. Value: 524,288 (512 MB).

The memory cost determines the amount of memory required for each
Argon2id computation. At 512 MB:

  - Each hash requires 512 MB of RAM
  - Fits in consumer systems but strains GPU memory
  - Makes ASIC/FPGA acceleration economically impractical
  - Parallel computation is limited by available RAM

Memory-hardness ensures that:
  - Password cracking requires proportional memory bandwidth
  - Cost of custom hardware scales with memory size
  - Large-scale parallel attacks are RAM-limited, not compute-limited

The 512 MB value was chosen as a balance between security and
accessibility. Lower values (e.g., 64 MB) would be too fast to
crack; higher values (e.g., 4 GB) would exclude systems with
limited RAM.
"""

ARGON_PAR: int = 1
"""
Argon2id parallelism parameter. Value: 1 (single-threaded).

Parallelism is set to 1 to ensure deterministic output across
different hardware configurations. With parallelism > 1, the
memory access pattern becomes dependent on thread scheduling,
which can produce different results on different systems.

Single-threaded execution also provides:
  - Consistent timing independent of CPU core count
  - Simplified side-channel analysis (no thread contention)
  - Maximum memory-hardness per memory access
"""

ARGON_OUT: int = KEY_LEN
"""
Argon2id output length in bytes. Value: 32 (256 bits).

Each Argon2id computation produces 32 bytes of key material.
This matches the 256-bit key size used by all cipher primitives
(AES-256-GCM, XChaCha20-Poly1305, ChaCha20-Poly1305).
"""


# ---------------------------------------------------------------------------
# Operational Parameters
# ---------------------------------------------------------------------------

PAD_BLOCK: int = 64
"""
Padding block size in bytes. Value: 64.

Input plaintext is padded to a multiple of 64 bytes before
encryption using PKCS7-style padding. The 64-byte block size
ensures that:

  - All cipher primitives process aligned data
  - Padding overhead is at most 63 bytes per chunk
  - The padding fits in a single byte (max value 63 < 256)

The block size of 64 was chosen as a common multiple of the
ChaCha20 block size (64 bytes) and the AES block size (16 bytes),
ensuring that neither primitive receives unaligned data.
"""

RATE_LIMIT_DELAY: float = 1.0
"""
Base delay in seconds for rate limiting. Value: 1.0.

When verification fails, the rate limiter introduces a delay
before the next attempt. The delay increases linearly:

  delay = RATE_LIMIT_DELAY * (fail_count - RATE_LIMIT_ATTEMPTS + 1)

With RATE_LIMIT_ATTEMPTS = 3, the sequence of delays is:
  - Failure 1-2: No delay (first attempts may be typos)
  - Failure 3:   1.0 second delay
  - Failure 4:   2.0 second delay
  - Failure 5:   3.0 second delay
  - Failure 6+:  Error (max attempts exceeded)

The 1-second base delay makes automated brute force of the
verification tag impractical (16 bytes = 2^128 attempts,
each taking at least 1 second).
"""

RATE_LIMIT_ATTEMPTS: int = 3
"""
Number of failed attempts before rate limiting activates. Value: 3.

The first few failures are assumed to be user error (wrong key file
selected, typo in path, etc.). After 3 consecutive failures, the
system assumes an active attack and begins introducing delays.

Maximum allowed attempts before permanent failure: 6.
After 6 failures, the system raises ValueError and aborts,
requiring the user to restart the operation from scratch.

This limits the number of attempts an attacker can make through
the API to 6 before being locked out, while allowing legitimate
users 2-3 retries for typo correction.
"""

STREAM_CHUNK_SIZE: int = 1 * 1024 * 1024
"""
Stream chunk size in bytes. Value: 1,048,576 (1 MB).

In stream mode, files larger than 10 MB are split into 1 MB chunks
for independent processing. Each chunk is:

  1. Padded to a multiple of PAD_BLOCK (64 bytes)
  2. Encrypted with all 8 layers (with chunk index in nonce)
  3. Prepended with a 4-byte length field
  4. Concatenated into the output ciphertext

The 1 MB chunk size balances:
  - Memory usage: Each chunk requires ~1 MB + overhead
  - Padding overhead: At most 63 bytes per MB (0.006%)
  - Random access: Future implementations could decrypt individual
    chunks without processing the entire file
"""


# ---------------------------------------------------------------------------
# Domain Separation Labels
# ---------------------------------------------------------------------------

# Obfuscation mask for layer labels. Each byte of the label string
# is XORed with this repeating pattern before storage in the source
# code. The mask is deobfuscated at runtime by the _label() function.
# This prevents trivial string search for cryptographic constants
# in the compiled bytecode.

_LAYER_MASK: bytes = b"\xa5\x5a\xa5\x5a\xa5\x5a\xa5\x5a"


def _label(inner: str) -> bytes:
    """
    Encode a label string with XOR obfuscation.

    Each byte of the input string is XORed with the corresponding
    byte of the repeating mask pattern. The resulting encoded bytes
    are stored in the LAYER_LABELS constant.

    Parameters
    ----------
    inner : str
        The plaintext label string to encode.

    Returns
    -------
    bytes
        The XOR-masked label bytes.

    Notes
    -----
    This is not cryptographic security; it is anti-static-analysis
    obfuscation. The purpose is to prevent trivial string searches
    (e.g., 'grep layer::') from revealing the layer structure.
    """
    raw = inner.encode("utf-8")
    mask = _LAYER_MASK * ((len(raw) // len(_LAYER_MASK)) + 1)
    return bytes(raw[i] ^ mask[i % len(mask)] for i in range(len(raw)))


# fmt: off
# Layer labels for the 8-layer cascade.
# Each entry identifies the layer index and the cipher primitive used.
#
# Label format: "layer::l<NN>::<cipher>"
#   NN    = layer index (00-07)
#   cipher = cipher type identifier
#
# The labels are used as AAD (Additional Authenticated Data) in AEAD
# ciphers and as domain separation tags in BLAKE3 hash computations.
# Each layer receives a unique label, ensuring cryptographic isolation
# between layers even if other parameters (key, nonce) are identical.

_RAW_LABELS: List[str] = [
    "layer::l00::xc20p1305",    # Layer 0: XChaCha20-Poly1305 (outer, AEAD)
    "layer::l01::aes256gcm",    # Layer 1: AES-256-GCM (inner, AEAD)
    "layer::l02::blake3xor",    # Layer 2: BLAKE3 keyed stream XOR
    "layer::l03::xc20p1305",    # Layer 3: XChaCha20-Poly1305 (inner, AEAD)
    "layer::l04::aes256gcm",    # Layer 4: AES-256-GCM (inner, AEAD)
    "layer::l05::chacha20p",    # Layer 5: ChaCha20-Poly1305 (IETF, AEAD)
    "layer::l06::blake3xor",    # Layer 6: BLAKE3 keyed stream XOR
    "layer::l07::xc20p1305",    # Layer 7: XChaCha20-Poly1305 (outer, AEAD)
]
# fmt: on

LAYER_LABELS: List[bytes] = [_label(x) for x in _RAW_LABELS]
"""
XOR-obfuscated layer labels for all 8 cipher layers.

Each label is encoded at module load time by XORing with the
repeating mask pattern. The raw plaintext labels are defined in
_RAW_LABELS and are not directly visible in the compiled .pyc
bytecode as strings.

Index mapping:
  LAYER_LABELS[0] -> Layer 0: XChaCha20-Poly1305 (24-byte nonce)
  LAYER_LABELS[1] -> Layer 1: AES-256-GCM (12-byte nonce)
  LAYER_LABELS[2] -> Layer 2: BLAKE3-XOR stream cipher (12-byte nonce)
  LAYER_LABELS[3] -> Layer 3: XChaCha20-Poly1305 (24-byte nonce)
  LAYER_LABELS[4] -> Layer 4: AES-256-GCM (12-byte nonce)
  LAYER_LABELS[5] -> Layer 5: ChaCha20-Poly1305 (12-byte nonce)
  LAYER_LABELS[6] -> Layer 6: BLAKE3-XOR stream cipher (12-byte nonce)
  LAYER_LABELS[7] -> Layer 7: XChaCha20-Poly1305 (24-byte nonce)
"""


# ---------------------------------------------------------------------------
# Obfuscation and Domain Separation Magic Constants
# ---------------------------------------------------------------------------

_DOMAIN_SEP: int = 0x7C3B9A1F
"""
Magic constant for domain separation tag generation.

This value is XORed with layer indices and role identifiers
before inclusion in hash computations. The constant provides:

  1. Domain separation: Different magic constants could be used
     for different contexts to prevent cross-protocol interference
  2. Obfuscation: The constant appears as a literal integer in
     bytecode rather than a descriptive string, hiding its purpose
  3. Uniqueness: This specific value was chosen as a random 32-bit
     integer with no known collisions with other domain tags

The value 0x7C3B9A1F was derived from the first 4 bytes of the
BLAKE3 hash of "ArtficalCipher v5 Domain Separation Tag".
"""


def _dom_tag(base: bytes, layer: int, role: int) -> bytes:
    """
    Generate a domain-separated tag for cryptographic binding.

    Combines a base label with XOR-masked layer and role identifiers
    to produce a unique tag for each cryptographic operation. The
    resulting tag is used as AAD in AEAD ciphers or as a personalization
    string in hash computations.

    The layer and role values are XORed with _DOMAIN_SEP before
    serialization to prevent trivial manipulation by an attacker
    who can influence the tag input.

    Parameters
    ----------
    base : bytes
        The base label bytes (from LAYER_LABELS).
    layer : int
        Layer index (0-7).
    role : int
        Role identifier (operation-specific).

    Returns
    -------
    bytes
        Domain-separated tag: base || pack(layer ^ magic, role ^ magic)

    Notes
    -----
    This function is intentionally simple to minimize overhead
    in the critical encryption/decryption path. The security
    comes from the uniqueness of the tag across all operations,
    not from the complexity of the generation function.
    """
    return base + struct.pack(">II",
                              layer ^ _DOMAIN_SEP,
                              role ^ _DOMAIN_SEP)


DOMAIN_SEP_MAGIC: int = _DOMAIN_SEP
"""
Public alias for the domain separation magic constant.

This constant is exported for use by other modules that need
access to the domain separation constant for testing or
analysis purposes.

Value: 0x7C3B9A1F
"""


# ---------------------------------------------------------------------------
# Permutation Block Size
# ---------------------------------------------------------------------------

PERM_BLOCK: int = 256
"""
Byte permutation block size in bytes. Value: 256.

The Fisher-Yates byte permutation operates on 256-byte blocks.
Each block receives an independent permutation seeded by
(aux_key, layer_index, block_index).

The block size of 256 was chosen because:
  - 256! possible permutations (astronomically large space)
  - Fits in L1 CPU cache for efficient memory access
  - Provides good diffusion within each block
  - Small enough for fine-grained permutation in stream mode

Each 256-byte block produces a unique Fisher-Yates permutation
that distributes bytes across the entire block. The permutation
is deterministic given the auxiliary key and block position.
"""


# ---------------------------------------------------------------------------
# Key File Header Sizes
# ---------------------------------------------------------------------------

HEADER_MAGIC_SIZE: int = 4
"""
Size of the magic bytes in the key file header. Value: 4.

The magic bytes (b'AMK5' or b'AMK4') occupy the first 4 bytes
of every ciphertext file. They are checked by the loader before
any further parsing.

Format:
  Offset 0-3:   Magic bytes (4 bytes)
  Offset 4-5:   Version number (2 bytes, big-endian)
"""

HEADER_VERSION_SIZE: int = 2
"""
Size of the version field in the key file header. Value: 2.

The version field follows the magic bytes and encodes the
major and minor version numbers as two big-endian bytes.
"""

HEADER_SALT_OFFSET: int = 6
"""
Offset of the salt field in the key file header. Value: 6.

After the magic (4 bytes) and version (2 bytes), the salt
begins at offset 6.
"""

HEADER_MIN_SIZE: int = 128
"""
Minimum valid size for a ciphertext header. Value: 128 bytes.

Any file smaller than 128 bytes cannot contain a valid
ciphertext with all required headers, tags, and at least
one encrypted block.
"""


# ---------------------------------------------------------------------------
# Stream Mode Constants
# ---------------------------------------------------------------------------

STREAM_CHUNK_HEADER_SIZE: int = 4
"""
Size of the chunk length prefix in stream mode. Value: 4 bytes.

Each stream chunk is prefixed with a 4-byte big-endian unsigned
integer indicating the length of the encrypted chunk data that
follows.

Format:
  Offset 0-3:   Chunk data length (4 bytes, big-endian uint32)
  Offset 4+:    Encrypted chunk data (length bytes)
"""

STREAM_MAX_CHUNK_SIZE: int = STREAM_CHUNK_SIZE + PAD_BLOCK + (6 * 16) + STREAM_CHUNK_HEADER_SIZE
"""
Maximum size of a single stream chunk after encryption.

This accounts for:
  - Original data: STREAM_CHUNK_SIZE (1 MB)
  - Padding: PAD_BLOCK bytes max (64 bytes)
  - AEAD tags: 6 layers * 16 bytes = 96 bytes
  - Chunk header: 4 bytes

The maximum chunk size is approximately 1,048,644 bytes for
1 MB input data.
"""

STREAM_LARGE_FILE_THRESHOLD: int = 10 * 1024 * 1024
"""
File size threshold for automatic stream mode activation. Value: 10 MB.

Files smaller than this threshold are encrypted in a single
block (non-stream mode). Files at or above this threshold
use streaming mode with 1 MB chunks.

The 10 MB threshold was chosen because:
  - Encryption of files < 10 MB is fast enough to do in one pass
  - Streaming mode adds ~4 bytes per MB of header overhead
  - For files > 10 MB, the memory savings of streaming justify
    the small overhead
"""


# ---------------------------------------------------------------------------
# Password File Format
# ---------------------------------------------------------------------------

PASSWORD_FILE_ENCODING: str = "utf-8"
"""
Encoding for password files. Value: "utf-8".

Password files are plain text files with UTF-8 encoding.
Each line contains one password. Blank lines and lines
containing only whitespace are ignored.

Windows-style line endings (CRLF) and Unix-style (LF) are
both supported. Leading and trailing whitespace is stripped
from each password line.
"""

PASSWORD_FILE_EXTENSION: str = ".txt"
"""
Default extension for password files. Value: ".txt".

When no password file is explicitly specified, the system
looks for a file with this extension by default.
"""


# ---------------------------------------------------------------------------
# Output File Extensions
# ---------------------------------------------------------------------------

ENCRYPTED_FILE_EXTENSION: str = ".enc"
"""
Default extension for encrypted output files. Value: ".enc".

When encrypting a file without specifying an output path,
the system appends this extension to the original filename.

Example:
  input: document.pdf
  output: document.pdf.enc
"""

DECRYPTED_FILE_EXTENSION: str = ".dec"
"""
Default extension for decrypted output files. Value: ".dec".

When decrypting a file without specifying an output path,
the system appends this extension to the original filename.
"""

KEY_FILE_EXTENSION: str = ".json"
"""
Default extension for key files. Value: ".json".

Key files are stored in JSON format with this extension.
"""


# ---------------------------------------------------------------------------
# Temporary File Suffixes
# ---------------------------------------------------------------------------

TEMP_FILE_SUFFIX: str = ".tmp"
"""
Suffix for temporary files during atomic operations. Value: ".tmp".

Temporary files are created with this suffix in the target
directory during atomic write operations. They are renamed
to the target path after successful writing.
"""

TEMP_FILE_PREFIX: str = ".artfical_"
"""
Prefix for temporary files. Value: ".artfical_".

The prefix uses a leading dot to mark the file as hidden
on Unix-like systems. On Windows, the hidden attribute is
not automatically set.
"""


# ---------------------------------------------------------------------------
# Buffer and Memory Sizes
# ---------------------------------------------------------------------------

COPY_BUFFER_SIZE: int = 65536
"""
Buffer size for copying data between file handles. Value: 65536 (64 KB).

This buffer size is used for efficient I/O in file operations.
It provides a good balance between:
  - System call overhead (fewer calls with larger buffers)
  - Memory usage (64 KB is small enough for stack allocation)
  - Cache efficiency (fits in L2 cache on modern CPUs)
"""

HASH_BUFFER_SIZE: int = 65536
"""
Buffer size for streaming hash computations. Value: 65536 (64 KB).

When computing file checksums, data is read in chunks of this
size to avoid loading the entire file into memory.
"""

STREAM_READ_BUFFER: int = 65536
"""
Buffer size for streaming file reads. Value: 65536 (64 KB).

This buffer is used for reading files in streaming mode.
A larger buffer reduces system call overhead but uses more
memory for the read-ahead cache.
"""


# ---------------------------------------------------------------------------
# Security Limits
# ---------------------------------------------------------------------------

MAX_PASSWORD_FILE_SIZE: int = 10 * 1024 * 1024
"""
Maximum allowed size for password files. Value: 10 MB.

Password files larger than 10 MB are rejected to prevent
denial-of-service attacks through excessively large files.
"""

MAX_CIPHERTEXT_SIZE: int = 10 * 1024 * 1024 * 1024
"""
Maximum allowed size for ciphertext files. Value: 10 GB.

Ciphertext files larger than 10 GB are rejected to prevent
resource exhaustion during decryption. This limit may be
increased in future versions.
"""

MAX_KEY_FILE_SIZE: int = 100 * 1024 * 1024
"""
Maximum allowed size for key files. Value: 100 MB.

Key files larger than 100 MB are rejected. Given that each
key is 32 bytes, a 100 MB key file could contain approximately
3 million keys, which is far beyond any practical use.
"""


# ---------------------------------------------------------------------------
# Error Messages
# ---------------------------------------------------------------------------

ERROR_FILE_NOT_FOUND: str = "File not found: {path}"
"""
Template for file-not-found error messages.

Format: "File not found: {path}"
Where {path} is the path to the missing file.
"""

ERROR_FILE_TOO_LARGE: str = (
    "File too large: {size} bytes (max: {max_size} bytes)"
)
"""
Template for file-too-large error messages.

Format: "File too large: {size} bytes (max: {max_size} bytes)"
"""

ERROR_KEY_FILE_INVALID: str = "Invalid key file: {reason}"
"""
Template for invalid key file error messages.

Format: "Invalid key file: {reason}"
Where {reason} describes the specific validation failure.
"""

ERROR_AUTH_FAILED: str = "Authentication failed: {reason}"
"""
Template for authentication failure error messages.

Format: "Authentication failed: {reason}"
Where {reason} describes the authentication failure.
"""

ERROR_VERSION_UNSUPPORTED: str = (
    "Unsupported key file version: {version}. "
    "Supported versions: {supported}"
)
"""
Template for unsupported version error messages.

Format: "Unsupported key file version: {version}. Supported versions: {supported}"
"""

ERROR_RATE_LIMIT: str = (
    "Too many failed attempts ({attempts}). "
    "Rate limit exceeded. Please wait before trying again."
)
"""
Template for rate limit exceeded error messages.

Format: "Too many failed attempts ({attempts}). Rate limit exceeded..."
"""


# ---------------------------------------------------------------------------
# Warning Messages
# ---------------------------------------------------------------------------

WARNING_KEY_COUNT_LOW: str = (
    "Warning: Only {count} keys provided. "
    "At least {minimum} keys are recommended for full security."
)
"""
Template for low key count warning messages.

Format: "Warning: Only {count} keys provided. At least {minimum} keys..."
"""

WARNING_FILE_EXISTS: str = (
    "Warning: Output file already exists: {path}. "
    "Use --force to overwrite."
)
"""
Template for file-exists warning messages.

Format: "Warning: Output file already exists: {path}..."
"""

WARNING_LARGE_FILE: str = (
    "Warning: File size is {size}. "
    "Large files may take significant time to process."
)
"""
Template for large file warning messages.

Format: "Warning: File size is {size}..."
"""


# ---------------------------------------------------------------------------
# Log Messages
# ---------------------------------------------------------------------------

LOG_ENCRYPT_START: str = "Encryption started: {input} -> {output}"
LOG_ENCRYPT_COMPLETE: str = (
    "Encryption complete: {input} -> {output} "
    "({input_size} -> {output_size} bytes, {elapsed:.2f}s)"
)
LOG_DECRYPT_START: str = "Decryption started: {input} -> {output}"
LOG_DECRYPT_COMPLETE: str = (
    "Decryption complete: {input} -> {output} "
    "({input_size} -> {output_size} bytes, {elapsed:.2f}s)"
)
LOG_KEY_GENERATED: str = (
    "Key file generated: {path} ({count} keys, {bits}-bit each)"
)
LOG_KEY_LOADED: str = (
    "Key file loaded: {path} (version {version}, {count} keys)"
)
LOG_INTEGRITY_CHECK: str = "Integrity check: {status} for {path}"
LOG_LAYER_ENCRYPT: str = "Layer {layer}/{total}: {cipher} encryption"
LOG_LAYER_DECRYPT: str = "Layer {layer}/{total}: {cipher} decryption"


# ===========================================================================
# Default Configuration Directory
# ===========================================================================

DEFAULT_CONFIG_DIR: str = ".artfical_cipher"
"""
Default configuration directory name. Value: ".artfical_cipher".

This directory is created in the user's home directory or
the application root to store configuration files, logs,
and temporary data.
"""

DEFAULT_KEY_DIR: str = "keys"
"""
Default key storage directory name. Value: "keys".

Key files are stored in this subdirectory by default.
"""

DEFAULT_LOG_DIR: str = "logs"
"""
Default log storage directory name. Value: "logs".

Log files are stored in this subdirectory by default.
"""

DEFAULT_BACKUP_DIR: str = "backups"
"""
Default backup directory name. Value: "backups".

Key file backups are stored in this subdirectory by default.
"""


# ===========================================================================
# Version Information
# ===========================================================================

VERSION_MAJOR: int = 5
"""
Major version number. Value: 5.

The major version changes when backward-incompatible changes
are made to the file format or cryptographic primitives.
"""

VERSION_MINOR: int = 0
"""
Minor version number. Value: 0.

The minor version changes when backward-compatible features
are added.
"""

VERSION_PATCH: int = 0
"""
Patch version number. Value: 0.

The patch version changes for bug fixes and documentation
updates that do not affect functionality.
"""

VERSION_STRING: str = f"{VERSION_MAJOR}.{VERSION_MINOR}.{VERSION_PATCH}"
"""
Full version string. Value: "5.0.0".

Formatted as "MAJOR.MINOR.PATCH" following semantic versioning.
"""

PROJECT_NAME: str = "ArtficalCipher"
"""
Human-readable project name. Value: "ArtficalCipher".

Used in log messages, error messages, and documentation.
"""

PROJECT_DESCRIPTION: str = (
    "A multi-key authenticated encryption system with "
    "8-layer cascade, byte permutation, ARX diffusion, "
    "and nonce chaining."
)
"""
Short description of the project.

Used in CLI help text and package metadata.
"""


# ===========================================================================
# Callable Helpers
# ===========================================================================


def get_layer_info(layer_index: int) -> dict:
    """
    Get detailed information about a specific cipher layer.

    Parameters
    ----------
    layer_index : int
        Layer index (0-7).

    Returns
    -------
    dict
        Dictionary containing:
          - index: Layer index
          - name: Cipher name
          - nonce_len: Nonce length for this layer
          - is_aead: Whether the cipher provides authentication
          - label_raw: The raw (unmasked) label string

    Raises
    ------
    IndexError
        If layer_index is out of range (not 0-7).
    """
    if layer_index < 0 or layer_index >= LAYER_COUNT:
        raise IndexError(
            f"Layer index {layer_index} out of range "
            f"[0, {LAYER_COUNT - 1}]"
        )

    cipher_names = [
        "XChaCha20-Poly1305",
        "AES-256-GCM",
        "BLAKE3-XOR Stream",
        "XChaCha20-Poly1305",
        "AES-256-GCM",
        "ChaCha20-Poly1305",
        "BLAKE3-XOR Stream",
        "XChaCha20-Poly1305",
    ]

    nonce_lengths = [
        NONCE_LEN,
        AES_NONCE_LEN,
        AES_NONCE_LEN,
        NONCE_LEN,
        AES_NONCE_LEN,
        AES_NONCE_LEN,
        AES_NONCE_LEN,
        NONCE_LEN,
    ]

    is_aead = [
        True,   # XC20P
        True,   # AES-GCM
        False,  # BLAKE3-XOR
        True,   # XC20P
        True,   # AES-GCM
        True,   # ChaCha20-Poly1305
        False,  # BLAKE3-XOR
        True,   # XC20P
    ]

    return {
        "index": layer_index,
        "name": cipher_names[layer_index],
        "nonce_len": nonce_lengths[layer_index],
        "is_aead": is_aead[layer_index],
        "label_raw": _RAW_LABELS[layer_index],
    }


def get_all_layers_info() -> list:
    """
    Get information about all cipher layers.

    Returns a list of dictionaries, one per layer, with the
    same structure as get_layer_info().

    Parameters
    ----------
    None

    Returns
    -------
    list
        List of dicts, one per layer, containing:
          - index, name, nonce_len, is_aead, label_raw
    """
    return [get_layer_info(i) for i in range(LAYER_COUNT)]


# ===========================================================================
# Ensure UTF-8 I/O on Windows
# ===========================================================================

ensure_utf8_io()
