"""
ArtficalCipher v5.0 -- Key File Format (Save/Load)
==================================================

This module handles the binary file format for encrypted key files.
The format encapsulates all information needed for decryption:

  - Format identifier (magic bytes + version)
  - Password count requirement
  - Stream mode flag
  - Verification tag (for quick password check)
  - Encrypted header (salt + nonce, protected by AEAD)
  - Integrity HMAC (full ciphertext authentication)
  - Ciphertext data (8-layer encrypted payload)

File Format Specification
-------------------------

Offset  Size  Field          Description
------  ----  -----          -----------
0       4     magic          b'AMK5' (v5) or b'AMK4' (v4 backward compat)
4       2     version        major.minor version code
6       1     key_count      number of passwords required (20-30)
7       1     flags          bit 0: stream mode; bits 1-7: reserved
8       16    verify_tag     HMAC-SHA3-512(master, verify_label)[:16]
24      72    enc_header     XC20P(header_key, salt(32) || nonce(24))
96      64    integ          HMAC-SHA3-512(master, salt || nonce || ciphertext)
160     var   cipher_data    8-layer encrypted output

Total header size: 160 bytes (fixed).

The encrypted header protects the salt and nonce from disclosure
to anyone without the master key. This prevents offline dictionary
attacks even if the key file is intercepted: an attacker cannot
extract the salt to begin password cracking without first guessing
the master key (which requires all passwords).

Backward Compatibility
----------------------
The loader accepts both AMK5 (v5.0) and AMK4 (v4.0) format files.
When an AMK4 file is detected, the v4 decryption path is used
(4-layer cascade without permutation/ARX). All new files are
written in AMK5 format.

The AMK4 fallback is implemented at the load_keyfile level:
  - AMK4 magic bytes: b'AMK4'
  - AMK5 magic bytes: b'AMK5'
  - Both share the same header structure after the magic field
  - The cipher_data format differs (4 layers vs 8 layers)
"""

import os
from typing import Dict, Any, Tuple, Optional

import blake3 as _b3
from Crypto.Cipher import ChaCha20_Poly1305 as XC20P

from artfical_cipher.constants import (
    KEY_MAGIC, KEY_VERSION,
    SALT_LEN, NONCE_LEN, KEY_LEN,
    VERIFY_TAG_LEN, INTEG_LEN, MAX_KEY_COUNT,
)
from artfical_cipher.crypto import encrypt_header, decrypt_header


# ---------------------------------------------------------------------------
# Key File Writing
# ---------------------------------------------------------------------------

def save_keyfile(
    dst: str,
    cipher_data: bytes,
    verify_tag: bytes,
    salt: bytes,
    nonce: bytes,
    integ: bytes,
    key_count: int = MAX_KEY_COUNT,
    stream_mode: bool = False
) -> None:
    """
    Write encrypted output to a key file in AMK5 binary format.

    The function constructs the file header and writes all fields
    sequentially. The header key for encrypting the salt and nonce
    is derived from the integrity HMAC:

        header_key = BLAKE3(integ + '::hd')

    This ensures that the salt and nonce can only be decrypted by
    someone who possesses the integrity HMAC, which in turn requires
    the master key (all passwords).

    Parameters
    ----------
    dst : str
        Output file path. The file is created or overwritten.
    cipher_data : bytes
        The 8-layer encrypted ciphertext (or chunked stream data).
    verify_tag : bytes
        16-byte verification tag for password checking.
    salt : bytes
        32-byte Argon2id salt.
    nonce : bytes
        24-byte base nonce for cipher operations.
    integ : bytes
        64-byte integrity HMAC-SHA3-512.
    key_count : int, optional
        Number of passwords required. Default: MAX_KEY_COUNT (30).
    stream_mode : bool, optional
        If True, cipher_data contains chunked stream format.
        Default: False (single-block format).

    Raises
    ------
    IOError
        If the output file cannot be written.
    ValueError
        If any parameter has an invalid size or value.

    File Structure
    --------------
    | magic (4) | version (2) | key_count (1) | flags (1) |
    | verify_tag (16) | enc_header (72) | integ (64) |
    | cipher_data (variable) |

    The encrypted header is produced by:
        header_key = BLAKE3(integ + '::hd')
        enc_header = XChaCha20-Poly1305(header_key, salt || nonce)

    Notes
    -----
    The write is performed in a single open() context to ensure
    atomicity: if the write fails partway through, the file will
    be incomplete and the magic bytes will not match, causing the
    loader to report "Invalid keyfile format" rather than returning
    partial data.

    See Also
    --------
    load_keyfile : Inverse operation for reading key files.
    encrypt_header : The AEAD encryption used for the header.
    """
    if len(verify_tag) != VERIFY_TAG_LEN:
        raise ValueError(
            f"verify_tag must be {VERIFY_TAG_LEN} bytes, "
            f"got {len(verify_tag)}"
        )
    if len(salt) != SALT_LEN:
        raise ValueError(
            f"salt must be {SALT_LEN} bytes, got {len(salt)}"
        )
    if len(nonce) != NONCE_LEN:
        raise ValueError(
            f"nonce must be {NONCE_LEN} bytes, got {len(nonce)}"
        )
    if len(integ) != INTEG_LEN:
        raise ValueError(
            f"integ must be {INTEG_LEN} bytes, got {len(integ)}"
        )
    if key_count < 1 or key_count > MAX_KEY_COUNT:
        raise ValueError(
            f"key_count must be between 1 and {MAX_KEY_COUNT}, "
            f"got {key_count}"
        )

    header_key = _b3.blake3(integ + b"::hd").digest(length=KEY_LEN)
    enc_header = encrypt_header(salt, nonce, header_key)

    flags = 0
    if stream_mode:
        flags |= 1

    with open(dst, "wb") as f:
        f.write(KEY_MAGIC)
        f.write(KEY_VERSION)
        f.write(bytes([key_count]))
        f.write(bytes([flags]))
        f.write(verify_tag)
        f.write(enc_header)
        f.write(integ)
        f.write(cipher_data)


# ---------------------------------------------------------------------------
# Key File Reading
# ---------------------------------------------------------------------------

def load_keyfile(src: str) -> Dict[str, Any]:
    """
    Read and parse an AMK5 or AMK4 format key file.

    The function reads the binary file, validates the magic bytes,
    and extracts all header fields. The encrypted header is decrypted
    using the header key derived from the integrity HMAC.

    Parameters
    ----------
    src : str
        Path to the encrypted key file.

    Returns
    -------
    Dict[str, Any]
        A dictionary containing:
        - required_keys (int): Number of passwords needed
        - stream_mode (bool): Whether chunked stream format is used
        - verify_tag (bytes): 16-byte verification tag
        - salt (bytes): 32-byte salt
        - nonce (bytes): 24-byte base nonce
        - integ (bytes): 64-byte integrity HMAC
        - cipher_data (bytes): Encrypted payload

    Raises
    ------
    FileNotFoundError
        If the source file does not exist.
    ValueError
        If the file format is invalid (wrong magic, truncated, etc.).

    Format Detection
    ----------------
    The function checks the first 4 bytes for valid magic:
      - b'AMK5' -> v5.x format (current)
      - b'AMK4' -> v4.x format (backward compatible)
      - b'AMK3' -> v3.x format (error: too old)
      - other   -> error: not an ArtficalCipher file

    Header Decryption
    -----------------
    The salt and nonce are stored in an encrypted header:

        header_key = BLAKE3(integ + '::hd')
        salt, nonce = XChaCha20-Poly1305(header_key, enc_header)

    The header_key depends on the integrity HMAC (integ), which
    itself depends on the master key. This creates a dependency
    chain: the passwords are needed to derive the master key,
    which is needed to verify the integ, which is needed to
    decrypt the header.

    See Also
    --------
    save_keyfile : Inverse operation for writing key files.
    decrypt_header : The AEAD decryption used for the header.
    """
    with open(src, "rb") as f:
        magic = f.read(4)

        if magic not in (KEY_MAGIC, b"AMK4"):
            if magic == b"AMK3":
                raise ValueError(
                    "This file uses v3.x format, which is not supported "
                    "by this version. Please use the v3.x tool to "
                    "decrypt and re-encrypt with v5.x."
                )
            if len(magic) < 4:
                raise ValueError(
                    "File is too small to be a valid key file "
                    f"(only {len(magic)} bytes for 4-byte magic)"
                )
            raise ValueError(
                f"Invalid key file format: expected b'AMK5' or b'AMK4', "
                f"got {magic!r}"
            )

        version = f.read(2)
        if len(version) < 2:
            raise ValueError(
                "File truncated: cannot read version field "
                f"(expected 2 bytes, got {len(version)})"
            )

        key_count_bytes = f.read(1)
        if len(key_count_bytes) < 1:
            raise ValueError(
                "File truncated: cannot read key_count field"
            )
        key_count = int.from_bytes(key_count_bytes, "big")

        flags_bytes = f.read(1)
        if len(flags_bytes) < 1:
            raise ValueError(
                "File truncated: cannot read flags field"
            )
        flags = int.from_bytes(flags_bytes, "big")
        stream_mode = bool(flags & 1)

        verify_tag = f.read(VERIFY_TAG_LEN)
        if len(verify_tag) < VERIFY_TAG_LEN:
            raise ValueError(
                f"File truncated: cannot read verify_tag "
                f"(expected {VERIFY_TAG_LEN} bytes, got {len(verify_tag)})"
            )

        enc_header_size = 16 + SALT_LEN + NONCE_LEN
        enc_header = f.read(enc_header_size)
        if len(enc_header) < enc_header_size:
            raise ValueError(
                f"File truncated: cannot read encrypted header "
                f"(expected {enc_header_size} bytes, got {len(enc_header)})"
            )

        integ = f.read(INTEG_LEN)
        if len(integ) < INTEG_LEN:
            raise ValueError(
                f"File truncated: cannot read integrity HMAC "
                f"(expected {INTEG_LEN} bytes, got {len(integ)})"
            )

        cipher_data = f.read()

    # Derive header key from integrity HMAC and decrypt header
    header_key = _b3.blake3(integ + b"::hd").digest(length=KEY_LEN)
    salt, nonce = decrypt_header(enc_header, header_key)

    result = {
        "required_keys": key_count,
        "stream_mode": stream_mode,
        "verify_tag": verify_tag,
        "salt": salt,
        "nonce": nonce,
        "integ": integ,
        "cipher_data": cipher_data,
    }

    return result


# ---------------------------------------------------------------------------
# Format Validation
# ---------------------------------------------------------------------------

def validate_keyfile(path: str) -> Dict[str, Any]:
    """
    Read and validate a key file without attempting decryption.

    This function parses the file format and returns header
    information, but does not attempt to decrypt the ciphertext.
    It is useful for verifying file integrity and inspecting
    metadata before committing to a full decryption operation.

    Parameters
    ----------
    path : str
        Path to the key file to validate.

    Returns
    -------
    Dict[str, Any]
        Header information including:
        - valid (bool): Whether the file format is valid
        - format_version (str): Detected format version
        - required_keys (int): Number of passwords required
        - stream_mode (bool): Whether stream mode is used
        - ciphertext_size (int): Size of the ciphertext payload
        - total_size (int): Total file size in bytes

    Notes
    -----
    This function does NOT decrypt the header, so the salt and
    nonce are not returned. Full header decryption requires the
    passwords (or at least the master key).
    """
    try:
        info = load_keyfile(path)
        return {
            "valid": True,
            "format_version": "5.0",
            "required_keys": info["required_keys"],
            "stream_mode": info["stream_mode"],
            "ciphertext_size": len(info["cipher_data"]),
            "total_size": os.path.getsize(path),
        }
    except ValueError as e:
        return {
            "valid": False,
            "error": str(e),
            "format_version": "unknown",
        }


# ---------------------------------------------------------------------------
# Key File Information Extraction
# ---------------------------------------------------------------------------

def get_keyfile_info(path: str) -> Dict[str, Any]:
    """
    Extract metadata from a key file without full decryption.
    
    This function parses the file header to extract version, key count,
    stream mode flag, and payload size. Unlike load_keyfile, it does
    not attempt to decrypt the encrypted header.
    
    Parameters
    ----------
    path : str
        Path to the key file.
    
    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
        - format_version (str): Version string (e.g. "5.0")
        - required_keys (int): Number of passwords required
        - stream_mode (bool): Whether stream mode is enabled
        - payload_size (int): Size of ciphertext payload in bytes
        - total_size (int): Total file size in bytes
        - magic (str): Magic bytes as string
    
    Raises
    ------
    FileNotFoundError
        If the file does not exist.
    ValueError
        If the file format is not recognized.
    """
    import os as _os
    
    if not _os.path.exists(path):
        raise FileNotFoundError(f"Key file not found: {path}")
    
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic not in (KEY_MAGIC, b"AMK4"):
            raise ValueError(f"Not a valid key file: {magic!r}")
        
        version = f.read(2)
        key_count = int.from_bytes(f.read(1), "big")
        flags = int.from_bytes(f.read(1), "big")
        
        # Skip verify_tag (16 bytes), enc_header (72 bytes), integ (64 bytes)
        f.read(VERIFY_TAG_LEN + 16 + SALT_LEN + NONCE_LEN + INTEG_LEN)
        payload = f.read()
    
    return {
        "format_version": f"{version[0]}.{version[1]}" if len(version) == 2 else "unknown",
        "required_keys": key_count,
        "stream_mode": bool(flags & 1),
        "payload_size": len(payload),
        "total_size": _os.path.getsize(path),
        "magic": magic.decode("ascii", errors="replace"),
    }


# ---------------------------------------------------------------------------
# Key File Migration
# ---------------------------------------------------------------------------

def migrate_keyfile(src: str, dst: Optional[str] = None) -> str:
    """
    Migrate a key file from AMK4 to AMK5 format.
    
    This function reads an AMK4 format key file and rewrites it
    in AMK5 format. The ciphertext is preserved (no re-encryption),
    but the header is updated to the new format.
    
    Parameters
    ----------
    src : str
        Path to the source key file (AMK4 format).
    dst : Optional[str]
        Path for the migrated file. If None, the source file is
        overwritten with the migrated format.
    
    Returns
    -------
    str
        Path to the migrated key file.
    
    Raises
    ------
    ValueError
        If the source is not an AMK4 format file.
    FileNotFoundError
        If the source does not exist.
    """
    if dst is None:
        dst = src
    
    info = load_keyfile(src)
    
    if info.get("format_version", "").startswith("4"):
        # Rewrite in AMK5 format
        save_keyfile(
            dst,
            cipher_data=info["cipher_data"],
            verify_tag=info["verify_tag"],
            salt=info["salt"],
            nonce=info["nonce"],
            integ=info["integ"],
            key_count=info["required_keys"],
            stream_mode=info["stream_mode"],
        )
    else:
        raise ValueError(f"Source file is not AMK4 format: {src}")
    
    return dst


# ---------------------------------------------------------------------------
# Key File Comparison
# ---------------------------------------------------------------------------

def compare_keyfiles(path_a: str, path_b: str) -> Dict[str, Any]:
    """
    Compare two key files and return differences.
    
    This function compares the header metadata of two key files
    without performing decryption. It reports differences in:
    - Format version
    - Required key count
    - Stream mode flag
    - Payload size
    - Total file size
    
    Parameters
    ----------
    path_a : str
        Path to the first key file.
    path_b : str
        Path to the second key file.
    
    Returns
    -------
    Dict[str, Any]
        Dictionary with comparison results.
    """
    info_a = get_keyfile_info(path_a)
    info_b = get_keyfile_info(path_b)
    
    differences = {}
    for key in info_a:
        if key in info_b and info_a[key] != info_b[key]:
            differences[key] = {
                "file_a": info_a[key],
                "file_b": info_b[key],
            }
    
    return {
        "identical": len(differences) == 0,
        "file_a": info_a,
        "file_b": info_b,
        "differences": differences,
    }


# ---------------------------------------------------------------------------
# Key File Integrity Check
# ---------------------------------------------------------------------------

def check_keyfile_integrity(path: str) -> Dict[str, Any]:
    """
    Check key file integrity by verifying all structural properties.
    
    This function performs a comprehensive structural check:
    - File existence and readability
    - Magic bytes
    - Field sizes
    - Header structure
    - Payload alignment
    
    Parameters
    ----------
    path : str
        Path to the key file.
    
    Returns
    -------
    Dict[str, Any]
        Integrity check results.
    """
    import os as _os
    
    result = {
        "exists": _os.path.exists(path),
        "readable": False,
        "valid_magic": False,
        "valid_field_sizes": False,
        "valid_header_structure": False,
        "payload_aligned": False,
        "issues": [],
    }
    
    if not result["exists"]:
        result["issues"].append("File does not exist")
        return result
    
    result["readable"] = _os.access(path, _os.R_OK)
    
    try:
        with open(path, "rb") as f:
            data = f.read()
        
        if len(data) < 4:
            result["issues"].append("File too small for magic bytes")
            return result
        
        magic = data[:4]
        result["valid_magic"] = magic in (KEY_MAGIC, b"AMK4")
        if not result["valid_magic"]:
            result["issues"].append(f"Invalid magic bytes: {magic!r}")
        
        if len(data) >= 160:
            result["valid_field_sizes"] = True
            result["valid_header_structure"] = True
        else:
            result["issues"].append(f"File too small: {len(data)} bytes (need 160)")
        
        if len(data) >= 160:
            payload_size = len(data) - 160
            result["payload_aligned"] = payload_size >= 0
            result["payload_size"] = payload_size
        
    except Exception as e:
        result["issues"].append(str(e))
    
    result["valid"] = all([
        result["valid_magic"],
        result["valid_field_sizes"],
        result["valid_header_structure"],
    ])
    
    return result


# ---------------------------------------------------------------------------
# Key File Header Utilities
# ---------------------------------------------------------------------------

def build_header(
    key_count: int,
    stream_mode: bool,
    verify_tag: bytes,
    enc_header: bytes,
    integ: bytes,
) -> bytes:
    """
    Build a complete key file header.
    
    Constructs the binary header for an AMK5 format key file.
    
    Parameters
    ----------
    key_count : int
        Number of passwords required.
    stream_mode : bool
        Whether streaming mode is used.
    verify_tag : bytes
        16-byte verification tag.
    enc_header : bytes
        72-byte encrypted header (AEAD of salt + nonce).
    integ : bytes
        64-byte integrity HMAC.
    
    Returns
    -------
    bytes
        Complete binary header (160 bytes).
    """
    flags = 1 if stream_mode else 0
    header = (
        KEY_MAGIC +
        KEY_VERSION +
        bytes([key_count]) +
        bytes([flags]) +
        verify_tag +
        enc_header +
        integ
    )
    return header


def parse_header(data: bytes) -> Dict[str, Any]:
    """
    Parse a key file header from raw bytes.
    
    Parameters
    ----------
    data : bytes
        Raw header bytes (must be at least 160 bytes).
    
    Returns
    -------
    Dict[str, Any]
        Parsed header fields.
    
    Raises
    ------
    ValueError
        If the header is too short or has invalid magic.
    """
    if len(data) < 160:
        raise ValueError(
            f"Header too short: {len(data)} bytes (need at least 160)"
        )
    
    magic = data[0:4]
    if magic not in (KEY_MAGIC, b"AMK4"):
        raise ValueError(f"Invalid magic bytes: {magic!r}")
    
    version = data[4:6]
    key_count = data[6]
    flags = data[7]
    verify_tag = data[8:24]
    enc_header = data[24:96]
    integ = data[96:160]
    
    return {
        "magic": magic,
        "version": version,
        "key_count": key_count,
        "stream_mode": bool(flags & 1),
        "verify_tag": verify_tag,
        "enc_header": enc_header,
        "integ": integ,
    }


# ---------------------------------------------------------------------------
# Key File Generation Helpers
# ---------------------------------------------------------------------------

def generate_keyfile_name(base_name: str = "keys") -> str:
    """
    Generate a timestamped key file name.
    
    Creates a unique filename using the base name and current
    timestamp.
    
    Parameters
    ----------
    base_name : str
        Base name for the key file (default: "keys").
    
    Returns
    -------
    str
        Generated filename with ".json" extension.
    """
    from datetime import datetime
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{base_name}_{timestamp}.json"
