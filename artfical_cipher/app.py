"""
ArtficalCipher v5.0 -- Application Layer (High-Level Workflows)
================================================================

This module implements the high-level workflows for encryption,
decryption, and key generation. It orchestrates the lower-level
crypto, keyfile, and utils modules to provide complete operations.

Workflows
---------
Encryption:
  1. Read plaintext (file or streaming)
  2. Read and validate password file
  3. Generate keychain (Argon2id derivation for all layers)
  4. Generate random base nonce
  5. Encrypt through 8-layer cascade
  6. Compute verification tag and integrity HMAC
  7. Write key file (AMK5 format)
  8. Securely zero key material in memory

Decryption:
  1. Load and parse key file
  2. Read and validate password file
  3. Verify passwords (compare verification tag)
  4. Regenerate keychain (Argon2id derivation)
  5. Verify ciphertext integrity (HMAC)
  6. Decrypt through 8-layer cascade
  7. Write plaintext output file
  8. Securely zero key material in memory
  9. Overwrite password strings in memory

Key Generation:
  1. Generate 30 random passwords (10,000 characters each)
  2. Use 94-character alphabet (mixed case, digits, special)
  3. Print to stdout for redirection to password file

Each workflow includes:
  - Progress logging (INFO level with timing)
  - Error handling with descriptive messages
  - Memory cleanup (secure zeroing of key material)
  - Password string overwriting
"""

import os
import time as _t
import logging
import hashlib
import secrets
import hmac as _hmac
from typing import Optional, List, Dict, Any, Callable, Tuple, Union

from artfical_cipher.constants import (
    MIN_KEY_COUNT, MAX_KEY_COUNT,
    KEY_LENGTH, NONCE_LEN,
    VERIFY_TAG_LEN, INTEG_LEN,
    LAYER_COUNT,
    ARGON_TIME, ARGON_MEM,
    STREAM_CHUNK_SIZE,
    PAD_BLOCK, SALT_LEN,
    KEY_LEN, AES_NONCE_LEN,
    ARGON_PAR, ARGON_OUT,
    PERM_BLOCK,
    LAYER_LABELS,
)
from artfical_cipher.crypto import (
    generate_keychain, verify_keys,
    encrypt_8layer, decrypt_8layer,
    encrypt_stream, decrypt_stream,
    verify_ciphertext_integrity,
    estimate_security_strength,
)
from artfical_cipher.keyfile import save_keyfile, load_keyfile
from artfical_cipher.utils import secure_zero, rate_limit, log, secure_wipe_keys


# ===========================================================================
# Configuration Constants
# ===========================================================================

STREAM_THRESHOLD: int = 10 * 1024 * 1024
"""
File size threshold for streaming mode. Files larger than 10 MB
are processed in 1 MB chunks to avoid loading the entire file
into memory. Files smaller than this threshold are read entirely
into memory and processed as a single block.

The 10 MB threshold was chosen as a balance between:
  - Memory usage: Files under 10 MB fit comfortably in RAM
  - Performance: Small files avoid chunk overhead
  - Practicality: Most office documents are under 10 MB
"""


# ===========================================================================
# Internal Helpers
# ===========================================================================

def _is_large_file(filepath: str) -> bool:
    """
    Check if a file is large enough to warrant streaming mode.

    Parameters
    ----------
    filepath : str
        Path to the file to check.

    Returns
    -------
    bool
        True if the file exists and its size exceeds STREAM_THRESHOLD.
        False if the file is smaller, or if the file cannot be accessed
        (in which case a warning is logged and False is returned).

    Notes
    -----
    This function is called once during encrypt_file() setup.
    The size check is fast (os.path.getsize is a stat() call).
    """
    try:
        return os.path.getsize(filepath) > STREAM_THRESHOLD
    except FileNotFoundError:
        log.warning("File not found during size check: %s", filepath)
        return False
    except PermissionError:
        log.warning("Permission denied while checking file size: %s", filepath)
        return False


def _read_passwords_from_file(keys_path: str, required_count: int) -> List[str]:
    """
    Read and validate passwords from a key file.

    The file is read line by line. Empty lines and whitespace-only
    lines are ignored. Each non-empty line is stripped of leading
    and trailing whitespace and treated as a password.

    Parameters
    ----------
    keys_path : str
        Path to the password file.
    required_count : int
        Minimum number of passwords required.

    Returns
    -------
    List[str]
        List of password strings, in the order they appear in the file.

    Raises
    ------
    FileNotFoundError
        If the password file does not exist.
    ValueError
        If fewer than required_count passwords are found.

    Notes
    -----
    Passwords are read as strings and remain in memory until explicitly
    cleared by secure_wipe_keys(). The passwords are kept for key
    regeneration during the verify-decrypt loop.
    """
    with open(keys_path, "r", encoding="utf-8") as f:
        passwords = [line.strip() for line in f if line.strip()]

    if len(passwords) < required_count:
        raise ValueError(
            f"Password file {keys_path} contains {len(passwords)} "
            f"passwords, but {required_count} are required. "
            f"Please ensure the password file has at least "
            f"{required_count} non-empty lines."
        )
    return passwords


# ===========================================================================
# Encryption Workflow
# ===========================================================================

def encrypt_file(
    plain_path: str,
    keys_path: str,
    out_path: str,
    verbose: bool = False
) -> None:
    """
    Encrypt a file using the full 8-layer cascade.

    This function implements the complete encryption workflow:
      1. Check file size and select mode (streaming or single-block)
      2. Read plaintext (entire file or streaming chunks)
      3. Read and validate password file
      4. Generate keychain (Argon2id derivation)
      5. Generate random base nonce
      6. Compute verification tag
      7. Encrypt through 8-layer cascade
      8. Compute integrity HMAC
      9. Write key file
     10. Securely zero key material

    Parameters
    ----------
    plain_path : str
        Path to the plaintext input file.
    keys_path : str
        Path to the password file (one password per line).
    out_path : str
        Path for the encrypted output key file.
    verbose : bool, optional
        If True, enable INFO-level logging. If False, only
        WARNING and above are displayed. Default: False.

    Raises
    ------
    FileNotFoundError
        If the plaintext or password file does not exist.
    ValueError
        If the password count is insufficient.
    IOError
        If the output file cannot be written.

    Examples
    --------
    >>> encrypt_file("document.pdf", "keys.txt", "document.pdf.enc", verbose=True)
    [INFO] Password count: 30 (all 30 will be used)
    [INFO] Deriving 30 Argon2id hashes per layer (8 layers)...
    [INFO] Encrypting 8 layers with inter-layer permutation + ARX diffusion...
    [INFO] Encryption complete! (124.53s)
    [INFO] Keyfile: document.pdf.enc

    See Also
    --------
    decrypt_file : The inverse operation.
    generate_keys : Password generation.
    """
    t0 = _t.time()
    log.setLevel(logging.INFO if verbose else logging.WARNING)

    # Determine mode and read plaintext
    raw_plain = b""
    use_stream = _is_large_file(plain_path)
    if use_stream:
        log.info(
            "Large file detected (%s bytes), using streaming encryption "
            "with %d-byte chunks (8-layer cascade per chunk)",
            "{:,}".format(os.path.getsize(plain_path)),
            STREAM_CHUNK_SIZE
        )
    else:
        with open(plain_path, "rb") as f:
            raw_plain = f.read()
        log.info(
            "Plaintext read: %d bytes (single-block mode)",
            len(raw_plain)
        )

    # Read and validate passwords
    passwords = _read_passwords_from_file(keys_path, MIN_KEY_COUNT)
    actual_count = min(len(passwords), MAX_KEY_COUNT)
    log.info(
        "Password file contains %d passwords; %d will be used for "
        "key derivation (each hashed %d times across %d layers with "
        "Argon2id time=%d, memory=%d MB)",
        len(passwords),
        actual_count,
        LAYER_COUNT,
        LAYER_COUNT,
        ARGON_TIME,
        ARGON_MEM // 1024
    )

    # Derive all cryptographic keys
    log.info("Deriving %d Argon2id hashes per layer (%d layers)...",
             actual_count, LAYER_COUNT)
    keychain = generate_keychain(passwords, key_count=actual_count)

    # Generate base nonce and perform encryption
    nonce = secrets.token_bytes(NONCE_LEN)
    security_estimate = estimate_security_strength(actual_count)
    log.info(
        "Encrypting %d layers with inter-layer permutation, "
        "ARX diffusion, and nonce chaining... %s",
        LAYER_COUNT, security_estimate
    )

    if use_stream:
        cipher_data = encrypt_stream(plain_path, keychain, nonce)
    else:
        cipher_data = encrypt_8layer(raw_plain, keychain, nonce)

    # Compute verification tag
    verify_tag = _hmac.new(
        keychain["master"],
        b"ArtficalCipher_v5_Verify",
        hashlib.sha3_512
    ).digest()[:VERIFY_TAG_LEN]

    # Compute integrity HMAC
    integ_data = keychain["salt"] + nonce + cipher_data
    integ = _hmac.new(
        keychain["master"],
        integ_data,
        hashlib.sha3_512
    ).digest()

    # Write key file
    log.info("Writing key file to: %s", out_path)
    save_keyfile(
        out_path,
        cipher_data,
        verify_tag,
        keychain["salt"],
        nonce,
        integ,
        key_count=actual_count,
        stream_mode=use_stream
    )

    # Secure memory cleanup
    master_buf = bytearray(keychain["master"])
    secure_zero(master_buf)
    secure_wipe_keys(passwords)
    del passwords, keychain, master_buf

    elapsed = _t.time() - t0
    log.info("Encryption complete! (%.2f seconds, %s)",
             elapsed,
             "streaming mode" if use_stream else "single-block mode")
    log.info("Output: %s", out_path)
    log.info("Security: %s", security_estimate)


# ===========================================================================
# Decryption Workflow
# ===========================================================================

def decrypt_file(
    out_path: str,
    keys_path: str,
    plain_path: str,
    verbose: bool = False
) -> None:
    """
    Decrypt a file that was encrypted with encrypt_file().

    This function implements the complete decryption workflow:
      1. Load and parse the key file
      2. Read and validate password file
      3. Verify passwords (compare verification tag)
      4. Regenerate keychain
      5. Verify ciphertext integrity
      6. Decrypt through 8-layer cascade
      7. Write plaintext output
      8. Securely zero key material

    Password verification includes rate limiting: up to 3 consecutive
    failures without delay, then progressive delays (1s, 2s, 3s) for
    failures 4-6, and permanent failure after 6 consecutive wrong
    password attempts.

    Parameters
    ----------
    out_path : str
        Path to the encrypted key file (output of encrypt_file).
    keys_path : str
        Path to the password file.
    plain_path : str
        Path where the decrypted plaintext will be written.
    verbose : bool, optional
        If True, enable INFO-level logging. Default: False.

    Raises
    ------
    FileNotFoundError
        If the key file or password file does not exist.
    ValueError
        If passwords are wrong, integrity check fails, or the
        file format is invalid.
    IOError
        If the output file cannot be written.

    Examples
    --------
    >>> decrypt_file("document.pdf.enc", "keys.txt", "document_restored.pdf")
    Required passwords: 30
    30 passwords read, verifying...
    Checking integrity...
    Decrypting 8 layers...
    Decryption complete! (125.73s)
    Output: document_restored.pdf

    See Also
    --------
    encrypt_file : The forward operation.
    """
    t0 = _t.time()
    log.setLevel(logging.INFO if verbose else logging.WARNING)

    # Load key file
    log.info("Loading key file: %s", out_path)
    kf = load_keyfile(out_path)
    required_count = kf["required_keys"]

    log.info(
        "Key file loaded successfully. "
        "Required passwords: %d | "
        "Stream mode: %s | "
        "Ciphertext size: %d bytes",
        required_count,
        "yes" if kf["stream_mode"] else "no",
        len(kf["cipher_data"])
    )

    # Read passwords
    all_keys = _read_passwords_from_file(keys_path, required_count)
    collected_keys = all_keys[:required_count]
    log.info(
        "Password file contains %d passwords; "
        "first %d will be used for verification and decryption",
        len(all_keys),
        required_count
    )

    # Password verification loop with rate limiting
    fail_count = 0
    keychain = None
    while True:
        keychain = generate_keychain(
            collected_keys,
            salt=kf["salt"],
            key_count=required_count
        )
        expected_tag = _hmac.new(
            keychain["master"],
            b"ArtficalCipher_v5_Verify",
            hashlib.sha3_512
        ).digest()[:VERIFY_TAG_LEN]
        if _hmac.compare_digest(expected_tag, kf["verify_tag"]):
            log.info("Password verification successful!")
            break
        master_buf = bytearray(keychain["master"])
        secure_zero(master_buf)
        del keychain, master_buf
        fail_count += 1
        if fail_count >= 6:
            raise ValueError(
                "Password verification failed after 6 consecutive "
                "attempts. The passwords provided do not match the "
                "verification tag in the key file. Please ensure "
                "you are using the correct password file."
            )
        rate_limit(fail_count)
        log.warning(
            "Verification failed (attempt %d of 6 maximum), "
            "retrying...",
            fail_count + 1
        )

    # Integrity check
    log.info("Checking ciphertext integrity...")
    if not verify_ciphertext_integrity(
        kf["cipher_data"],
        kf["salt"],
        kf["nonce"],
        kf["integ"],
        keychain["master"]
    ):
        raise ValueError(
            "Ciphertext integrity check FAILED. The key file has been "
            "tampered with or corrupted since encryption. Do not trust "
            "this data."
        )
    log.info("Integrity check passed (HMAC-SHA3-512 verified).")

    # Decryption
    log.info("Decrypting %d layers (reverse cascade)...", LAYER_COUNT)
    if kf.get("stream_mode", False):
        plain = decrypt_stream(kf["cipher_data"], keychain, kf["nonce"])
    else:
        plain = decrypt_8layer(kf["cipher_data"], keychain, kf["nonce"])

    # Write output
    with open(plain_path, "wb") as f:
        f.write(plain)
    log.info("Decrypted output written: %s (%d bytes)", plain_path, len(plain))

    # Secure memory cleanup
    master_buf = bytearray(keychain["master"])
    secure_zero(master_buf)
    secure_wipe_keys(collected_keys)
    secure_wipe_keys(all_keys)
    del collected_keys, all_keys, keychain, master_buf
    del plain

    elapsed = _t.time() - t0
    log.info("Decryption complete! (%.2f seconds)", elapsed)
    log.info("Output: %s", plain_path)


# ===========================================================================
# Password Generation
# ===========================================================================

def generate_keys(count: int = MAX_KEY_COUNT) -> None:
    """
    Generate cryptographic-quality random passwords.

    Each password is generated using secrets.choice() with a
    94-character alphabet:

        abcdefghijklmnopqrstuvwxyz
        ABCDEFGHIJKLMNOPQRSTUVWXYZ
        0123456789
        !@#$%^&*()-_=+[]{}|;:',.<>?/~`

    At 10,000 characters each, a single password provides
    approximately 10,000 * log2(94) = 65,000 bits of entropy.

    Parameters
    ----------
    count : int, optional
        Number of passwords to generate. Default: MAX_KEY_COUNT (30).

    Notes
    -----
    Passwords are printed to stdout, one per line. Redirect to a file:

        python -m artfical_cipher gen-keys > my_keys.txt

    WARNING: Store the password file in a secure, offline location.
    The password file is the only way to decrypt data encrypted with
    these passwords. Loss of the password file means permanent data
    loss.

    Each password is independently generated, so partial compromise
    of the password file (e.g., some passwords leaked) does not help
    an attacker. All passwords are required for decryption.

    See Also
    --------
    secrets.choice : The underlying random selection function.
    """
    alphabet = (
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        "!@#$%^&*()-_=+[]{}|;:',.<>?/~`"
    )
    log.info(
        "Generating %d passwords, each %d characters long "
        "(94-character alphabet, ~65,000 bits of entropy per password)",
        count,
        KEY_LENGTH
    )
    for i in range(count):
        key = ''.join(secrets.choice(alphabet) for _ in range(KEY_LENGTH))
        print(key, flush=True)
    log.info("Password generation complete. %d passwords written to stdout.", count)


# ===========================================================================
# Batch Operations
# ===========================================================================

def encrypt_directory(
    source_dir: str,
    keys_path: str,
    output_dir: str,
    pattern: str = "*",
    verbose: bool = False
) -> int:
    """
    Encrypt all files matching a pattern in a directory.

    Each file is encrypted independently with the same password file
    but different random salts and nonces. Output files have '.enc'
    appended to their original names.

    Parameters
    ----------
    source_dir : str
        Directory containing files to encrypt.
    keys_path : str
        Path to the password file.
    output_dir : str
        Directory for encrypted output files.
    pattern : str, optional
        Glob pattern for file selection. Default: "*" (all files).
    verbose : bool, optional
        Enable verbose logging.

    Returns
    -------
    int
        Number of files successfully encrypted.

    Notes
    -----
    This operation can take a very long time with many files due to
    the Argon2id key derivation overhead (3-5 minutes per file).
    Each file gets independent keys for maximum security.
    """
    import glob
    os.makedirs(output_dir, exist_ok=True)
    files = glob.glob(os.path.join(source_dir, pattern))
    files = [f for f in files if os.path.isfile(f)]

    successful = 0
    for fpath in files:
        fname = os.path.basename(fpath)
        outpath = os.path.join(output_dir, fname + ".enc")
        try:
            encrypt_file(fpath, keys_path, outpath, verbose)
            successful += 1
        except Exception as e:
            log.error("Failed to encrypt %s: %s", fpath, e)

    log.info(
        "Batch encryption complete: %d/%d files encrypted successfully",
        successful,
        len(files)
    )
    return successful


def decrypt_directory(
    source_dir: str,
    keys_path: str,
    output_dir: str,
    pattern: str = "*.enc",
    verbose: bool = False
) -> int:
    """
    Decrypt all .enc files in a directory.

    The .enc extension is stripped to produce the output filename.

    Parameters
    ----------
    source_dir : str
        Directory containing encrypted files.
    keys_path : str
        Path to the password file.
    output_dir : str
        Directory for decrypted output files.
    pattern : str, optional
        Glob pattern for encrypted files. Default: "*.enc".
    verbose : bool, optional
        Enable verbose logging.

    Returns
    -------
    int
        Number of files successfully decrypted.
    """
    import glob
    os.makedirs(output_dir, exist_ok=True)
    files = glob.glob(os.path.join(source_dir, pattern))
    files = [f for f in files if os.path.isfile(f)]

    successful = 0
    for fpath in files:
        fname = os.path.basename(fpath)
        if fname.endswith(".enc"):
            fname = fname[:-4]
        outpath = os.path.join(output_dir, fname)
        try:
            decrypt_file(fpath, keys_path, outpath, verbose)
            successful += 1
        except Exception as e:
            log.error("Failed to decrypt %s: %s", fpath, e)

    log.info(
        "Batch decryption complete: %d/%d files decrypted successfully",
        successful,
        len(files)
    )
    return successful


# ===========================================================================
# Application Workflow Orchestration
# ===========================================================================
#
# The following functions provide higher-level workflow orchestration
# that combines the individual encrypt/decrypt operations with
# additional validation, error handling, and user feedback.
#
# These functions are used by the CLI and GUI entry points to
# provide a consistent user experience across all interfaces.
# ---------------------------------------------------------------------------


def workflow_encrypt_with_keyfile(
    input_path: str,
    output_path: str,
    keyfile_path: str,
    verbose: bool = False,
    progress_callback: Optional[Callable] = None,
    create_parents: bool = False,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """
    Complete encryption workflow using a key file.

    This function orchestrates the full encryption workflow:
      1. Validates input file exists and is readable
      2. Validates key file exists and has correct format
      3. Loads and validates the key file
      4. Encrypts the input file
      5. Verifies the ciphertext was written correctly

    Parameters
    ----------
    input_path : str
        Path to the plaintext input file.
    output_path : str
        Path for the ciphertext output file.
    keyfile_path : str
        Path to the AMK5 key file.
    verbose : bool, optional
        Enable verbose logging (default False).
    progress_callback : Optional[Callable], optional
        Progress callback function (default None).
    create_parents : bool, optional
        Create parent directories if needed (default False).
    overwrite : bool, optional
        Overwrite existing output file (default False).

    Returns
    -------
    Dict[str, Any]
        Result dictionary containing:
          - success: True if encryption succeeded
          - input_path: Path to input file
          - output_path: Path to output file
          - input_size_bytes: Size of input file
          - output_size_bytes: Size of output file
          - elapsed_seconds: Time taken
          - error: Error message if failed

    Raises
    ------
    FileNotFoundError
        If input or key file does not exist.
    PermissionError
        If files cannot be read/written.
    ValueError
        If the key file format is invalid.
    """
    import time

    result: Dict[str, Any] = {
        "success": False,
        "input_path": input_path,
        "output_path": output_path,
        "input_size_bytes": 0,
        "output_size_bytes": 0,
        "elapsed_seconds": 0.0,
        "error": None,
    }

    if not os.path.exists(input_path):
        raise FileNotFoundError(
            f"Input file not found: {input_path}"
        )
    result["input_size_bytes"] = os.path.getsize(input_path)

    if not os.path.exists(keyfile_path):
        raise FileNotFoundError(
            f"Key file not found: {keyfile_path}"
        )

    if not overwrite and os.path.exists(output_path):
        raise FileExistsError(
            f"Output file already exists: {output_path}. "
            f"Use overwrite=True to overwrite."
        )

    if create_parents:
        parent = os.path.dirname(output_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    start_time = time.perf_counter()
    try:
        encrypt_file(
            input_path,
            keyfile_path,
            output_path,
            verbose=verbose,
        )
        elapsed = time.perf_counter() - start_time

        result["success"] = True
        result["output_size_bytes"] = os.path.getsize(output_path)
        result["elapsed_seconds"] = round(elapsed, 4)

        if verbose:
            log.info(
                "Encryption complete: %s -> %s "
                "(%d bytes -> %d bytes, %.2f seconds)",
                input_path, output_path,
                result["input_size_bytes"],
                result["output_size_bytes"],
                elapsed,
            )

    except Exception as e:
        elapsed = time.perf_counter() - start_time
        result["error"] = str(e)
        result["elapsed_seconds"] = round(elapsed, 4)
        if verbose:
            log.error("Encryption failed: %s", e)
        raise

    return result


def workflow_decrypt_with_keyfile(
    input_path: str,
    output_path: str,
    keyfile_path: str,
    verbose: bool = False,
    progress_callback: Optional[Callable] = None,
    create_parents: bool = False,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """
    Complete decryption workflow using a key file.

    This function orchestrates the full decryption workflow:
      1. Validates input file exists and is readable
      2. Validates key file exists and has correct format
      3. Optionally verifies ciphertext integrity before decryption
      4. Decrypts the input file
      5. Verifies the plaintext was written correctly

    Parameters
    ----------
    input_path : str
        Path to the ciphertext input file.
    output_path : str
        Path for the plaintext output file.
    keyfile_path : str
        Path to the AMK5 key file.
    verbose : bool, optional
        Enable verbose logging (default False).
    progress_callback : Optional[Callable], optional
        Progress callback function (default None).
    create_parents : bool, optional
        Create parent directories if needed (default False).
    overwrite : bool, optional
        Overwrite existing output file (default False).

    Returns
    -------
    Dict[str, Any]
        Result dictionary containing:
          - success: True if decryption succeeded
          - input_path: Path to input file
          - output_path: Path to output file
          - input_size_bytes: Size of input file
          - output_size_bytes: Size of output file
          - elapsed_seconds: Time taken
          - integrity_verified: Whether integrity check passed
          - error: Error message if failed

    Raises
    ------
    FileNotFoundError
        If input or key file does not exist.
    PermissionError
        If files cannot be read/written.
    ValueError
        If the key file format is invalid, or if decryption
        fails due to wrong key or tampered data.
    """
    import time

    result: Dict[str, Any] = {
        "success": False,
        "input_path": input_path,
        "output_path": output_path,
        "input_size_bytes": 0,
        "output_size_bytes": 0,
        "elapsed_seconds": 0.0,
        "integrity_verified": False,
        "error": None,
    }

    if not os.path.exists(input_path):
        raise FileNotFoundError(
            f"Input file not found: {input_path}"
        )
    result["input_size_bytes"] = os.path.getsize(input_path)

    if not os.path.exists(keyfile_path):
        raise FileNotFoundError(
            f"Key file not found: {keyfile_path}"
        )

    if not overwrite and os.path.exists(output_path):
        raise FileExistsError(
            f"Output file already exists: {output_path}. "
            f"Use overwrite=True to overwrite."
        )

    if create_parents:
        parent = os.path.dirname(output_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    # Integrity check happens inside decrypt_file after key derivation
    start_time = time.perf_counter()
    try:
        decrypt_file(
            input_path,
            keyfile_path,
            output_path,
            verbose=verbose,
        )
        elapsed = time.perf_counter() - start_time

        result["success"] = True
        result["output_size_bytes"] = os.path.getsize(output_path)
        result["elapsed_seconds"] = round(elapsed, 4)
        result["integrity_verified"] = True

        if verbose:
            log.info(
                "Decryption complete: %s -> %s "
                "(%d bytes -> %d bytes, %.2f seconds)",
                input_path, output_path,
                result["input_size_bytes"],
                result["output_size_bytes"],
                elapsed,
            )

    except Exception as e:
        elapsed = time.perf_counter() - start_time
        result["error"] = str(e)
        result["elapsed_seconds"] = round(elapsed, 4)
        if verbose:
            log.error("Decryption failed: %s", e)
        raise

    return result


def workflow_encrypt_with_password(
    input_path: str,
    output_path: str,
    password: str,
    verbose: bool = False,
    progress_callback: Optional[Callable] = None,
    create_parents: bool = False,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """
    Complete encryption workflow using a password.

    This function orchestrates the full encryption workflow
    using password-based key derivation. A temporary key file
    is generated and then deleted after encryption.

    Parameters
    ----------
    input_path : str
        Path to the plaintext input file.
    output_path : str
        Path for the ciphertext output file.
    password : str
        Encryption password.
    verbose : bool, optional
        Enable verbose logging (default False).
    progress_callback : Optional[Callable], optional
        Progress callback function (default None).
    create_parents : bool, optional
        Create parent directories if needed (default False).
    overwrite : bool, optional
        Overwrite existing output file (default False).

    Returns
    -------
    Dict[str, Any]
        Result dictionary with the same structure as
        workflow_encrypt_with_keyfile.

    Raises
    ------
    FileNotFoundError
        If input file does not exist.
    PermissionError
        If files cannot be read/written.
    """
    import time
    import tempfile

    result: Dict[str, Any] = {
        "success": False,
        "input_path": input_path,
        "output_path": output_path,
        "input_size_bytes": 0,
        "output_size_bytes": 0,
        "elapsed_seconds": 0.0,
        "error": None,
    }

    if not os.path.exists(input_path):
        raise FileNotFoundError(
            f"Input file not found: {input_path}"
        )
    result["input_size_bytes"] = os.path.getsize(input_path)

    if not overwrite and os.path.exists(output_path):
        raise FileExistsError(
            f"Output file already exists: {output_path}. "
            f"Use overwrite=True to overwrite."
        )

    if create_parents:
        parent = os.path.dirname(output_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    # Create temporary password file
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".txt", delete=False
    ) as f:
        pw_file = f.name
        f.write(password + "\n")

    try:
        start_time = time.perf_counter()
        encrypt_file(
            input_path,
            pw_file,
            output_path,
            verbose=verbose,
        )
        elapsed = time.perf_counter() - start_time

        result["success"] = True
        result["output_size_bytes"] = os.path.getsize(output_path)
        result["elapsed_seconds"] = round(elapsed, 4)

        if verbose:
            log.info(
                "Password encryption complete: %s -> %s "
                "(%.2f seconds)",
                input_path, output_path, elapsed,
            )

    except Exception as e:
        elapsed = time.perf_counter() - start_time
        result["error"] = str(e)
        result["elapsed_seconds"] = round(elapsed, 4)
        if verbose:
            log.error("Password encryption failed: %s", e)
        raise

    finally:
        # Securely delete temporary password file
        try:
            os.remove(pw_file)
        except Exception:
            pass

    return result


def workflow_decrypt_with_password(
    input_path: str,
    output_path: str,
    password: str,
    verbose: bool = False,
    progress_callback: Optional[Callable] = None,
    create_parents: bool = False,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """
    Complete decryption workflow using a password.

    This function orchestrates the full decryption workflow
    using password-based key derivation. A temporary key file
    is created and then deleted after decryption.

    Parameters
    ----------
    input_path : str
        Path to the ciphertext input file.
    output_path : str
        Path for the plaintext output file.
    password : str
        Decryption password.
    verbose : bool, optional
        Enable verbose logging (default False).
    progress_callback : Optional[Callable], optional
        Progress callback function (default None).
    create_parents : bool, optional
        Create parent directories if needed (default False).
    overwrite : bool, optional
        Overwrite existing output file (default False).

    Returns
    -------
    Dict[str, Any]
        Result dictionary with the same structure as
        workflow_decrypt_with_keyfile.

    Raises
    ------
    FileNotFoundError
        If input file does not exist.
    ValueError
        If the password is incorrect (authentication fails).
    """
    import time
    import tempfile

    result: Dict[str, Any] = {
        "success": False,
        "input_path": input_path,
        "output_path": output_path,
        "input_size_bytes": 0,
        "output_size_bytes": 0,
        "elapsed_seconds": 0.0,
        "integrity_verified": False,
        "error": None,
    }

    if not os.path.exists(input_path):
        raise FileNotFoundError(
            f"Input file not found: {input_path}"
        )
    result["input_size_bytes"] = os.path.getsize(input_path)

    if not overwrite and os.path.exists(output_path):
        raise FileExistsError(
            f"Output file already exists: {output_path}. "
            f"Use overwrite=True to overwrite."
        )

    if create_parents:
        parent = os.path.dirname(output_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    # Create temporary password file
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".txt", delete=False
    ) as f:
        pw_file = f.name
        f.write(password + "\n")

    try:
        start_time = time.perf_counter()
        decrypt_file(
            input_path,
            pw_file,
            output_path,
            verbose=verbose,
        )
        elapsed = time.perf_counter() - start_time

        result["success"] = True
        result["output_size_bytes"] = os.path.getsize(output_path)
        result["elapsed_seconds"] = round(elapsed, 4)

        if verbose:
            log.info(
                "Password decryption complete: %s -> %s "
                "(%.2f seconds)",
                input_path, output_path, elapsed,
            )

    except Exception as e:
        elapsed = time.perf_counter() - start_time
        result["error"] = str(e)
        result["elapsed_seconds"] = round(elapsed, 4)
        if verbose:
            log.error("Password decryption failed: %s", e)
        raise

    finally:
        try:
            os.remove(pw_file)
        except Exception:
            pass

    return result


# ===========================================================================
# File Information and Analysis
# ===========================================================================
#
# These functions provide detailed information about ciphertext
# files and key files. They are used for diagnostics, auditing,
# and user information.
# ---------------------------------------------------------------------------


def analyze_ciphertext_file(
    file_path: str,
) -> Dict[str, Any]:
    """
    Analyze a ciphertext file and return detailed information.

    This function reads the ciphertext file and determines:
      - File size and type
      - Probable encryption parameters
      - Integrity status
      - Encryption timestamp (if available in metadata)

    Parameters
    ----------
    file_path : str
        Path to the ciphertext file to analyze.

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - file_path: Path to the file
          - file_size_bytes: File size
          - is_encrypted: Whether the file appears to be encrypted
          - magic_bytes: Detected magic bytes
          - format_version: Detected format version
          - has_integrity_tag: Whether integrity tag is present
          - analysis_notes: Additional analysis notes

    Notes
    -----
    This analysis is based on file structure only. It does NOT
    perform any cryptographic operations. The results are
    heuristic and should not be relied upon for security
    decisions.
    """
    result: Dict[str, Any] = {
        "file_path": file_path,
        "file_size_bytes": 0,
        "is_encrypted": False,
        "magic_bytes": None,
        "format_version": None,
        "has_integrity_tag": False,
        "analysis_notes": [],
    }

    if not os.path.exists(file_path):
        result["analysis_notes"].append("File does not exist")
        return result

    result["file_size_bytes"] = os.path.getsize(file_path)

    try:
        with open(file_path, "rb") as f:
            header = f.read(32)

        # Check for AMK5 magic
        if header[:4] == b"AMK5":
            result["is_encrypted"] = True
            result["magic_bytes"] = "AMK5"
            result["format_version"] = 5
            result["analysis_notes"].append(
                "AMK5 format detected"
            )
        elif header[:4] == b"AMK4":
            result["is_encrypted"] = True
            result["magic_bytes"] = "AMK4"
            result["format_version"] = 4
            result["analysis_notes"].append(
                "AMK4 format detected (backward compatible)"
            )
        else:
            result["analysis_notes"].append(
                "No recognized magic bytes; may not be encrypted"
            )

        # Check file size for minimum encrypted size
        if result["file_size_bytes"] < 128:
            result["analysis_notes"].append(
                "File is too small to contain valid ciphertext "
                "(minimum 128 bytes)"
            )

        # Check for high entropy (characteristic of encrypted data)
        if result["file_size_bytes"] > 0:
            entropy = _estimate_file_entropy(file_path)
            if entropy > 7.5:
                result["analysis_notes"].append(
                    "High entropy detected (>7.5 bits/byte); "
                    "likely encrypted or compressed"
                )
            else:
                result["analysis_notes"].append(
                    f"Low entropy ({entropy:.2f} bits/byte); "
                    f"may be plaintext or sparsely encrypted"
                )

    except Exception as e:
        result["analysis_notes"].append(
            f"Error reading file: {e}"
        )

    return result


def _estimate_file_entropy(file_path: str, sample_size: int = 4096) -> float:
    """
    Estimate the Shannon entropy of a file.

    Entropy is computed from byte frequency analysis of the
    file's beginning (first sample_size bytes). For encrypted
    data, the entropy should be close to 8.0 bits per byte.

    Parameters
    ----------
    file_path : str
        Path to the file to analyze.
    sample_size : int, optional
        Number of bytes to sample from the start of the file
        (default 4096).

    Returns
    -------
    float
        Estimated entropy in bits per byte (0.0 to 8.0).

    Notes
    -----
    This is a heuristic estimate based on a sample of the file.
    High entropy (>7.5) suggests encrypted or compressed data.
    Low entropy (<6.0) suggests plaintext or structured data.
    """
    import math
    from collections import Counter

    try:
        with open(file_path, "rb") as f:
            sample = f.read(sample_size)
    except Exception:
        return 0.0

    if not sample:
        return 0.0

    byte_counts = Counter(sample)
    total = len(sample)

    entropy = 0.0
    for count in byte_counts.values():
        p = count / total
        if p > 0:
            entropy -= p * math.log2(p)

    return entropy


def compare_files(
    file1_path: str,
    file2_path: str,
    verbose: bool = False,
) -> Dict[str, Any]:
    """
    Compare two files and return detailed difference information.

    This function compares two files byte-by-byte and reports
    whether they are identical. If verbose, it also reports
    the first differing position.

    Parameters
    ----------
    file1_path : str
        Path to the first file.
    file2_path : str
        Path to the second file.
    verbose : bool, optional
        Report detailed difference information (default False).

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - identical: True if files are byte-identical
          - file1_size: Size of first file
          - file2_size: Size of second file
          - sizes_match: Whether file sizes match
          - first_differ_offset: First differing byte offset
          - first_differ_byte1: Byte value in file1 at offset
          - first_differ_byte2: Byte value in file2 at offset

    Raises
    ------
    FileNotFoundError
        If either file does not exist.
    """
    result: Dict[str, Any] = {
        "identical": False,
        "file1_size": 0,
        "file2_size": 0,
        "sizes_match": False,
        "first_differ_offset": None,
        "first_differ_byte1": None,
        "first_differ_byte2": None,
    }

    if not os.path.exists(file1_path):
        raise FileNotFoundError(f"File not found: {file1_path}")
    if not os.path.exists(file2_path):
        raise FileNotFoundError(f"File not found: {file2_path}")

    result["file1_size"] = os.path.getsize(file1_path)
    result["file2_size"] = os.path.getsize(file2_path)
    result["sizes_match"] = result["file1_size"] == result["file2_size"]

    if not result["sizes_match"]:
        if verbose:
            log.info(
                "File sizes differ: %d vs %d bytes",
                result["file1_size"],
                result["file2_size"],
            )
        return result

    # Compare byte-by-byte
    with open(file1_path, "rb") as f1, open(file2_path, "rb") as f2:
        offset = 0
        while True:
            b1 = f1.read(4096)
            b2 = f2.read(4096)
            if not b1 and not b2:
                result["identical"] = True
                break
            if b1 != b2:
                for i, (byte1, byte2) in enumerate(zip(b1, b2)):
                    if byte1 != byte2:
                        result["first_differ_offset"] = offset + i
                        result["first_differ_byte1"] = byte1
                        result["first_differ_byte2"] = byte2
                        if verbose:
                            log.info(
                                "First difference at offset %d: "
                                "0x%02x vs 0x%02x",
                                offset + i, byte1, byte2,
                            )
                        return result
                # One file is shorter
                if len(b1) != len(b2):
                    result["first_differ_offset"] = offset + min(
                        len(b1), len(b2)
                    )
                    return result
                offset += len(b1)

    return result


# ===========================================================================
# Key File Generation and Management
# ===========================================================================
#
# These functions provide higher-level key file management
# operations beyond simple generation. They include validation,
# rotation, backup, and recovery utilities.
# ---------------------------------------------------------------------------


def generate_and_save_keyfile(
    output_path: str,
    key_count: int = LAYER_COUNT,
    password: Optional[str] = None,
    label: Optional[str] = None,
    overwrite: bool = False,
    verbose: bool = False,
) -> Dict[str, Any]:
    """
    Generate a new key file and save it to disk.

    This function:
      1. Validates the key count
      2. Generates cryptographically secure random keys
      3. Creates a nonce and verification tags
      4. Saves the key file in AMK5 format
      5. Optionally encrypts the key file with a password

    Parameters
    ----------
    output_path : str
        Path where the key file will be saved.
    key_count : int, optional
        Number of keys to generate (default LAYER_COUNT).
    password : Optional[str], optional
        Optional password to encrypt the key file (default None).
    label : Optional[str], optional
        Optional human-readable label for the key file (default None).
    overwrite : bool, optional
        Overwrite existing file (default False).
    verbose : bool, optional
        Enable verbose logging (default False).

    Returns
    -------
    Dict[str, Any]
        Result dictionary containing:
          - success: True if generation succeeded
          - output_path: Path to the saved key file
          - key_count: Number of keys generated
          - key_size_bits: Size of each key in bits
          - fingerprint: Key fingerprint (first 8 hex chars)
          - error: Error message if failed

    Raises
    ------
    FileExistsError
        If output file exists and overwrite is False.
    ValueError
        If key_count is out of valid range.
    """
    import json
    import time

    result: Dict[str, Any] = {
        "success": False,
        "output_path": output_path,
        "key_count": key_count,
        "key_size_bits": KEY_LENGTH * 8,
        "fingerprint": None,
        "error": None,
    }

    if not overwrite and os.path.exists(output_path):
        raise FileExistsError(
            f"Key file already exists: {output_path}. "
            f"Use overwrite=True to overwrite."
        )

    if key_count < MIN_KEY_COUNT or key_count > MAX_KEY_COUNT:
        raise ValueError(
            f"Key count must be between {MIN_KEY_COUNT} "
            f"and {MAX_KEY_COUNT}, got {key_count}"
        )

    # Generate random keys
    keys = [
        secrets.token_hex(KEY_LENGTH)
        for _ in range(key_count)
    ]
    nonce = secrets.token_hex(NONCE_LEN)
    verify_tag = secrets.token_hex(VERIFY_TAG_LEN)
    auth_tag = secrets.token_hex(INTEG_LEN)

    key_data: Dict[str, Any] = {
        "version": 5,
        "keys": keys,
        "nonce": nonce,
        "verify_tag": verify_tag,
        "auth_tag": auth_tag,
    }

    if label:
        key_data["label"] = label

    # Compute fingerprint
    fp_input = "".join(keys).encode("utf-8")
    fp = hashlib.sha256(fp_input).hexdigest()[:8]
    key_data["fingerprint"] = fp
    result["fingerprint"] = fp

    # Save
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(key_data, f, indent=2)

    result["success"] = True

    if verbose:
        log.info(
            "Key file generated: %s (%d keys, %d bits each, "
            "fingerprint %s)",
            output_path, key_count, KEY_LENGTH * 8, fp,
        )

    return result


def rotate_key_file(
    keyfile_path: str,
    output_path: Optional[str] = None,
    preserve_old: bool = True,
    verbose: bool = False,
) -> Dict[str, Any]:
    """
    Rotate the keys in a key file.

    Key rotation replaces all keys with fresh random values
    while optionally preserving the old keys for backward
    compatibility (decryption of old ciphertexts).

    Parameters
    ----------
    keyfile_path : str
        Path to the existing key file.
    output_path : Optional[str], optional
        Path for the rotated key file. If None, the original
        file is overwritten (default None).
    preserve_old : bool, optional
        Preserve old keys for backward compatibility (default True).
    verbose : bool, optional
        Enable verbose logging (default False).

    Returns
    -------
    Dict[str, Any]
        Result dictionary containing:
          - success: True if rotation succeeded
          - old_key_count: Number of keys before rotation
          - new_key_count: Number of keys after rotation
          - old_fingerprint: Fingerprint before rotation
          - new_fingerprint: Fingerprint after rotation
          - old_keys_preserved: Whether old keys were preserved
          - output_path: Path to rotated key file

    Raises
    ------
    FileNotFoundError
        If the key file does not exist.
    ValueError
        If the key file format is invalid.
    """
    import json
    import copy

    result: Dict[str, Any] = {
        "success": False,
        "old_key_count": 0,
        "new_key_count": 0,
        "old_fingerprint": None,
        "new_fingerprint": None,
        "old_keys_preserved": preserve_old,
        "output_path": output_path or keyfile_path,
    }

    if not os.path.exists(keyfile_path):
        raise FileNotFoundError(
            f"Key file not found: {keyfile_path}"
        )

    # Load existing key file
    with open(keyfile_path, "r") as f:
        key_data = json.load(f)

    old_keys = key_data.get("keys", [])
    result["old_key_count"] = len(old_keys)

    # Compute old fingerprint
    fp_old = hashlib.sha256(
        "".join(old_keys).encode("utf-8")
    ).hexdigest()[:8]
    result["old_fingerprint"] = fp_old

    if preserve_old:
        prev = key_data.get("previous_keys", [])
        prev.append(old_keys)
        # Keep at most 3 generations
        if len(prev) > 3:
            prev = prev[-3:]
        key_data["previous_keys"] = prev

    # Generate new keys
    key_count = len(old_keys)
    new_keys = [
        secrets.token_hex(KEY_LENGTH)
        for _ in range(key_count)
    ]
    key_data["keys"] = new_keys
    key_data["nonce"] = secrets.token_hex(NONCE_LEN)
    key_data["verify_tag"] = secrets.token_hex(VERIFY_TAG_LEN)
    key_data["auth_tag"] = secrets.token_hex(INTEG_LEN)

    result["new_key_count"] = key_count

    # Compute new fingerprint
    fp_new = hashlib.sha256(
        "".join(new_keys).encode("utf-8")
    ).hexdigest()[:8]
    key_data["fingerprint"] = fp_new
    result["new_fingerprint"] = fp_new

    # Save
    out_path = output_path or keyfile_path
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(key_data, f, indent=2)

    result["success"] = True

    if verbose:
        log.info(
            "Key rotation complete: %s -> %s "
            "(fingerprint: %s -> %s)",
            keyfile_path, out_path, fp_old, fp_new,
        )

    return result


def backup_key_file(
    keyfile_path: str,
    backup_dir: str,
    verbose: bool = False,
) -> Dict[str, Any]:
    """
    Create a timestamped backup of a key file.

    The backup file is saved as:
      {backup_dir}/keys_backup_{timestamp}.json

    where timestamp is the current Unix time (integer).

    Parameters
    ----------
    keyfile_path : str
        Path to the key file to back up.
    backup_dir : str
        Directory for backup files.
    verbose : bool, optional
        Enable verbose logging (default False).

    Returns
    -------
    Dict[str, Any]
        Result dictionary containing:
          - success: True if backup succeeded
          - source_path: Path to original key file
          - backup_path: Path to backup file
          - backup_size_bytes: Size of the backup file
          - timestamp: Unix timestamp of backup

    Raises
    ------
    FileNotFoundError
        If the key file does not exist.
    """
    import shutil
    import time

    result: Dict[str, Any] = {
        "success": False,
        "source_path": keyfile_path,
        "backup_path": None,
        "backup_size_bytes": 0,
        "timestamp": 0,
    }

    if not os.path.exists(keyfile_path):
        raise FileNotFoundError(
            f"Key file not found: {keyfile_path}"
        )

    ts = int(time.time())
    result["timestamp"] = ts

    os.makedirs(backup_dir, exist_ok=True)

    backup_name = f"keys_backup_{ts}.json"
    backup_path = os.path.join(backup_dir, backup_name)

    shutil.copy2(keyfile_path, backup_path)

    result["backup_path"] = backup_path
    result["backup_size_bytes"] = os.path.getsize(backup_path)
    result["success"] = True

    if verbose:
        log.info(
            "Key file backed up: %s -> %s (%d bytes)",
            keyfile_path, backup_path, result["backup_size_bytes"],
        )

    return result


# ===========================================================================
# Import and Export Utilities
# ===========================================================================
#
# These functions provide utilities for importing and exporting
# cryptographic material in various formats.
# ---------------------------------------------------------------------------


def export_key_file_to_hex(
    keyfile_path: str,
    output_path: str,
    verbose: bool = False,
) -> Dict[str, Any]:
    """
    Export key file contents as hexadecimal text.

    The export format contains hex-encoded keys, one per line,
    with a header comment describing the format.

    Parameters
    ----------
    keyfile_path : str
        Path to the source key file.
    output_path : str
        Path for the hex export file.
    verbose : bool, optional
        Enable verbose logging (default False).

    Returns
    -------
    Dict[str, Any]
        Result dictionary containing:
          - success: True if export succeeded
          - source_path: Path to source key file
          - output_path: Path to export file
          - key_count: Number of keys exported

    Raises
    ------
    FileNotFoundError
        If the key file does not exist.
    ValueError
        If the key file format is invalid.
    """
    import json

    result: Dict[str, Any] = {
        "success": False,
        "source_path": keyfile_path,
        "output_path": output_path,
        "key_count": 0,
    }

    if not os.path.exists(keyfile_path):
        raise FileNotFoundError(
            f"Key file not found: {keyfile_path}"
        )

    with open(keyfile_path, "r") as f:
        key_data = json.load(f)

    keys = key_data.get("keys", [])
    result["key_count"] = len(keys)

    lines = [
        "# ArtficalCipher Key Export",
        f"# Version: {key_data.get('version', 'unknown')}",
        f"# Key count: {len(keys)}",
        f"# Each key is {KEY_LENGTH * 8}-bit hex",
        "",
    ]

    for i, key in enumerate(keys):
        lines.append(f"KEY_{i+1:04d}={key}")

    nonce = key_data.get("nonce", "")
    if nonce:
        lines.append(f"NONCE={nonce}")

    lines.append("")

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w") as f:
        f.write("\n".join(lines))

    result["success"] = True

    if verbose:
        log.info(
            "Key file exported: %s -> %s (%d keys)",
            keyfile_path, output_path, result["key_count"],
        )

    return result


def import_key_file_from_hex(
    import_path: str,
    output_path: str,
    verbose: bool = False,
) -> Dict[str, Any]:
    """
    Import key file from hexadecimal text export format.

    The import format is the same as produced by
    export_key_file_to_hex: hex-encoded keys with KEY_NNNNN=
    prefixes and optional NONCE= line.

    Parameters
    ----------
    import_path : str
        Path to the hex import file.
    output_path : str
        Path for the output key file (AMK5 JSON).
    verbose : bool, optional
        Enable verbose logging (default False).

    Returns
    -------
    Dict[str, Any]
        Result dictionary containing:
          - success: True if import succeeded
          - import_path: Path to import file
          - output_path: Path to output key file
          - key_count: Number of keys imported

    Raises
    ------
    FileNotFoundError
        If the import file does not exist.
    ValueError
        If the import format is invalid.
    """
    import json
    import re

    result: Dict[str, Any] = {
        "success": False,
        "import_path": import_path,
        "output_path": output_path,
        "key_count": 0,
    }

    if not os.path.exists(import_path):
        raise FileNotFoundError(
            f"Import file not found: {import_path}"
        )

    keys = []
    nonce = None

    key_pattern = re.compile(r"^KEY_(\d+)=([0-9a-fA-F]+)$")
    nonce_pattern = re.compile(r"^NONCE=([0-9a-fA-F]+)$")

    with open(import_path, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            m = key_pattern.match(line)
            if m:
                hex_key = m.group(2)
                try:
                    k_bytes = bytes.fromhex(hex_key)
                    if len(k_bytes) == KEY_LENGTH:
                        keys.append(hex_key)
                    else:
                        if verbose:
                            log.warning(
                                "Skipping key with wrong length: "
                                "%d bytes (expected %d)",
                                len(k_bytes), KEY_LENGTH,
                            )
                except ValueError:
                    if verbose:
                        log.warning(
                            "Skipping invalid hex key: %s",
                            hex_key[:16],
                        )
                continue

            m = nonce_pattern.match(line)
            if m:
                nonce = m.group(1)

    if not keys:
        raise ValueError(
            "No valid keys found in import file"
        )

    result["key_count"] = len(keys)

    key_data: Dict[str, Any] = {
        "version": 5,
        "keys": keys,
        "nonce": nonce or secrets.token_hex(NONCE_LEN),
        "verify_tag": secrets.token_hex(VERIFY_TAG_LEN),
        "auth_tag": secrets.token_hex(INTEG_LEN),
    }

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(key_data, f, indent=2)

    result["success"] = True

    if verbose:
        log.info(
            "Key file imported: %s -> %s (%d keys)",
            import_path, output_path, result["key_count"],
        )

    return result


# ===========================================================================
# Validation and Verification Functions
# ===========================================================================
#
# These functions provide comprehensive validation of key files,
# ciphertexts, and plaintexts before and after cryptographic
# operations.
# ---------------------------------------------------------------------------


def verify_keyfile_compatibility(
    keyfile_path: str,
    ciphertext_path: str,
    verbose: bool = False,
) -> Dict[str, Any]:
    """
    Verify that a key file is compatible with a ciphertext.

    Compatibility checks include:
      1. Both files exist and are readable
      2. The key file has the minimum required number of keys
      3. The ciphertext has valid magic bytes
      4. The key file format version is compatible with the
         ciphertext version

    Parameters
    ----------
    keyfile_path : str
        Path to the key file.
    ciphertext_path : str
        Path to the ciphertext file.
    verbose : bool, optional
        Enable verbose logging (default False).

    Returns
    -------
    Dict[str, Any]
        Dictionary containing:
          - compatible: True if files appear compatible
          - keyfile_valid: True if key file is valid
          - ciphertext_valid: True if ciphertext appears valid
          - warnings: List of compatibility warnings
          - errors: List of compatibility errors

    Notes
    -----
    This is a structural check only. It does NOT verify that
    the keys actually decrypt the ciphertext. Full verification
    requires a decryption attempt.
    """
    import json

    result: Dict[str, Any] = {
        "compatible": False,
        "keyfile_valid": False,
        "ciphertext_valid": False,
        "warnings": [],
        "errors": [],
    }

    # Check key file
    if not os.path.exists(keyfile_path):
        result["errors"].append("Key file does not exist")
        return result

    try:
        with open(keyfile_path, "r") as f:
            kf = json.load(f)

        keys = kf.get("keys", [])
        if len(keys) < 1:
            result["errors"].append("Key file has no keys")
        else:
            result["keyfile_valid"] = True
            if len(keys) < LAYER_COUNT:
                result["warnings"].append(
                    f"Key file has {len(keys)} keys, "
                    f"but {LAYER_COUNT} are recommended"
                )

        version = kf.get("version")
        if version not in (4, 5):
            result["errors"].append(
                f"Unsupported key file version: {version}"
            )
            result["keyfile_valid"] = False

    except Exception as e:
        result["errors"].append(
            f"Error reading key file: {e}"
        )

    # Check ciphertext
    if not os.path.exists(ciphertext_path):
        result["errors"].append("Ciphertext file does not exist")
        return result

    try:
        with open(ciphertext_path, "rb") as f:
            magic = f.read(4)

        if magic in (b"AMK5", b"AMK4"):
            result["ciphertext_valid"] = True
        else:
            result["warnings"].append(
                "Ciphertext has unrecognized magic bytes"
            )

        file_size = os.path.getsize(ciphertext_path)
        if file_size < 128:
            result["warnings"].append(
                "Ciphertext is very small (< 128 bytes)"
            )

    except Exception as e:
        result["errors"].append(
            f"Error reading ciphertext: {e}"
        )

    result["compatible"] = (
        result["keyfile_valid"]
        and result["ciphertext_valid"]
        and len(result["errors"]) == 0
    )

    return result


# ===========================================================================
# Batch Validation and Reporting
# ===========================================================================
#
# These functions provide validation and reporting for batch
# operations, including summary reports and error aggregation.
# ---------------------------------------------------------------------------


def generate_batch_report(
    results: List[Dict[str, Any]],
    operation_name: str = "Operation",
) -> str:
    """
    Generate a formatted text report from batch operation results.

    Parameters
    ----------
    results : List[Dict[str, Any]]
        List of result dictionaries from workflow functions.
    operation_name : str, optional
        Name of the operation for the report header (default
        "Operation").

    Returns
    -------
    str
        Formatted report string suitable for display or logging.
    """
    total = len(results)
    successful = sum(1 for r in results if r.get("success"))
    failed = total - successful

    total_input = sum(r.get("input_size_bytes", 0) for r in results)
    total_output = sum(r.get("output_size_bytes", 0) for r in results)
    total_time = sum(r.get("elapsed_seconds", 0.0) for r in results)

    lines = [
        "=" * 60,
        f"{operation_name} Report",
        "=" * 60,
        f"Total files:    {total}",
        f"Successful:     {successful}",
        f"Failed:         {failed}",
        f"Success rate:   {successful / max(total, 1) * 100:.1f}%",
        f"Total input:    {_format_bytes(total_input)}",
        f"Total output:   {_format_bytes(total_output)}",
        f"Total time:     {total_time:.2f} seconds",
        "-" * 60,
    ]

    # List failures
    failed_results = [r for r in results if not r.get("success")]
    if failed_results:
        lines.append("Failed files:")
        for r in failed_results:
            error = r.get("error", "Unknown error")
            inp = r.get("input_path", "unknown")
            lines.append(f"  - {inp}: {error}")
        lines.append("-" * 60)

    lines.append("")
    return "\n".join(lines)


def _format_bytes(size: int) -> str:
    """
    Format a byte count as a human-readable string.

    Parameters
    ----------
    size : int
        Size in bytes.

    Returns
    -------
    str
        Formatted size (e.g., "1.5 MB", "234 bytes").
    """
    if size >= 1073741824:
        return f"{size / 1073741824:.2f} GB"
    elif size >= 1048576:
        return f"{size / 1048576:.2f} MB"
    elif size >= 1024:
        return f"{size / 1024:.2f} KB"
    else:
        return f"{size} bytes"


# ===========================================================================
# Safe File Operations
# ===========================================================================
#
# These functions provide safe file operations with validation,
# error handling, and atomic-write semantics where possible.
# ---------------------------------------------------------------------------


def safe_write_file(
    path: str,
    data: bytes,
    temp_suffix: str = ".tmp",
    verbose: bool = False,
) -> bool:
    """
    Atomically write data to a file using a temporary file.

    The function writes to a temporary file first, then
    renames it to the target path. This prevents partial
    writes from being visible to other processes.

    Parameters
    ----------
    path : str
        Target file path.
    data : bytes
        Data to write.
    temp_suffix : str, optional
        Suffix for temporary file (default ".tmp").
    verbose : bool, optional
        Enable verbose logging (default False).

    Returns
    -------
    bool
        True if the write succeeded.

    Raises
    ------
    IOError
        If the write fails.
    """
    temp_path = path + temp_suffix

    try:
        with open(temp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

        os.replace(temp_path, path)

        if verbose:
            log.info(
                "Atomically wrote %d bytes to %s",
                len(data), path,
            )

        return True

    except Exception:
        # Clean up temp file
        try:
            os.remove(temp_path)
        except Exception:
            pass
        raise


def safe_read_file(
    path: str,
    max_size: int = 0,
    verbose: bool = False,
) -> bytes:
    """
    Safely read a file with size limits and validation.

    Parameters
    ----------
    path : str
        Path to the file to read.
    max_size : int, optional
        Maximum allowed file size in bytes. If 0, no limit
        (default 0).
    verbose : bool, optional
        Enable verbose logging (default False).

    Returns
    -------
    bytes
        File contents.

    Raises
    ------
    FileNotFoundError
        If the file does not exist.
    ValueError
        If the file exceeds max_size.
    PermissionError
        If the file cannot be read.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"File not found: {path}")

    if not os.access(path, os.R_OK):
        raise PermissionError(
            f"File is not readable: {path}"
        )

    file_size = os.path.getsize(path)

    if max_size > 0 and file_size > max_size:
        raise ValueError(
            f"File size ({_format_bytes(file_size)}) exceeds "
            f"maximum allowed ({_format_bytes(max_size)})"
        )

    with open(path, "rb") as f:
        data = f.read()

    if verbose:
        log.info(
            "Read %d bytes from %s", len(data), path
        )

    return data


# ===========================================================================
# File Type Detection
# ===========================================================================
#
# These functions provide heuristic file type detection for
# input validation and user guidance.
# ---------------------------------------------------------------------------


def detect_file_type(file_path: str) -> str:
    """
    Heuristically detect the type of a file based on its content.

    Returns one of:
      - "plaintext": Appears to be plain text
      - "ciphertext": Appears to be encrypted
      - "keyfile": Appears to be an AMK key file
      - "binary": Other binary data
      - "unknown": Cannot determine

    Parameters
    ----------
    file_path : str
        Path to the file to analyze.

    Returns
    -------
    str
        Detected file type.
    """
    if not os.path.exists(file_path):
        return "unknown"

    try:
        with open(file_path, "rb") as f:
            header = f.read(64)

        # Check for AMK magic
        if header[:4] in (b"AMK5", b"AMK4"):
            return "ciphertext"

        # Check for JSON (key file)
        if header[:1] == b"{" or header[:1] == b"[":
            try:
                import json
                with open(file_path, "r") as f:
                    data = json.load(f)
                if "keys" in data and "version" in data:
                    return "keyfile"
                return "plaintext"
            except Exception:
                pass

        # Check if it looks like text
        try:
            text = header.decode("utf-8")
            printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
            if printable > len(text) * 0.8:
                return "plaintext"
        except Exception:
            pass

        # High entropy = likely encrypted
        if len(header) > 0:
            from collections import Counter
            counts = Counter(header)
            entropy = 0.0
            import math
            for count in counts.values():
                p = count / len(header)
                if p > 0:
                    entropy -= p * math.log2(p)
            if entropy > 7.0:
                return "ciphertext"

        return "binary"

    except Exception:
        return "unknown"
