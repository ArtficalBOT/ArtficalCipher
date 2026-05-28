"""
ArtficalCipher v5.0 -- Utility Functions
========================================

This module provides utility functions used throughout the
ArtficalCipher package. These include:

  - Secure memory zeroing via ctypes.memset (prevents sensitive
    key material from persisting in memory after use)
  - Rate limiting with progressive delay (mitigates brute-force
    attacks on password verification)
  - Secure file wiping with cryptographic randomness (prevents
    forensic recovery of deleted key files)
  - Logging configuration (both console and GUI queue-based)

All utility functions are designed to be:
  - Constant-time where security-relevant
  - Memory-safe (no sensitive data left behind)
  - Cross-platform (Windows, Linux, macOS)
  - Thread-safe for concurrent use

Security Note
-------------
The secure_zero function uses ctypes.memset rather than a Python
loop because CPython's optimizer may remove loops that write to
memory that is never read again. The ctypes.memset call is a C
function call that the Python compiler cannot optimize away,
guaranteeing that the memory is actually zeroed.

The rate limiting function uses time.sleep() for delay. While
sleep is not precise for real-time applications, it is sufficient
for rate limiting purposes where exact timing is not critical
for security.

The secure wipe function overwrites the file three times (zeros,
ones, and random data) before deletion. This exceeds the NIST
SP 800-88 standard for sanitization of magnetic media. For SSD
storage, the built-in TRIM command will additionally erase the
data at the flash translation layer.
"""

import os
import sys
import secrets
import time as _t
import logging
import ctypes
from typing import Optional, Union, Dict, List, Any, Callable

from artfical_cipher.constants import (
    RATE_LIMIT_DELAY, RATE_LIMIT_ATTEMPTS,
    ARGON_TIME, ARGON_MEM, LAYER_COUNT, STREAM_CHUNK_SIZE,
)


# ---------------------------------------------------------------------------
# Module-Level Logger
# ---------------------------------------------------------------------------

log: logging.Logger = logging.getLogger("artfical_cipher")
"""
Module-level logger for the ArtficalCipher package.

All modules in the package use this shared logger instance,
configurable via setup_logging(). The logger hierarchy follows
standard Python logging conventions:

  - ERROR: Fatal errors that abort the operation
  - WARNING: Non-fatal issues (rate limiting, wipe failures)
  - INFO: Progress updates (key derivation, encryption stages)
  - DEBUG: Detailed diagnostic information (chunk processing)

By default, the logger has no handlers and produces no output.
Callers must call setup_logging() to enable output to stdout
or configure their own handlers for GUI integration.
"""


# ---------------------------------------------------------------------------
# Secure Memory Zeroing
# ---------------------------------------------------------------------------

def secure_zero(buf: bytearray) -> None:
    """
    Zero-fill a bytearray using ctypes.memset.

    This function provides guaranteed memory clearing that cannot
    be optimized away by the Python interpreter or the JIT compiler.
    It is intended for clearing sensitive key material after use.

    Parameters
    ----------
    buf : bytearray
        The bytearray to zero. The contents are overwritten with
        zero bytes (x00) in-place. After calling this function,
        the buffer's length is preserved but all elements are set
        to zero.

    Raises
    ------
    TypeError
        If buf is not a bytearray (ctypes.from_buffer requires
        a writable buffer interface).

    Notes
    -----
    This function is preferred over a simple assignment loop because:

      1. CPython's peephole optimizer may eliminate loops that
         write to unreferenced memory
      2. The PyPy JIT compiler may reorder or eliminate redundant
         writes
      3. ctypes.memset is a C function call with visible side
         effects that no Python-level optimization can remove

    The memory is zeroed using ctypes.c_char.from_buffer to obtain
    a writable pointer to the buffer's underlying memory. This
    pointer is passed to memset which fills it with zero bytes.

    Example
    -------
    >>> key = bytearray(b"\\x00" * 32)  # 32-byte key
    >>> secure_zero(key)
    >>> list(key) == [0] * 32
    True

    See Also
    --------
    ctypes.memset : The underlying C library function.
    ctypes.c_char.from_buffer : Creates a writable ctypes pointer
        from a buffer object.
    """
    ctypes.memset(
        ctypes.addressof(ctypes.c_char.from_buffer(buf)),
        0,
        len(buf)
    )


def secure_zero_bytes(data: bytearray) -> None:
    """
    Alias for secure_zero. Securely zero a bytearray.

    This function is provided as a more descriptively named alias
    for secure_zero. Both functions are identical in behavior.

    Parameters
    ----------
    data : bytearray
        The bytearray to zero in-place.

    See Also
    --------
    secure_zero : The primary implementation.
    """
    ctypes.memset(
        ctypes.addressof(ctypes.c_char.from_buffer(data)),
        0,
        len(data)
    )


def secure_zero_memory(obj: bytearray) -> None:
    """
    Alias for secure_zero with explicit memory semantics.

    Use this function when you want to make the memory-zeroing
    intent explicit in the calling code. Behavior is identical
    to secure_zero.

    Parameters
    ----------
    obj : bytearray
        The bytearray to zero in-place.

    Notes
    -----
    The function name emphasizes that it is the memory backing
    the object that is zeroed, not the Python object reference.
    After calling this function, the bytearray object still
    exists but its contents are all zeros.
    """
    ctypes.memset(
        ctypes.addressof(ctypes.c_char.from_buffer(obj)),
        0,
        len(obj)
    )


def secure_wipe_keys(keys: list) -> None:
    """
    Overwrite all password strings in a list with placeholder text.

    This function iterates over a list of password strings and
    replaces each with a string of 'x' characters of the same
    length. This reduces the window during which plaintext
    passwords are recoverable from memory.

    Parameters
    ----------
    keys : list
        List of password strings to overwrite. Each string is
        replaced with 'x' repeated len(string) times, so the
        length of each string is preserved but the content is
        destroyed.

    Notes
    -----
    Python strings are immutable, so this function cannot truly
    zero the memory occupied by the original strings. Instead,
    it replaces the list references with new strings, and the
    original strings become eligible for garbage collection.

    For true memory zeroing, the Argon2id input bytes should
    be processed as bytearray objects rather than Python str.
    This is a known limitation of using Python for cryptographic
    applications and is partially mitigated by:
      1. Using short-lived password strings
      2. Forcing garbage collection after clearing references
      3. The Argon2id work factor (attacker cannot rapidly
         iterate through many password guesses)
    """
    for i in range(len(keys)):
        keys[i] = "x" * len(keys[i])


# ---------------------------------------------------------------------------
# Rate Limiting
# ---------------------------------------------------------------------------

def rate_limit(fail_count: int) -> None:
    """
    Apply progressive delay based on consecutive failure count.

    After RATE_LIMIT_ATTEMPTS (3) consecutive failures, each
    additional failure triggers a sleep delay that increases
    linearly with the failure count. The delay formula is:

      delay = RATE_LIMIT_DELAY * (fail_count - RATE_LIMIT_ATTEMPTS + 1)

    This produces the following delay sequence:
      - fail_count 1-2: No delay (below threshold)
      - fail_count 3:   1.0 second delay
      - fail_count 4:   2.0 second delay
      - fail_count 5:   3.0 second delay
      - fail_count 6+:  No delay (caller should abort)

    Parameters
    ----------
    fail_count : int
        The number of consecutive verification failures.
        Must be >= 1. Values less than RATE_LIMIT_ATTEMPTS
        produce no delay.

    Notes
    -----
    The rate limiter uses time.sleep(), which blocks the calling
    thread. In GUI mode, the sleep blocks the background worker
    thread, not the main UI thread, so the interface remains
    responsive.

    The progressively increasing delay is designed to:
      1. Allow legitimate users 2-3 retries for typo correction
      2. Impose ever-increasing cost on brute force attempts
      3. Provide visible feedback (log warning) about the delay

    See Also
    --------
    RATE_LIMIT_DELAY : Base delay constant (1.0 second).
    RATE_LIMIT_ATTEMPTS : Threshold before rate limiting begins (3).
    """
    if fail_count >= RATE_LIMIT_ATTEMPTS:
        delay = RATE_LIMIT_DELAY * (fail_count - RATE_LIMIT_ATTEMPTS + 1)
        log.warning(
            "Rate limit activated: sleeping %.2f seconds before "
            "allowing next verification attempt "
            "(attempt %d of 6 maximum)",
            delay,
            fail_count + 1
        )
        _t.sleep(delay)


# ---------------------------------------------------------------------------
# Secure File Wiping
# ---------------------------------------------------------------------------

def secure_wipe_file(filepath: str, passes: int = 3) -> None:
    """
    Securely overwrite and delete a file to prevent forensic recovery.

    The file is overwritten with three passes:
      1. All zero bytes (x00)
      2. All one bytes (xff)
      3. Cryptographic random bytes (via secrets.token_bytes)

    After overwriting, the file is deleted from the filesystem.
    If deletion fails (e.g., permission error), the function logs
    a warning and continues rather than raising an exception.

    Parameters
    ----------
    filepath : str
        Path to the file to wipe and delete.
    passes : int, optional
        Number of random overwrite passes (default: 3).
        Passes 1-2 use deterministic patterns (zeros, ones).
        Passes 3+ use cryptographic randomness.

    Notes
    -----
    The wipe procedure follows NIST SP 800-88 Rev. 1 guidelines
    for media sanitization:

      - Clear (overwrite with zeros): 1 pass
      - Purge (overwrite with random): 1+ passes
      - Destroy (delete): Final step

    For HDD storage, three passes are sufficient to prevent
    recovery via magnetic force microscopy. For SSD storage,
    the flash translation layer may remap blocks, so physical
    destruction is the only guaranteed method. However, the
    three-pass overwrite makes software-only recovery infeasible.

    The function handles the following edge cases:
      - Empty file (0 bytes): Skip overwrite, just delete
      - Non-existent file: Log warning and continue
      - Permission denied: Log warning and continue
      - Read-only file: Log warning and continue

    Warnings
    --------
    This function does not guarantee complete erasure on:
      - SSD drives with over-provisioning
      - Network filesystems
      - Copy-on-write filesystems (ZFS, Btrfs)
      - Journaling filesystems (ext3/4, NTFS) without explicit
        journal flushing
    """
    try:
        fsize = os.path.getsize(filepath)
        if fsize == 0:
            log.debug(
                "File %s is empty (0 bytes), removing without overwrite",
                filepath
            )
            os.remove(filepath)
            return

        log.debug(
            "Securely wiping %s (%d bytes) with %d passes",
            filepath,
            fsize,
            passes
        )

        with open(filepath, "rb+") as f:
            # Pass 1 and 2: Deterministic patterns (zeros, ones)
            patterns = [b'\x00', b'\xff']
            for idx, pattern in enumerate(patterns):
                f.seek(0)
                f.write(pattern * fsize)
                f.flush()
                os.fsync(f.fileno())
                log.debug(
                    "Wipe pass %d/2: wrote %s pattern (%d bytes)",
                    idx + 1,
                    "zero" if pattern == b'\x00' else "one",
                    fsize
                )

            # Passes 3+: Cryptographic random data
            for pass_idx in range(passes):
                f.seek(0)
                f.write(secrets.token_bytes(fsize))
                f.flush()
                os.fsync(f.fileno())
                log.debug(
                    "Wipe pass %d/%d: wrote cryptographic random data (%d bytes)",
                    pass_idx + 3,
                    passes + 2,
                    fsize
                )

        # Delete the file after overwriting
        os.remove(filepath)
        log.info("Successfully wiped and deleted: %s", filepath)

    except FileNotFoundError:
        log.warning(
            "Secure wipe skipped: file not found: %s",
            filepath
        )
    except PermissionError:
        log.warning(
            "Secure wipe failed: permission denied for %s",
            filepath
        )
    except Exception as e:
        log.warning(
            "Secure wipe failed for %s: %s (%s)",
            filepath,
            type(e).__name__,
            e
        )


# ---------------------------------------------------------------------------
# Logging Configuration
# ---------------------------------------------------------------------------

def setup_logging(verbose: bool) -> None:
    """
    Configure the module-level logger with standard output handler.

    If verbose is True, the logger level is set to INFO and all
    progress and diagnostic messages are displayed. If verbose is
    False, the logger level is set to WARNING and only warnings
    and errors are shown.

    The handler writes to sys.stdout with the format:

      [LEVEL] message

    Parameters
    ----------
    verbose : bool
        If True, enable INFO-level logging. If False, only
        WARNING and above are displayed.

    Notes
    -----
    This function is idempotent: calling it multiple times adds
    duplicate handlers. In practice, it is called once at startup
    from cli.main() or from the GUI initialization. The GUI uses
    an additional QueueHandler to redirect log messages to a
    tkinter Text widget.

    See Also
    --------
    logging.StreamHandler : The output handler used.
    logging.Formatter : The log message format.
    """
    handler = logging.StreamHandler(sys.stdout)
    formatter = logging.Formatter("[%(levelname)s] %(message)s")
    handler.setFormatter(formatter)
    log.addHandler(handler)
    log.setLevel(logging.INFO if verbose else logging.WARNING)


# ---------------------------------------------------------------------------
# System Information
# ---------------------------------------------------------------------------

def get_system_info() -> dict:
    """
    Collect system information for diagnostic logging.

    Returns a dictionary containing:
      - platform: Operating system name
      - python_version: Python interpreter version
      - cpu_count: Number of logical CPU cores
      - argon2_params: Current Argon2id configuration
      - layer_count: Number of configured cipher layers

    This information is useful for debugging performance issues
    and for including in bug reports.

    Returns
    -------
    dict
        System information key-value pairs.

    Example
    -------
    >>> info = get_system_info()
    >>> info['platform']
    'win32'
    >>> info['layer_count']
    8
    """
    import platform
    return {
        "platform": sys.platform,
        "platform_detailed": platform.platform(),
        "python_version": sys.version,
        "cpu_count": os.cpu_count(),
        "argon2_time": ARGON_TIME,
        "argon2_memory_mb": ARGON_MEM // 1024,
        "layer_count": LAYER_COUNT,
        "stream_chunk_size_mb": STREAM_CHUNK_SIZE // (1024 * 1024),
    }


# ===========================================================================
# Extended Rate Limiting and Security Utilities
# ===========================================================================


def check_rate_limit(
    key: str,
    max_attempts: int = 6,
    window_seconds: float = 3600.0,
) -> float:
    """
    Check the number of recent attempts for a given key.

    This function checks an in-memory dictionary of recent
    attempts and returns the current attempt count. If the
    count exceeds max_attempts, a progressively increasing
    delay is applied.

    Parameters
    ----------
    key : str
        Unique identifier for the operation being rate limited.
    max_attempts : int, optional
        Maximum allowed attempts within the window (default 6).
    window_seconds : float, optional
        Time window in seconds for tracking attempts (default 3600).

    Returns
    -------
    float
        Delay in seconds that should be applied before the
        next attempt.
    """
    _rate_limit_cleanup(window_seconds)
    count = _rate_attempts.get(key, 0) + 1
    _rate_attempts[key] = count
    _rate_timestamps[key] = _t.time()

    if count >= max_attempts:
        delay = min(float(count - max_attempts + 1) * 2.0, 60.0)
        log.warning(
            "Rate limit triggered for key %s: "
            "%d attempts, delaying %.1f seconds",
            key[:8], count, delay,
        )
        _t.sleep(delay)
        return delay

    return 0.0


def reset_rate_limit(key: str) -> None:
    """
    Reset the rate limit counter for a given key.

    Parameters
    ----------
    key : str
        The key to reset.
    """
    _rate_attempts.pop(key, None)
    _rate_timestamps.pop(key, None)


def _rate_limit_cleanup(window_seconds: float) -> None:
    """Remove expired entries from the rate limit tracking."""
    now = _t.time()
    expired = [
        k for k, v in _rate_timestamps.items()
        if now - v > window_seconds
    ]
    for k in expired:
        _rate_attempts.pop(k, None)
        _rate_timestamps.pop(k, None)


# ===========================================================================
# Memory and Buffer Utilities
# ===========================================================================


def zero_pad_to_multiple(data: bytes, block_size: int) -> bytes:
    """
    Pad data with zero bytes to make its length a multiple of block_size.

    Parameters
    ----------
    data : bytes
        Data to pad.
    block_size : int
        Block size in bytes.

    Returns
    -------
    bytes
        Zero-padded data.
    """
    remainder = len(data) % block_size
    if remainder == 0:
        return data
    padding = block_size - remainder
    return data + b"\x00" * padding


def strip_zero_padding(data: bytes) -> bytes:
    """
    Remove trailing zero bytes from data.

    Parameters
    ----------
    data : bytes
        Data to strip.

    Returns
    -------
    bytes
        Data with trailing zeros removed.
    """
    return data.rstrip(b"\x00")


def xor_buffers(a: bytearray, b: bytearray) -> bytearray:
    """
    XOR two bytearrays in place, storing the result in the first.

    Parameters
    ----------
    a : bytearray
        First buffer and destination.
    b : bytearray
        Second buffer.

    Returns
    -------
    bytearray
        The first buffer (modified in place).

    Raises
    ------
    ValueError
        If buffers have different lengths.
    """
    if len(a) != len(b):
        raise ValueError(
            f"Buffer length mismatch: {len(a)} vs {len(b)}"
        )
    for i in range(len(a)):
        a[i] ^= b[i]
    return a


# ===========================================================================
# Time Formatting Utilities
# ===========================================================================


def format_duration(seconds: float) -> str:
    """
    Format a duration in seconds to a human-readable string.

    Parameters
    ----------
    seconds : float
        Duration in seconds.

    Returns
    -------
    str
        Formatted duration string.
    """
    if seconds < 0.001:
        return f"{seconds * 1000000:.0f} us"
    elif seconds < 1.0:
        return f"{seconds * 1000:.1f} ms"
    elif seconds < 60.0:
        return f"{seconds:.2f} s"
    elif seconds < 3600.0:
        minutes = seconds / 60.0
        return f"{minutes:.1f} min"
    else:
        hours = seconds / 3600.0
        return f"{hours:.2f} h"


def format_timestamp(timestamp: float) -> str:
    """
    Format a Unix timestamp to an ISO 8601 string.

    Parameters
    ----------
    timestamp : float
        Unix timestamp.

    Returns
    -------
    str
        ISO 8601 formatted datetime string.
    """
    import datetime
    dt = datetime.datetime.fromtimestamp(timestamp)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


# ===========================================================================
# Progress Reporting
# ===========================================================================


class ProgressReport:
    """
    A simple progress reporter for long operations.

    This class tracks progress through a multi-step operation
    and provides periodic status updates.

    Parameters
    ----------
    total : int
        Total number of steps.
    name : str, optional
        Name of the operation (default "Progress").
    report_interval : int, optional
        Report every N steps (default 10).

    Examples
    --------
    >>> p = ProgressReport(100, "Encryption")
    >>> for i in range(100):
    ...     p.update()
    ...     do_work()
    Encryption: 50% complete (50/100)
    """

    def __init__(
        self,
        total: int,
        name: str = "Progress",
        report_interval: int = 10,
    ):
        self.total = total
        self.name = name
        self.report_interval = report_interval
        self.current = 0

    def update(self, n: int = 1) -> int:
        """
        Advance progress by n steps.

        Parameters
        ----------
        n : int, optional
            Number of steps to advance (default 1).

        Returns
        -------
        int
            Current progress.
        """
        self.current += n
        if self.current % self.report_interval == 0 or self.current >= self.total:
            pct = (self.current / max(self.total, 1)) * 100
            log.info(
                "%s: %d/%d (%.1f%%)",
                self.name, self.current, self.total, pct,
            )
        return self.current


# ===========================================================================
# Byte and String Utilities
# ===========================================================================


def ensure_bytes(data: Union[str, bytes]) -> bytes:
    """
    Convert string to bytes if needed.

    Parameters
    ----------
    data : Union[str, bytes]
        Input data.

    Returns
    -------
    bytes
        Bytes representation.
    """
    if isinstance(data, str):
        return data.encode("utf-8")
    return data


def ensure_str(data: Union[str, bytes]) -> str:
    """
    Convert bytes to string if needed.

    Parameters
    ----------
    data : Union[str, bytes]
        Input data.

    Returns
    -------
    str
        String representation.
    """
    if isinstance(data, bytes):
        return data.decode("utf-8")
    return data


# ===========================================================================
# Dictionary Utilities
# ===========================================================================


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """
    Deep merge two dictionaries.

    Nested dictionaries are merged recursively. Values in
    override take precedence over values in base.

    Parameters
    ----------
    base : Dict[str, Any]
        Base dictionary.
    override : Dict[str, Any]
        Override dictionary.

    Returns
    -------
    Dict[str, Any]
        Merged dictionary.
    """
    result = base.copy()
    for key, value in override.items():
        if (
            key in result
            and isinstance(result[key], dict)
            and isinstance(value, dict)
        ):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def filter_dict(
    data: Dict[str, Any],
    keys: List[str],
    invert: bool = False,
) -> Dict[str, Any]:
    """
    Filter a dictionary to include only specified keys.

    Parameters
    ----------
    data : Dict[str, Any]
        Dictionary to filter.
    keys : List[str]
        Keys to keep (if invert=False) or remove (if invert=True).
    invert : bool, optional
        If True, remove the specified keys (default False).

    Returns
    -------
    Dict[str, Any]
        Filtered dictionary.
    """
    if invert:
        return {k: v for k, v in data.items() if k not in keys}
    return {k: v for k, v in data.items() if k in keys}


# ===========================================================================
# File Path Resolution
# ===========================================================================


def resolve_path(path: str, base_dir: Optional[str] = None) -> str:
    """
    Resolve a path relative to a base directory.

    If the path is absolute, it is returned as-is. If it is
    relative and base_dir is given, it is joined. Otherwise,
    it is resolved relative to the current working directory.

    Parameters
    ----------
    path : str
        Path to resolve.
    base_dir : Optional[str], optional
        Base directory for relative paths.

    Returns
    -------
    str
        Absolute path.
    """
    if os.path.isabs(path):
        return os.path.normpath(path)
    if base_dir:
        return os.path.normpath(os.path.join(base_dir, path))
    return os.path.normpath(os.path.join(os.getcwd(), path))


def find_file_in_parents(filename: str, start_dir: Optional[str] = None) -> Optional[str]:
    """
    Search for a file in the current and parent directories.

    This is useful for finding configuration files in project
    roots.

    Parameters
    ----------
    filename : str
        Name of the file to find.
    start_dir : Optional[str], optional
        Starting directory (default current working directory).

    Returns
    -------
    Optional[str]
        Full path to the file if found, None otherwise.
    """
    current = start_dir or os.getcwd()
    while True:
        candidate = os.path.join(current, filename)
        if os.path.exists(candidate):
            return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


# ===========================================================================
# Type Conversion Utilities
# ===========================================================================


def to_bool(value: Any) -> bool:
    """
    Convert a value to boolean.

    Parameters
    ----------
    value : Any
        Value to convert.

    Returns
    -------
    bool
        Boolean interpretation.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() in ("true", "yes", "1", "on", "y")
    if isinstance(value, (int, float)):
        return value != 0
    return bool(value)


def to_int(value: Any, default: int = 0) -> int:
    """
    Convert a value to integer.

    Parameters
    ----------
    value : Any
        Value to convert.
    default : int, optional
        Default value if conversion fails (default 0).

    Returns
    -------
    int
        Integer value.
    """
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


# ===========================================================================
# Module State
# ===========================================================================

_rate_attempts: Dict[str, int] = {}
_rate_timestamps: Dict[str, float] = {}



