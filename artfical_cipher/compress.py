"""
ArtficalCipher v5.0 -- Compression Integration Module
=====================================================

Provides optional compression before encryption and decompression
after decryption. Supports multiple compression algorithms:

  - zlib (built-in, default)
  - gzip (built-in)
  - bz2 (built-in)
  - lzma (built-in)

Compression is applied before padding and encryption, reducing
the size of the data to be encrypted. This can significantly
reduce ciphertext size for compressible data.

Usage:
    from artfical_cipher.compress import compress_data, decompress_data
    
    compressed = compress_data(plaintext, algorithm='zlib')
    decompressed = decompress_data(compressed, algorithm='zlib')
    assert decompressed == plaintext

The module automatically falls back to storing uncompressed data
if compression does not reduce size (e.g., for already-encrypted
or random data).
"""

import zlib
import gzip
import bz2
import lzma
import io
import os
import logging
from typing import Optional, Callable, Dict, Any, Tuple

from artfical_cipher.utils import log

# Supported compression algorithms
COMPRESSION_ALGORITHMS: Dict[str, Dict[str, Any]] = {
    "zlib": {
        "module": zlib,
        "level_range": (1, 9),
        "default_level": 6,
        "description": "DEFLATE algorithm (zlib wrapper)",
    },
    "gzip": {
        "module": gzip,
        "level_range": (1, 9),
        "default_level": 6,
        "description": "GZIP file format",
    },
    "bz2": {
        "module": bz2,
        "level_range": (1, 9),
        "default_level": 9,
        "description": "BZ2 algorithm (Burrows-Wheeler)",
    },
    "lzma": {
        "module": lzma,
        "level_range": (0, 9),
        "default_level": 6,
        "description": "LZMA algorithm (Lempel-Ziv-Markov)",
    },
}

DEFAULT_ALGORITHM = "zlib"
DEFAULT_LEVEL = 6
MIN_COMPRESS_RATIO = 0.95  # Skip compression if ratio is above this


def compress_data(
    data: bytes,
    algorithm: str = DEFAULT_ALGORITHM,
    level: Optional[int] = None,
    min_ratio: float = MIN_COMPRESS_RATIO,
) -> Tuple[bytes, str, bool]:
    """
    Compress data using the specified algorithm.
    
    If compression does not reduce size sufficiently (ratio > min_ratio),
    the original data is returned with algorithm set to 'none'.
    
    Parameters
    ----------
    data : bytes
        Data to compress.
    algorithm : str
        Compression algorithm name ('zlib', 'gzip', 'bz2', 'lzma').
    level : Optional[int]
        Compression level (1-9, algorithm-specific default if None).
    min_ratio : float
        Minimum compression ratio to keep compressed data.
        Default 0.95 means if compressed size > 95% of original,
        keep uncompressed.
    
    Returns
    -------
    Tuple[bytes, str, bool]
        (compressed_or_original_data, algorithm_used, was_compressed)
    
    Raises
    ------
    ValueError
        If the algorithm is not supported.
    """
    if algorithm not in COMPRESSION_ALGORITHMS:
        raise ValueError(
            f"Unsupported compression algorithm: {algorithm}. "
            f"Supported: {list(COMPRESSION_ALGORITHMS.keys())}"
        )
    
    if level is None:
        level = COMPRESSION_ALGORITHMS[algorithm]["default_level"]
    
    if not data:
        return data, "none", False
    
    algo_info = COMPRESSION_ALGORITHMS[algorithm]
    level_range = algo_info["level_range"]
    level = max(level_range[0], min(level_range[1], level))
    
    try:
        if algorithm == "zlib":
            compressed = zlib.compress(data, level)
        elif algorithm == "gzip":
            buf = io.BytesIO()
            with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=level) as f:
                f.write(data)
            compressed = buf.getvalue()
        elif algorithm == "bz2":
            compressed = bz2.compress(data, level)
        elif algorithm == "lzma":
            compressed = lzma.compress(data, preset=level)
        else:
            compressed = data
        
        ratio = len(compressed) / len(data) if len(data) > 0 else 1.0
        
        if ratio <= min_ratio:
            return compressed, algorithm, True
        else:
            return data, "none", False
            
    except Exception as e:
        log.warning("Compression failed with %s: %s", algorithm, e)
        return data, "none", False


def decompress_data(
    data: bytes,
    algorithm: str,
) -> bytes:
    """
    Decompress data that was previously compressed.
    
    Parameters
    ----------
    data : bytes
        Compressed data.
    algorithm : str
        Algorithm that was used for compression ('none' for uncompressed).
    
    Returns
    -------
    bytes
        Decompressed (or original) data.
    
    Raises
    ------
    ValueError
        If the algorithm is not supported or decompression fails.
    """
    if algorithm == "none" or not data:
        return data
    
    if algorithm not in COMPRESSION_ALGORITHMS:
        raise ValueError(
            f"Unsupported decompression algorithm: {algorithm}. "
            f"Supported: {list(COMPRESSION_ALGORITHMS.keys())}"
        )
    
    try:
        if algorithm == "zlib":
            return zlib.decompress(data)
        elif algorithm == "gzip":
            buf = io.BytesIO(data)
            with gzip.GzipFile(fileobj=buf, mode="rb") as f:
                return f.read()
        elif algorithm == "bz2":
            return bz2.decompress(data)
        elif algorithm == "lzma":
            return lzma.decompress(data)
        else:
            return data
    except Exception as e:
        raise ValueError(f"Decompression failed with {algorithm}: {e}")


def get_optimal_algorithm(data: bytes) -> str:
    """
    Determine the optimal compression algorithm for given data.
    
    Tries all algorithms and returns the one that achieves the
    best compression ratio.
    
    Parameters
    ----------
    data : bytes
        Data to analyze.
    
    Returns
    -------
    str
        Name of the best algorithm, or 'none' if no compression helps.
    """
    if not data or len(data) < 100:
        return "none"
    
    best_algo = "none"
    best_ratio = 1.0
    
    for algo in COMPRESSION_ALGORITHMS:
        try:
            compressed, _, was_compressed = compress_data(data, algo)
            if was_compressed:
                ratio = len(compressed) / len(data)
                if ratio < best_ratio:
                    best_ratio = ratio
                    best_algo = algo
        except Exception:
            continue
    
    return best_algo


def compress_file(
    src: str,
    dst: Optional[str] = None,
    algorithm: str = DEFAULT_ALGORITHM,
    level: Optional[int] = None,
    remove_source: bool = False,
) -> str:
    """
    Compress a file using the specified algorithm.
    
    Parameters
    ----------
    src : str
        Source file path.
    dst : Optional[str]
        Destination file path. If None, appends '.{algo}' to source.
    algorithm : str
        Compression algorithm.
    level : Optional[int]
        Compression level.
    remove_source : bool
        If True, remove the source file after compression.
    
    Returns
    -------
    str
        Path to the compressed file.
    """
    if dst is None:
        dst = src + f".{algorithm}"
    
    with open(src, "rb") as f:
        data = f.read()
    
    compressed, algo_used, was_compressed = compress_data(data, algorithm, level)
    
    with open(dst, "wb") as f:
        f.write(compressed)
    
    if remove_source and was_compressed:
        os.remove(src)
    
    return dst


def decompress_file(
    src: str,
    dst: Optional[str] = None,
    algorithm: Optional[str] = None,
    remove_source: bool = False,
) -> str:
    """
    Decompress a file.
    
    Parameters
    ----------
    src : str
        Source file path.
    dst : Optional[str]
        Destination file path. If None, strips the algorithm extension.
    algorithm : Optional[str]
        Algorithm used. If None, attempts to detect from extension.
    remove_source : bool
        If True, remove the source file after decompression.
    
    Returns
    -------
    str
        Path to the decompressed file.
    """
    if algorithm is None:
        for algo in COMPRESSION_ALGORITHMS:
            if src.endswith(f".{algo}"):
                algorithm = algo
                break
        if algorithm is None:
            algorithm = "zlib"
    
    if dst is None:
        if src.endswith(f".{algorithm}"):
            dst = src[:-(len(algorithm) + 1)]
        else:
            dst = src + ".decompressed"
    
    with open(src, "rb") as f:
        data = f.read()
    
    decompressed = decompress_data(data, algorithm)
    
    with open(dst, "wb") as f:
        f.write(decompressed)
    
    if remove_source:
        os.remove(src)
    
    return dst


def estimate_compressibility(data: bytes, sample_size: int = 4096) -> float:
    """
    Estimate how compressible the data is.
    
    Uses Shannon entropy and zlib compression ratio to estimate
    compressibility. Returns a value between 0.0 (incompressible)
    and 1.0 (highly compressible).
    
    Parameters
    ----------
    data : bytes
        Data to analyze.
    sample_size : int
        Maximum number of bytes to sample.
    
    Returns
    -------
    float
        Compressibility score (0.0 to 1.0).
    """
    if not data:
        return 1.0
    
    sample = data[:sample_size]
    if len(sample) < 64:
        return 0.5
    
    try:
        compressed = zlib.compress(sample, 9)
        ratio = len(compressed) / len(sample)
        score = max(0.0, min(1.0, 1.0 - (ratio - 0.2) / 0.8))
        return score
    except Exception:
        return 0.5


def get_compression_stats(data: bytes) -> Dict[str, Any]:
    """
    Get compression statistics for data using all algorithms.
    
    Parameters
    ----------
    data : bytes
        Data to analyze.
    
    Returns
    -------
    Dict[str, Any]
        Statistics including original size and per-algorithm results.
    """
    stats = {
        "original_size": len(data),
        "algorithms": {},
    }
    
    for algo in COMPRESSION_ALGORITHMS:
        try:
            compressed, algo_used, success = compress_data(data, algo)
            if success:
                ratio = len(compressed) / len(data) if len(data) > 0 else 1.0
                savings = 1.0 - ratio
            else:
                ratio = 1.0
                savings = 0.0
            stats["algorithms"][algo] = {
                "compressed_size": len(compressed),
                "ratio": round(ratio, 4),
                "savings_percent": round(savings * 100, 2),
            }
        except Exception as e:
            stats["algorithms"][algo] = {
                "error": str(e),
            }
    
    return stats
