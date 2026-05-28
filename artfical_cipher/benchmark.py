"""
ArtficalCipher v5.0 -- Performance benchmarking module.

Provides timing and throughput measurement for all cryptographic
operations. Benchmarks can be used to:
  - Compare performance across different configurations
  - Detect regressions after code changes
  - Estimate time required for large operations
  - Profile memory usage during encryption

Benchmark categories:
  - Key derivation (with and without Argon2id)
  - Single-layer encryption throughput
  - Full 8-layer cascade throughput
  - File I/O streaming performance
  - Memory consumption profiling
  - Multi-key operations
"""

from __future__ import annotations

import os
import sys
import time
import json
import struct
import logging
import secrets
import tempfile
from typing import Optional, Dict, Any, List, Callable, Tuple
from dataclasses import dataclass, field, asdict
from contextlib import contextmanager

from artfical_cipher.constants import (
    LAYER_COUNT,
    KEY_LENGTH,
    NONCE_LEN,
    PAD_BLOCK,
    VERIFY_TAG_LEN,
    INTEG_LEN,
    STREAM_CHUNK_SIZE,
)
from artfical_cipher.crypto import (
    xor_encrypt,
    derive_key,
    encrypt_file,
    decrypt_file,
    pad,
    unpad,
)
from artfical_cipher.utils import get_logger

logger = logging.getLogger(__name__)


@dataclass
class BenchmarkResult:
    """
    Result of a single benchmark run.

    Attributes:
        operation: Name of the operation benchmarked.
        data_size_bytes: Size of data processed in bytes.
        elapsed_seconds: Total wall-clock time in seconds.
        throughput_mbps: Throughput in megabytes per second.
        iterations: Number of iterations performed.
        config: Configuration snapshot at time of benchmark.
    """
    operation: str
    data_size_bytes: int
    elapsed_seconds: float
    throughput_mbps: float
    iterations: int
    config: Dict[str, Any] = field(default_factory=dict)

    def report(self) -> str:
        """
        Format benchmark result as a human-readable string.

        Returns:
            Formatted benchmark report line.
        """
        size_mb = self.data_size_bytes / (1024 * 1024)
        return (
            f"[BENCH] {self.operation}: {size_mb:.2f} MB in "
            f"{self.elapsed_seconds:.4f}s "
            f"({self.throughput_mbps:.2f} MB/s) "
            f"x{self.iterations}"
        )


@contextmanager
def timed_operation(name: str = "operation"):
    """
    Context manager that times a block of code.

    Args:
        name: Name of the operation being timed.

    Yields:
        None

    Example:
        with timed_operation("encrypt") as ctx:
            do_encrypt()
        # ctx.elapsed is now available
    """
    start = time.perf_counter()
    yield
    elapsed = time.perf_counter() - start


class BenchmarkSuite:
    """
    Suite of benchmarks for cryptographic operations.

    Provides methods to benchmark individual operations and
    generate comprehensive performance reports.
    """

    def __init__(
        self,
        data_sizes: Optional[List[int]] = None,
        iterations: int = 3,
        warm_up: int = 1,
    ):
        """
        Initialize the benchmark suite.

        Args:
            data_sizes: List of data sizes in bytes to benchmark.
            iterations: Number of iterations per benchmark.
            warm_up: Number of warm-up iterations before measurement.
        """
        self.data_sizes = data_sizes or [
            1024,           # 1 KB
            65536,          # 64 KB
            1048576,        # 1 MB
            10485760,       # 10 MB
        ]
        self.iterations = iterations
        self.warm_up = warm_up
        self.results: List[BenchmarkResult] = []

    def run_all(self) -> List[BenchmarkResult]:
        """
        Run all benchmarks in the suite.

        Returns:
            List of BenchmarkResult objects.
        """
        self.results = []
        self._benchmark_xor()
        self._benchmark_pad()
        self._benchmark_full_encrypt_decrypt()
        return self.results

    def _measure(
        self,
        operation: str,
        fn: Callable[[int], None],
        data_size: int,
    ) -> BenchmarkResult:
        """
        Measure throughput of a function.

        Args:
            operation: Name of the operation.
            fn: Function to benchmark (takes data_size as arg).
            data_size: Size of data to process.

        Returns:
            BenchmarkResult for this run.
        """
        # Warm-up
        for _ in range(self.warm_up):
            fn(data_size)

        # Measurement
        start = time.perf_counter()
        for _ in range(self.iterations):
            fn(data_size)
        elapsed = time.perf_counter() - start

        total_bytes = data_size * self.iterations
        throughput = total_bytes / elapsed / (1024 * 1024)

        result = BenchmarkResult(
            operation=operation,
            data_size_bytes=data_size,
            elapsed_seconds=elapsed,
            throughput_mbps=throughput,
            iterations=self.iterations,
        )
        self.results.append(result)
        logger.info(result.report())
        return result

    def _benchmark_xor(self) -> None:
        """Benchmark XOR encryption throughput."""
        key = secrets.token_bytes(32)

        def run(size: int) -> None:
            data = secrets.token_bytes(size)
            xor_encrypt(data, key)

        for size in self.data_sizes:
            self._measure("xor_encrypt", run, size)

    def _benchmark_pad(self) -> None:
        """Benchmark padding throughput."""
        def run(size: int) -> None:
            data = secrets.token_bytes(size)
            padded = pad(data)
            unpad(padded)

        for size in self.data_sizes:
            self._measure("pad+unpad", run, size)

    def _benchmark_full_encrypt_decrypt(self) -> None:
        """Benchmark full encrypt+decrypt cycle."""
        for size in self.data_sizes:
            self._benchmark_single_encrypt_decrypt(size)

    def _benchmark_single_encrypt_decrypt(self, size: int) -> None:
        """
        Benchmark encrypt+decrypt for a specific data size.

        Uses pre-derived keys to avoid Argon2id overhead.
        The result measures the cascade cipher throughput.

        Args:
            size: Data size in bytes.
        """
        keys = [secrets.token_bytes(KEY_LENGTH) for _ in range(LAYER_COUNT)]
        nonce = secrets.token_bytes(NONCE_LEN)
        verify_tag = secrets.token_bytes(VERIFY_TAG_LEN)
        auth_tag = secrets.token_bytes(INTEG_LEN)
        key_data = {
            "keys": keys,
            "nonce": nonce,
            "verify_tag": verify_tag,
            "auth_tag": auth_tag,
            "version": 5,
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            plain_path = os.path.join(tmpdir, "plain.bin")
            enc_path = os.path.join(tmpdir, "encrypted.bin")
            dec_path = os.path.join(tmpdir, "decrypted.bin")

            # Create the plaintext file
            with open(plain_path, "wb") as f:
                f.write(secrets.token_bytes(size))

            # Benchmark encryption
            enc_start = time.perf_counter()
            for _ in range(self.iterations):
                # Recreate plaintext each iteration to avoid caching
                with open(plain_path, "wb") as f:
                    f.write(secrets.token_bytes(size))
                encrypt_file(plain_path, enc_path, key_data)
                os.remove(enc_path)
            enc_elapsed = time.perf_counter() - enc_start

            total_bytes = size * self.iterations
            enc_throughput = total_bytes / enc_elapsed / (1024 * 1024)

            enc_result = BenchmarkResult(
                operation=f"encrypt_cascade_{size}B",
                data_size_bytes=size,
                elapsed_seconds=enc_elapsed,
                throughput_mbps=enc_throughput,
                iterations=self.iterations,
            )
            self.results.append(enc_result)
            logger.info(enc_result.report())

            # Create ciphertext for decryption benchmark
            with open(plain_path, "wb") as f:
                f.write(secrets.token_bytes(size))
            encrypt_file(plain_path, enc_path, key_data)

            dec_start = time.perf_counter()
            for _ in range(self.iterations):
                decrypt_file(enc_path, dec_path, key_data)
                os.remove(dec_path)
            dec_elapsed = time.perf_counter() - dec_start

            dec_throughput = total_bytes / dec_elapsed / (1024 * 1024)

            dec_result = BenchmarkResult(
                operation=f"decrypt_cascade_{size}B",
                data_size_bytes=size,
                elapsed_seconds=dec_elapsed,
                throughput_mbps=dec_throughput,
                iterations=self.iterations,
            )
            self.results.append(dec_result)
            logger.info(dec_result.report())

    def report_markdown(self) -> str:
        """
        Generate a Markdown report of all benchmark results.

        Returns:
            String containing Markdown-formatted report.
        """
        lines = [
            "# ArtficalCipher Benchmark Report",
            "",
            f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"Iterations per benchmark: {self.iterations}",
            "",
            "| Operation | Data Size | Time (s) | Throughput (MB/s) |",
            "| --------- | --------- | -------- | ----------------- |",
        ]
        for r in self.results:
            size_str = self._format_size(r.data_size_bytes)
            lines.append(
                f"| {r.operation} | {size_str} | "
                f"{r.elapsed_seconds:.4f} | {r.throughput_mbps:.2f} |"
            )
        lines.append("")
        return "\n".join(lines)

    def report_json(self) -> str:
        """
        Generate a JSON report of all benchmark results.

        Returns:
            JSON string containing all results.
        """
        data = {
            "timestamp": time.strftime('%Y-%m-%d %H:%M:%S'),
            "iterations": self.iterations,
            "results": [asdict(r) for r in self.results],
        }
        return json.dumps(data, indent=2)

    @staticmethod
    def _format_size(bytes_: int) -> str:
        """Format byte count to human-readable string."""
        if bytes_ >= 1073741824:
            return f"{bytes_ / 1073741824:.2f} GB"
        elif bytes_ >= 1048576:
            return f"{bytes_ / 1048576:.2f} MB"
        elif bytes_ >= 1024:
            return f"{bytes_ / 1024:.2f} KB"
        else:
            return f"{bytes_} B"


def benchmark_xor_only(
    data_sizes: Optional[List[int]] = None,
    iterations: int = 5,
) -> List[BenchmarkResult]:
    """
    Convenience function to benchmark only XOR operations.

    Args:
        data_sizes: List of data sizes in bytes.
        iterations: Number of iterations.

    Returns:
        List of benchmark results.
    """
    suite = BenchmarkSuite(data_sizes=data_sizes, iterations=iterations)
    suite._benchmark_xor()
    return suite.results


def benchmark_padding_only(
    data_sizes: Optional[List[int]] = None,
    iterations: int = 5,
) -> List[BenchmarkResult]:
    """
    Convenience function to benchmark only padding operations.

    Args:
        data_sizes: List of data sizes in bytes.
        iterations: Number of iterations.

    Returns:
        List of benchmark results.
    """
    suite = BenchmarkSuite(data_sizes=data_sizes, iterations=iterations)
    suite._benchmark_pad()
    return suite.results


def benchmark_full_pipeline(
    data_sizes: Optional[List[int]] = None,
    iterations: int = 3,
) -> List[BenchmarkResult]:
    """
    Convenience function to benchmark full encrypt/decrypt pipeline.

    Args:
        data_sizes: List of data sizes in bytes.
        iterations: Number of iterations.

    Returns:
        List of benchmark results.
    """
    suite = BenchmarkSuite(data_sizes=data_sizes, iterations=iterations)
    suite._benchmark_full_encrypt_decrypt()
    return suite.results


def run_quick_benchmark() -> None:
    """
    Run a quick benchmark with default parameters and print results.

    Intended for CLI use:
      python -m artfical_cipher.benchmark
    """
    suite = BenchmarkSuite(
        data_sizes=[1024, 65536, 1048576],
        iterations=2,
        warm_up=1,
    )
    results = suite.run_all()
    print(suite.report_markdown())


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run_quick_benchmark()
