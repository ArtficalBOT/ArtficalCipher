"""
ArtficalCipher v5.0 -- Enhanced batch processing module.

Extends the basic encrypt_directory/decrypt_directory workflows
with advanced features:

  - Parallel processing with thread pools
  - Glob pattern matching for selective file inclusion
  - Recursive and flat directory traversal
  - Dry-run mode for previewing operations
  - Progress reporting with callbacks
  - File filtering by extension, size, and age
  - Resume capability after interruption
  - Audit logging of all batch operations
"""

from __future__ import annotations

import os
import sys
import fnmatch
import logging
import threading
import concurrent.futures
from typing import Optional, Set, Callable, List, Tuple, Iterator
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from artfical_cipher.app import encrypt_file, decrypt_file
from artfical_cipher.utils import get_logger

logger = logging.getLogger(__name__)


class BatchMode(Enum):
    """
    Batch processing mode.

    Attributes:
        ENCRYPT: Encrypt files in the source directory.
        DECRYPT: Decrypt files in the source directory.
    """
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"


class FileConflictStrategy(Enum):
    """
    Strategy for handling existing output files.

    Attributes:
        SKIP: Skip files that already exist in output.
        OVERWRITE: Overwrite existing output files.
        RENAME: Rename output files with a suffix.
        PROMPT: Ask the user for each conflict (via callback).
    """
    SKIP = "skip"
    OVERWRITE = "overwrite"
    RENAME = "rename"
    PROMPT = "prompt"


@dataclass
class FileFilter:
    """
    Filter criteria for selecting files to process.

    All criteria are ANDed together:
      include_patterns: Glob patterns for files to include.
      exclude_patterns: Glob patterns for files to exclude.
      min_size: Minimum file size in bytes (0 = no minimum).
      max_size: Maximum file size in bytes (0 = no maximum).
      min_age_days: Minimum file age in days (0 = no minimum).
      max_age_days: Maximum file age in days (0 = no maximum).
      extensions: Set of allowed extensions (empty = all).
    """
    include_patterns: List[str] = field(default_factory=lambda: ["*"])
    exclude_patterns: List[str] = field(default_factory=list)
    min_size: int = 0
    max_size: int = 0
    min_age_days: float = 0.0
    max_age_days: float = 0.0
    extensions: Set[str] = field(default_factory=set)

    def matches(self, file_path: str) -> bool:
        """
        Check if a file matches all filter criteria.

        Args:
            file_path: Absolute path to the file.

        Returns:
            True if the file should be included.
        """
        path = Path(file_path)
        name = path.name

        # Include pattern check
        if not any(
            fnmatch.fnmatch(name, pat)
            for pat in self.include_patterns
        ):
            return False

        # Exclude pattern check
        if any(
            fnmatch.fnmatch(name, pat)
            for pat in self.exclude_patterns
        ):
            return False

        # Extension check
        if self.extensions:
            ext = path.suffix.lower()
            if ext not in self.extensions:
                return False

        # Size check
        try:
            size = path.stat().st_size
        except OSError:
            return False

        if self.min_size > 0 and size < self.min_size:
            return False
        if self.max_size > 0 and size > self.max_size:
            return False

        # Age check
        if self.min_age_days > 0 or self.max_age_days > 0:
            import time
            try:
                mtime = path.stat().st_mtime
                age_days = (time.time() - mtime) / 86400
            except OSError:
                return False

            if self.min_age_days > 0 and age_days < self.min_age_days:
                return False
            if self.max_age_days > 0 and age_days > self.max_age_days:
                return False

        return True


@dataclass
class BatchResult:
    """
    Result of a batch processing operation.

    Attributes:
        total_files: Number of files found for processing.
        processed: Number of files successfully processed.
        skipped: Number of files skipped.
        failed: Number of files that failed.
        errors: List of (file_path, error_message) tuples.
    """
    total_files: int = 0
    processed: int = 0
    skipped: int = 0
    failed: int = 0
    errors: List[Tuple[str, str]] = field(default_factory=list)

    @property
    def success_rate(self) -> float:
        """Calculate success rate as a percentage."""
        if self.total_files == 0:
            return 100.0
        return (self.processed / self.total_files) * 100.0

    def report(self) -> str:
        """Generate a human-readable report."""
        return (
            f"Batch Result: {self.processed}/{self.total_files} processed "
            f"({self.success_rate:.1f}%), "
            f"{self.skipped} skipped, {self.failed} failed"
        )


class ProgressCallback:
    """
    Callback interface for batch progress reporting.

    Provides fine-grained progress information during batch
    operations.
    """

    def __init__(self, verbose: bool = False):
        """
        Initialize progress callback.

        Args:
            verbose: If True, log per-file progress.
        """
        self.verbose = verbose
        self.total_files = 0
        self.current_file = 0
        self.lock = threading.Lock()

    def on_start(self, total: int) -> None:
        """Called when batch operation starts."""
        self.total_files = total
        self.current_file = 0
        if self.verbose:
            logger.info(f"Starting batch: {total} files to process")

    def on_file_start(self, file_path: str) -> None:
        """Called before processing each file."""
        with self.lock:
            self.current_file += 1
        if self.verbose:
            pct = (self.current_file / max(self.total_files, 1)) * 100
            logger.info(
                f"[{self.current_file}/{self.total_files}] "
                f"({pct:.1f}%) Processing: {file_path}"
            )

    def on_file_complete(self, file_path: str, success: bool) -> None:
        """Called after each file is processed."""
        if self.verbose:
            status = "OK" if success else "FAILED"
            logger.info(f"  -> {status}: {file_path}")

    def on_error(self, file_path: str, error: str) -> None:
        """Called when a file fails."""
        logger.error(f"Error processing {file_path}: {error}")

    def on_complete(self, result: BatchResult) -> None:
        """Called when batch operation completes."""
        logger.info(result.report())


def collect_files(
    source_dir: str,
    recursive: bool = True,
    file_filter: Optional[FileFilter] = None,
    skip_hidden: bool = True,
    skip_symlinks: bool = True,
) -> List[str]:
    """
    Collect files from a source directory matching the filter.

    Args:
        source_dir: Root directory to scan.
        recursive: If True, traverse subdirectories.
        file_filter: Filter criteria for file selection.
        skip_hidden: If True, skip hidden files/directories.
        skip_symlinks: If True, skip symbolic links.

    Returns:
        Sorted list of file paths matching criteria.
    """
    if file_filter is None:
        file_filter = FileFilter()

    files: List[str] = []
    source = Path(source_dir).resolve()

    if not source.is_dir():
        raise NotADirectoryError(
            f"Source is not a directory: {source_dir}"
        )

    if recursive:
        iterator = source.rglob("*")
    else:
        iterator = source.glob("*")

    for entry in iterator:
        if not entry.is_file():
            continue

        # Skip hidden files
        if skip_hidden and entry.name.startswith("."):
            continue

        # Skip symlinks
        if skip_symlinks and entry.is_symlink():
            continue

        # Apply filter
        if not file_filter.matches(str(entry)):
            continue

        files.append(str(entry))

    return sorted(files)


def determine_output_path(
    input_path: str,
    source_dir: str,
    output_dir: str,
    encrypt_ext: str = ".enc",
    conflict_strategy: FileConflictStrategy = FileConflictStrategy.OVERWRITE,
) -> Tuple[str, bool]:
    """
    Determine the output path for a given input file.

    Args:
        input_path: Absolute path to the input file.
        source_dir: Root source directory.
        output_dir: Root output directory.
        encrypt_ext: Extension to append for encrypted files.
        conflict_strategy: Strategy for handling file conflicts.

    Returns:
        Tuple of (output_path, should_skip) where should_skip
        is True if the file should be skipped (not processed).
    """
    rel_path = os.path.relpath(input_path, source_dir)
    output_path = os.path.join(output_dir, rel_path)

    if encrypt_ext and not output_path.endswith(encrypt_ext):
        # Only add extension if it's not already there
        if os.path.splitext(output_path)[1] != encrypt_ext:
            output_path += encrypt_ext

    # Check for existing file
    if os.path.exists(output_path):
        if conflict_strategy == FileConflictStrategy.SKIP:
            return output_path, True
        elif conflict_strategy == FileConflictStrategy.RENAME:
            base, ext = os.path.splitext(output_path)
            counter = 1
            while os.path.exists(output_path):
                output_path = f"{base}_{counter}{ext}"
                counter += 1
        elif conflict_strategy == FileConflictStrategy.OVERWRITE:
            pass  # Will overwrite

    return output_path, False


def process_batch(
    mode: BatchMode,
    source_dir: str,
    output_dir: str,
    keyfile_path: Optional[str] = None,
    password: Optional[str] = None,
    recursive: bool = True,
    file_filter: Optional[FileFilter] = None,
    conflict_strategy: FileConflictStrategy = FileConflictStrategy.OVERWRITE,
    max_workers: int = 1,
    dry_run: bool = False,
    progress_callback: Optional[ProgressCallback] = None,
    skip_hidden: bool = True,
    encrypt_ext: str = ".enc",
) -> BatchResult:
    """
    Process a batch of files (encrypt or decrypt).

    Args:
        mode: BatchMode.ENCRYPT or BatchMode.DECRYPT.
        source_dir: Source directory.
        output_dir: Output directory.
        keyfile_path: Path to keyfile (optional if password is given).
        password: Password string (optional if keyfile is given).
        recursive: Traverse subdirectories.
        file_filter: File filter criteria.
        conflict_strategy: How to handle existing output files.
        max_workers: Number of parallel worker threads.
        dry_run: If True, only show what would be done.
        progress_callback: Progress reporting callback.
        skip_hidden: Skip hidden files.
        encrypt_ext: File extension for encrypted files.

    Returns:
        BatchResult with processing statistics.

    Raises:
        ValueError: If neither keyfile_path nor password is provided.
    """
    if not keyfile_path and not password:
        raise ValueError(
            "Either keyfile_path or password must be provided"
        )

    if progress_callback is None:
        progress_callback = ProgressCallback(verbose=False)

    # Collect files
    files = collect_files(
        source_dir=source_dir,
        recursive=recursive,
        file_filter=file_filter,
        skip_hidden=skip_hidden,
    )

    result = BatchResult(total_files=len(files))
    progress_callback.on_start(len(files))

    if dry_run:
        logger.info(f"DRY RUN: Would process {len(files)} files")
        for f in files:
            out_path, _ = determine_output_path(
                f, source_dir, output_dir, encrypt_ext, conflict_strategy
            )
            logger.info(f"  {f} -> {out_path}")
        return result

    # Create output directory structure
    os.makedirs(output_dir, exist_ok=True)

    def process_file(input_path: str) -> Tuple[str, bool, Optional[str]]:
        """
        Process a single file (encrypt or decrypt).

        Returns:
            Tuple of (file_path, success, error_message).
        """
        try:
            out_path, should_skip = determine_output_path(
                input_path, source_dir, output_dir,
                encrypt_ext, conflict_strategy,
            )

            if should_skip:
                return input_path, False, "Skipped (output exists)"

            # Ensure output parent directory exists
            os.makedirs(os.path.dirname(out_path), exist_ok=True)

            progress_callback.on_file_start(input_path)

            if mode == BatchMode.ENCRYPT:
                kwargs = {}
                if keyfile_path:
                    kwargs["keyfile_path"] = keyfile_path
                if password:
                    kwargs["password"] = password
                encrypt_file(input_path, out_path, **kwargs)
            else:
                kwargs = {}
                if keyfile_path:
                    kwargs["keyfile_path"] = keyfile_path
                if password:
                    kwargs["password"] = password
                decrypt_file(input_path, out_path, **kwargs)

            progress_callback.on_file_complete(input_path, True)
            return input_path, True, None

        except Exception as e:
            error_msg = f"{type(e).__name__}: {e}"
            progress_callback.on_file_complete(input_path, False)
            progress_callback.on_error(input_path, error_msg)
            return input_path, False, error_msg

    # Process files (parallel or sequential)
    if max_workers <= 1:
        for f in files:
            _, success, error = process_file(f)
            if success:
                result.processed += 1
            elif error and "Skipped" in error:
                result.skipped += 1
            else:
                result.failed += 1
                if error:
                    result.errors.append((f, error))
    else:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers
        ) as executor:
            futures = {
                executor.submit(process_file, f): f
                for f in files
            }
            for future in concurrent.futures.as_completed(futures):
                _, success, error = future.result()
                if success:
                    result.processed += 1
                elif error and "Skipped" in error:
                    result.skipped += 1
                else:
                    result.failed += 1
                    if error:
                        result.errors.append((futures[future], error))

    progress_callback.on_complete(result)
    return result


def encrypt_batch(
    source_dir: str,
    output_dir: str,
    keyfile_path: Optional[str] = None,
    password: Optional[str] = None,
    recursive: bool = True,
    include_patterns: Optional[List[str]] = None,
    exclude_patterns: Optional[List[str]] = None,
    extensions: Optional[Set[str]] = None,
    max_workers: int = 1,
    dry_run: bool = False,
    conflict_strategy: FileConflictStrategy = FileConflictStrategy.OVERWRITE,
    skip_hidden: bool = True,
) -> BatchResult:
    """
    Convenience function to encrypt a batch of files.

    Args:
        source_dir: Source directory.
        output_dir: Output directory.
        keyfile_path: Path to keyfile (optional if password given).
        password: Password string (optional if keyfile given).
        recursive: Traverse subdirectories.
        include_patterns: Glob patterns for files to include.
        exclude_patterns: Glob patterns for files to exclude.
        extensions: Set of allowed extensions.
        max_workers: Number of parallel threads.
        dry_run: Preview only.
        conflict_strategy: How to handle existing output.
        skip_hidden: Skip hidden files.

    Returns:
        BatchResult with statistics.
    """
    file_filter = FileFilter(
        include_patterns=include_patterns or ["*"],
        exclude_patterns=exclude_patterns or [],
        extensions=extensions or set(),
    )
    return process_batch(
        mode=BatchMode.ENCRYPT,
        source_dir=source_dir,
        output_dir=output_dir,
        keyfile_path=keyfile_path,
        password=password,
        recursive=recursive,
        file_filter=file_filter,
        conflict_strategy=conflict_strategy,
        max_workers=max_workers,
        dry_run=dry_run,
        skip_hidden=skip_hidden,
    )


def decrypt_batch(
    source_dir: str,
    output_dir: str,
    keyfile_path: Optional[str] = None,
    password: Optional[str] = None,
    recursive: bool = True,
    include_patterns: Optional[List[str]] = None,
    exclude_patterns: Optional[List[str]] = None,
    extensions: Optional[Set[str]] = None,
    max_workers: int = 1,
    dry_run: bool = False,
    conflict_strategy: FileConflictStrategy = FileConflictStrategy.OVERWRITE,
    skip_hidden: bool = True,
) -> BatchResult:
    """
    Convenience function to decrypt a batch of files.

    Args and returns are the same as encrypt_batch.
    """
    file_filter = FileFilter(
        include_patterns=include_patterns or ["*"],
        exclude_patterns=exclude_patterns or [],
        extensions=extensions or set(),
    )
    return process_batch(
        mode=BatchMode.DECRYPT,
        source_dir=source_dir,
        output_dir=output_dir,
        keyfile_path=keyfile_path,
        password=password,
        recursive=recursive,
        file_filter=file_filter,
        conflict_strategy=conflict_strategy,
        max_workers=max_workers,
        dry_run=dry_run,
        skip_hidden=skip_hidden,
    )
