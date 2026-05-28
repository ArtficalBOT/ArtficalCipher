"""
ArtficalCipher v5.0 -- Command Line Interface
==============================================

Provides a command-line interface for all ArtficalCipher operations.
Supports encryption, decryption, key generation, key management,
benchmarking, batch processing, and system diagnostics.

Commands:
  enc              Encrypt a file
  dec              Decrypt a file
  gen-keys         Generate password keys
  key-info         Show key file information
  key-validate     Validate a key file structure
  batch-enc        Encrypt a directory
  batch-dec        Decrypt a directory
  benchmark        Run performance benchmarks
  audit            Audit ciphertext headers
  analyze          Analyze layer strength
  verify           Verify ciphertext integrity
  report           Generate cipher suite report
  help             Show this help message

Examples:
  artfical-cipher enc plain.txt keys.txt output.enc
  artfical-cipher dec output.enc keys.txt plain_dec.txt
  artfical-cipher gen-keys
  artfical-cipher key-info keys.json
  artfical-cipher batch-enc input_dir output_dir keys.txt
  artfical-cipher benchmark
  artfical-cipher report
"""

import sys
import os
import logging
import argparse
import json
from typing import List, Optional

from artfical_cipher.constants import MAX_KEY_COUNT, ensure_utf8_io
from artfical_cipher.app import (
    encrypt_file as app_encrypt_file,
    decrypt_file as app_decrypt_file,
    generate_keys,
    encrypt_directory,
    decrypt_directory,
    verify_ciphertext_integrity,
    read_password_file,
)
from artfical_cipher.keyfile import (
    get_keyfile_info,
    validate_keyfile,
    check_keyfile_integrity,
    compare_keyfiles,
    migrate_keyfile,
)
from artfical_cipher.benchmark import run_quick_benchmark
from artfical_cipher.crypto import (
    report_cipher_suite,
    analyze_layer_strength,
    audit_ciphertext_headers,
    diagnostic_key_entropy,
    verify_memory_cleanup,
)
from artfical_cipher.utils import setup_logging, log, memory_info, disk_info, runtime_info


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser."""
    p = argparse.ArgumentParser(
        description="ArtficalCipher v5.0 - Hardened Multi-key Authenticated Encryption",
        epilog="Run 'artfical-cipher help' for detailed command reference",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "mode",
        nargs="?",
        default="help",
        choices=[
            "enc", "dec", "gen-keys", "key-info", "key-validate",
            "batch-enc", "batch-dec", "benchmark", "audit",
            "analyze", "verify", "report", "help", "diag",
            "key-compare", "key-migrate", "key-check",
            "entropy", "memory-info", "disk-info", "runtime-info",
            "batch-report",
        ],
        help="Operation mode",
    )
    p.add_argument(
        "args", nargs="*",
        help="Arguments for the selected mode",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
    p.add_argument("-q", "--quiet", action="store_true", help="Suppress non-error output")
    p.add_argument("-o", "--output", type=str, help="Output file path")
    p.add_argument("--no-color", action="store_true", help="Disable colored output")
    return p


def cmd_encrypt(args: List[str], verbose: bool) -> None:
    """Encrypt a file: enc <plain> <keys> <out>"""
    if len(args) < 3:
        print("Usage: enc <plain> <keys> <out>")
        print("  plain  - Path to the plaintext file")
        print("  keys   - Path to the password key file")
        print("  out    - Path for the encrypted output")
        sys.exit(1)
    plain_path, keys_path, out_path = args[0], args[1], args[2]
    
    if not os.path.exists(plain_path):
        print(f"Error: Input file not found: {plain_path}")
        sys.exit(1)
    if not os.path.exists(keys_path):
        print(f"Error: Keys file not found: {keys_path}")
        sys.exit(1)
    
    password = read_password_file(keys_path)
    log.info("Encrypting %s -> %s", plain_path, out_path)
    app_encrypt_file(plain_path, out_path, password=password, verbose=verbose)
    log.info("Encryption complete: %s", out_path)


def cmd_decrypt(args: List[str], verbose: bool) -> None:
    """Decrypt a file: dec <keyfile> <keys> <out>"""
    if len(args) < 3:
        print("Usage: dec <keyfile> <keys> <out>")
        print("  keyfile - Path to the encrypted key file")
        print("  keys    - Path to the password key file")
        print("  out     - Path for the decrypted output")
        sys.exit(1)
    keyfile_path, keys_path, out_path = args[0], args[1], args[2]
    
    if not os.path.exists(keyfile_path):
        print(f"Error: Key file not found: {keyfile_path}")
        sys.exit(1)
    if not os.path.exists(keys_path):
        print(f"Error: Keys file not found: {keys_path}")
        sys.exit(1)
    
    password = read_password_file(keys_path)
    log.info("Decrypting %s -> %s", keyfile_path, out_path)
    app_decrypt_file(keyfile_path, out_path, password=password, verbose=verbose)
    log.info("Decryption complete: %s", out_path)


def cmd_key_info(args: List[str]) -> None:
    """Show key file information: key-info <path>"""
    if len(args) < 1:
        print("Usage: key-info <path>")
        sys.exit(1)
    path = args[0]
    try:
        info = get_keyfile_info(path)
        print(json.dumps(info, indent=2))
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


def cmd_key_validate(args: List[str]) -> None:
    """Validate a key file: key-validate <path>"""
    if len(args) < 1:
        print("Usage: key-validate <path>")
        sys.exit(1)
    path = args[0]
    result = validate_keyfile(path)
    print(json.dumps(result, indent=2))
    if not result.get("valid", False):
        sys.exit(1)


def cmd_key_check(args: List[str]) -> None:
    """Check key file integrity: key-check <path>"""
    if len(args) < 1:
        print("Usage: key-check <path>")
        sys.exit(1)
    path = args[0]
    result = check_keyfile_integrity(path)
    print(json.dumps(result, indent=2))


def cmd_key_compare(args: List[str]) -> None:
    """Compare two key files: key-compare <path_a> <path_b>"""
    if len(args) < 2:
        print("Usage: key-compare <path_a> <path_b>")
        sys.exit(1)
    path_a, path_b = args[0], args[1]
    result = compare_keyfiles(path_a, path_b)
    print(json.dumps(result, indent=2))


def cmd_key_migrate(args: List[str]) -> None:
    """Migrate key file format: key-migrate <src> [dst]"""
    if len(args) < 1:
        print("Usage: key-migrate <src> [dst]")
        sys.exit(1)
    src = args[0]
    dst = args[1] if len(args) > 1 else None
    try:
        result = migrate_keyfile(src, dst)
        print(f"Migrated: {src} -> {result}")
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


def cmd_batch_encrypt(args: List[str], verbose: bool) -> None:
    """Encrypt a directory: batch-enc <src> <dst> <keys>"""
    if len(args) < 3:
        print("Usage: batch-enc <src> <dst> <keys>")
        sys.exit(1)
    src, dst, keys_path = args[0], args[1], args[2]
    password = read_password_file(keys_path)
    log.info("Batch encrypting %s -> %s", src, dst)
    encrypt_directory(src, dst, password=password, verbose=verbose)
    log.info("Batch encryption complete")


def cmd_batch_decrypt(args: List[str], verbose: bool) -> None:
    """Decrypt a directory: batch-dec <src> <dst> <keys>"""
    if len(args) < 3:
        print("Usage: batch-dec <src> <dst> <keys>")
        sys.exit(1)
    src, dst, keys_path = args[0], args[1], args[2]
    password = read_password_file(keys_path)
    log.info("Batch decrypting %s -> %s", src, dst)
    decrypt_directory(src, dst, password=password, verbose=verbose)
    log.info("Batch decryption complete")


def cmd_benchmark() -> None:
    """Run performance benchmarks."""
    log.info("Running performance benchmarks...")
    results = run_quick_benchmark()
    print(json.dumps(results, indent=2))
    log.info("Benchmarks complete")


def cmd_audit(args: List[str]) -> None:
    """Audit ciphertext headers: audit <path>"""
    if len(args) < 1:
        print("Usage: audit <path>")
        sys.exit(1)
    path = args[0]
    try:
        with open(path, "rb") as f:
            data = f.read()
        result = audit_ciphertext_headers(data)
        print(json.dumps(result, indent=2))
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


def cmd_analyze() -> None:
    """Analyze layer strength."""
    result = analyze_layer_strength()
    print(json.dumps(result, indent=2))


def cmd_verify(args: List[str]) -> None:
    """Verify ciphertext integrity: verify <path>"""
    if len(args) < 1:
        print("Usage: verify <path>")
        sys.exit(1)
    path = args[0]
    result = verify_ciphertext_integrity(path)
    print(f"Integrity check: {'PASS' if result else 'FAIL'}")
    if not result:
        sys.exit(1)


def cmd_report() -> None:
    """Generate cipher suite report."""
    result = report_cipher_suite()
    print(json.dumps(result, indent=2))


def cmd_diag() -> None:
    """Run system diagnostics."""
    info = memory_info()
    info.update(disk_info())
    info.update(runtime_info())
    print(json.dumps(info, indent=2))


def cmd_entropy(args: List[str]) -> None:
    """Analyze key entropy: entropy <hex_key>"""
    if len(args) < 1:
        print("Usage: entropy <hex_key>")
        sys.exit(1)
    hex_key = args[0]
    try:
        key = bytes.fromhex(hex_key)
        result = diagnostic_key_entropy(key)
        print(f"Key entropy: {result:.4f} bits per byte")
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


def cmd_help() -> None:
    """Display detailed help."""
    print(__doc__)


def cmd_batch_report(args: List[str]) -> None:
    """Generate batch report: batch-report <directory>"""
    if len(args) < 1:
        print("Usage: batch-report <directory>")
        sys.exit(1)
    directory = args[0]
    from artfical_cipher.app import generate_batch_report as gen_report
    result = gen_report(directory)
    print(json.dumps(result, indent=2))


# Command dispatch table
COMMANDS = {
    "enc": cmd_encrypt,
    "dec": cmd_decrypt,
    "key-info": cmd_key_info,
    "key-validate": cmd_key_validate,
    "key-check": cmd_key_check,
    "key-compare": cmd_key_compare,
    "key-migrate": cmd_key_migrate,
    "batch-enc": cmd_batch_encrypt,
    "batch-dec": cmd_batch_decrypt,
    "benchmark": cmd_benchmark,
    "audit": cmd_audit,
    "analyze": cmd_analyze,
    "verify": cmd_verify,
    "report": cmd_report,
    "diag": cmd_diag,
    "entropy": cmd_entropy,
    "help": cmd_help,
    "batch-report": cmd_batch_report,
    "gen-keys": lambda args, verbose: generate_keys(MAX_KEY_COUNT),
}


def main() -> None:
    """Main entry point for the CLI."""
    ensure_utf8_io()
    parser = build_parser()
    a = parser.parse_args()
    
    setup_logging(a.verbose)
    
    if a.mode in COMMANDS:
        try:
            if a.mode in ("benchmark", "analyze", "report", "diag", "help"):
                COMMANDS[a.mode]()
            elif a.mode == "gen-keys":
                COMMANDS[a.mode]([], a.verbose)
            else:
                COMMANDS[a.mode](a.args, a.verbose)
        except Exception as e:
            log.error("%s", e)
            if a.verbose:
                import traceback
                traceback.print_exc()
            sys.exit(1)
    else:
        print(f"Unknown mode: {a.mode}")
        cmd_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
