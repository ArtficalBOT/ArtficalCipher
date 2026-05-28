"""
ArtficalCipher v5.0 -- Security Auditing Module
================================================

Provides comprehensive security auditing and reporting for
the ArtficalCipher encryption system. This module:

  - Analyzes ciphertext structure and headers
  - Verifies cryptographic boundary enforcement
  - Reports on key strength and entropy
  - Validates implementation against known test vectors
  - Checks for common security misconfigurations
  - Generates detailed audit reports

Usage:
    from artfical_cipher.audit import run_audit, generate_report
    
    results = run_audit(ciphertext_path='encrypted.bin')
    report = generate_report(results)
"""

import os
import sys
import json
import math
import logging
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime

from artfical_cipher.crypto import (
    audit_ciphertext_headers,
    diagnostic_key_entropy,
    verify_layer_independence,
    analyze_permutation_quality,
    analyze_arx_diffusion,
    report_cipher_suite,
    analyze_layer_strength,
    verify_memory_cleanup,
    verify_key_file_structure,
    test_xor_correctness,
    test_padding_correctness,
    test_permutation_correctness,
    test_arx_correctness,
    test_cascade_correctness,
    check_nonce_uniqueness,
    compute_ciphertext_overhead,
    verify_xor_combination,
    validate_crypto_config,
    lock_memory_region,
    unlock_memory_region,
    serialize_key_material,
    deserialize_key_material,
    generate_base_nonce,
    validate_nonce_for_cipher,
)
from artfical_cipher.constants import (
    LAYER_COUNT,
    KEY_LENGTH,
    SALT_LEN,
    NONCE_LEN,
    PAD_BLOCK,
    get_layer_info,
    get_all_layers_info,
)
from artfical_cipher.utils import log


class SecurityAuditor:
    """
    Comprehensive security auditor for ArtficalCipher.
    
    Performs a systematic audit of all cryptographic components
    and generates detailed reports with findings, recommendations,
    and severity ratings.
    """

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.findings: List[Dict[str, Any]] = []
        self.timestamp = datetime.utcnow().isoformat()
    
    def run_full_audit(self, ciphertext_path: Optional[str] = None) -> Dict[str, Any]:
        """Run all available audit checks."""
        results = {
            "timestamp": self.timestamp,
            "system_info": self._check_system_info(),
            "cipher_suite": self._audit_cipher_suite(),
            "layer_strength": self._audit_layer_strength(),
            "crypto_tests": self._audit_crypto_tests(),
            "memory_safety": self._audit_memory_safety(),
            "config_validation": self._audit_config_validation(),
            "findings": self.findings,
            "summary": self._generate_summary(),
        }
        
        if ciphertext_path and os.path.exists(ciphertext_path):
            results["ciphertext_analysis"] = self._audit_ciphertext(ciphertext_path)
        
        return results
    
    def _check_system_info(self) -> Dict[str, Any]:
        """Gather system information for audit context."""
        import platform
        return {
            "python_version": sys.version,
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "processor": platform.processor(),
        }
    
    def _audit_cipher_suite(self) -> Dict[str, Any]:
        """Audit the cipher suite configuration."""
        try:
            suite = report_cipher_suite()
            layers = get_all_layers_info()
            
            suite["layers_detail"] = [
                {
                    "index": i,
                    "name": layers[i][0],
                    "primitive": layers[i][1],
                }
                for i in range(len(layers))
            ]
            
            return suite
        except Exception as e:
            self.findings.append({
                "severity": "high",
                "category": "cipher_suite",
                "message": f"Failed to audit cipher suite: {e}",
            })
            return {"error": str(e)}
    
    def _audit_layer_strength(self) -> Dict[str, Any]:
        """Audit individual layer strength."""
        try:
            strength = analyze_layer_strength()
            
            for layer_idx, metrics in strength.items():
                if isinstance(metrics, dict):
                    if metrics.get("entropy", 1.0) < 0.5:
                        self.findings.append({
                            "severity": "medium",
                            "category": "layer_strength",
                            "message": f"Layer {layer_idx} has low entropy: {metrics.get('entropy')}",
                        })
            
            return strength
        except Exception as e:
            self.findings.append({
                "severity": "medium",
                "category": "layer_strength",
                "message": f"Layer strength audit failed: {e}",
            })
            return {"error": str(e)}
    
    def _audit_crypto_tests(self) -> Dict[str, Any]:
        """Run cryptographic correctness tests."""
        results = {}
        
        test_functions = [
            ("xor_correctness", test_xor_correctness),
            ("padding_correctness", test_padding_correctness),
            ("permutation_correctness", test_permutation_correctness),
            ("arx_correctness", test_arx_correctness),
            ("cascade_correctness", test_cascade_correctness),
        ]
        
        for name, func in test_functions:
            try:
                result = func()
                results[name] = {"passed": True, "result": result}
            except Exception as e:
                results[name] = {"passed": False, "error": str(e)}
                self.findings.append({
                    "severity": "high",
                    "category": "crypto_test",
                    "message": f"{name} failed: {e}",
                })
        
        return results
    
    def _audit_memory_safety(self) -> Dict[str, Any]:
        """Audit memory safety features."""
        results = {}
        
        try:
            cleanup = verify_memory_cleanup()
            results["memory_cleanup"] = cleanup
            if not cleanup.get("clean", True):
                self.findings.append({
                    "severity": "high",
                    "category": "memory_safety",
                    "message": "Memory cleanup verification failed",
                })
        except Exception as e:
            results["memory_cleanup"] = {"error": str(e)}
        
        return results
    
    def _audit_config_validation(self) -> Dict[str, Any]:
        """Validate cryptographic configuration."""
        try:
            return validate_crypto_config()
        except Exception as e:
            self.findings.append({
                "severity": "medium",
                "category": "config",
                "message": f"Config validation failed: {e}",
            })
            return {"error": str(e)}
    
    def _audit_ciphertext(self, path: str) -> Dict[str, Any]:
        """Audit a specific ciphertext file."""
        results = {}
        
        try:
            with open(path, "rb") as f:
                data = f.read()
            
            results["file_size"] = len(data)
            results["headers"] = audit_ciphertext_headers(data)
            results["overhead"] = compute_ciphertext_overhead(data)
            
            # Nonce uniqueness check
            nonce_result = check_nonce_uniqueness(data)
            results["nonce_analysis"] = nonce_result
            
            if not nonce_result.get("unique", True):
                self.findings.append({
                    "severity": "critical",
                    "category": "nonce",
                    "message": "Nonce uniqueness check failed",
                })
            
        except Exception as e:
            results["error"] = str(e)
            self.findings.append({
                "severity": "high",
                "category": "ciphertext",
                "message": f"Ciphertext analysis failed: {e}",
            })
        
        return results
    
    def _generate_summary(self) -> Dict[str, Any]:
        """Generate audit summary."""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            sev = f.get("severity", "low")
            if sev in severity_counts:
                severity_counts[sev] += 1
        
        return {
            "total_findings": len(self.findings),
            "severity_counts": severity_counts,
            "overall_status": "PASS" if len(self.findings) == 0 else "REVIEW",
        }


def run_audit(ciphertext_path: Optional[str] = None, verbose: bool = False) -> Dict[str, Any]:
    """
    Run a comprehensive security audit.
    
    Parameters
    ----------
    ciphertext_path : Optional[str]
        Path to a ciphertext file to analyze.
    verbose : bool
        Enable verbose output.
    
    Returns
    -------
    Dict[str, Any]
        Audit results.
    """
    auditor = SecurityAuditor(verbose=verbose)
    return auditor.run_full_audit(ciphertext_path=ciphertext_path)


def generate_report(audit_results: Dict[str, Any], output_format: str = "json") -> str:
    """
    Generate a formatted audit report.
    
    Parameters
    ----------
    audit_results : Dict[str, Any]
        Results from run_audit().
    output_format : str
        Output format ('json' or 'text').
    
    Returns
    -------
    str
        Formatted report.
    """
    if output_format == "json":
        return json.dumps(audit_results, indent=2, default=str)
    
    lines = []
    lines.append("=" * 70)
    lines.append("ArtficalCipher Security Audit Report")
    lines.append(f"Timestamp: {audit_results.get('timestamp', 'unknown')}")
    lines.append("=" * 70)
    lines.append("")
    
    summary = audit_results.get("summary", {})
    lines.append(f"Overall Status: {summary.get('overall_status', 'UNKNOWN')}")
    lines.append(f"Total Findings: {summary.get('total_findings', 0)}")
    sev = summary.get("severity_counts", {})
    lines.append(f"  Critical: {sev.get('critical', 0)}")
    lines.append(f"  High: {sev.get('high', 0)}")
    lines.append(f"  Medium: {sev.get('medium', 0)}")
    lines.append(f"  Low: {sev.get('low', 0)}")
    lines.append("")
    
    findings = audit_results.get("findings", [])
    if findings:
        lines.append("Findings:")
        lines.append("-" * 70)
        for i, f in enumerate(findings, 1):
            lines.append(f"  {i}. [{f.get('severity', 'unknown').upper()}] {f.get('message', 'N/A')}")
            lines.append(f"     Category: {f.get('category', 'N/A')}")
        lines.append("")
    
    lines.append("=" * 70)
    return "\n".join(lines)


def check_key_strength(key_bytes: bytes) -> Dict[str, Any]:
    """
    Check the cryptographic strength of a key.
    
    Analyzes a key and returns strength metrics.
    
    Parameters
    ----------
    key_bytes : bytes
        The key to analyze.
    
    Returns
    -------
    Dict[str, Any]
        Key strength metrics.
    """
    entropy = diagnostic_key_entropy(key_bytes)
    key_len = len(key_bytes)
    
    issues = []
    if entropy < 4.0:
        issues.append("Low entropy detected")
    if key_len < 16:
        issues.append("Key is too short (minimum 16 bytes)")
    if key_len < 32:
        issues.append("Key length is below recommended 32 bytes")
    
    return {
        "length": key_len,
        "entropy": round(entropy, 4),
        "strength_bits": key_len * 8 if entropy > 7.0 else int(key_len * 8 * entropy / 8.0),
        "issues": issues,
        "passing": len(issues) == 0,
    }


def verify_implementation_vectors() -> Dict[str, Any]:
    """
    Verify implementation against known test vectors.
    
    This function tests basic cryptographic properties to ensure
    the implementation is correct.
    
    Returns
    -------
    Dict[str, Any]
        Verification results.
    """
    results = {}
    
    # Test vector 1: XOR identity
    test_data = b"Test vector data"
    test_key = b"test_key_32_bytes_long_for_testing_"
    encrypted = __import__("artfical_cipher.crypto", fromlist=["xor_encrypt"]).xor_encrypt(test_data, test_key)
    decrypted = __import__("artfical_cipher.crypto", fromlist=["xor_encrypt"]).xor_encrypt(encrypted, test_key)
    results["xor_self_inverse"] = decrypted == test_data
    
    # Test vector 2: XOR preserves length
    results["xor_preserves_length"] = len(encrypted) == len(test_data)
    
    # Test vector 3: Empty data
    results["xor_empty_data"] = __import__("artfical_cipher.crypto", fromlist=["xor_encrypt"]).xor_encrypt(b"", test_key) == b""
    
    # Test vector 4: Empty key
    results["xor_empty_key"] = __import__("artfical_cipher.crypto", fromlist=["xor_encrypt"]).xor_encrypt(test_data, b"") == test_data
    
    # Test vector 5: Padding roundtrip
    pad_func = __import__("artfical_cipher.crypto", fromlist=["pad"]).pad
    unpad_func = __import__("artfical_cipher.crypto", fromlist=["unpad"]).unpad
    for size in [0, 1, 16, 32, 100, 255, 256]:
        data = os.urandom(size)
        results[f"padding_roundtrip_{size}"] = unpad_func(pad_func(data)) == data
    
    # Test vector 6: Padding alignment
    results["padding_alignment"] = all(
        len(pad_func(os.urandom(size))) % PAD_BLOCK == 0
        for size in range(0, 500, 7)
    )
    
    all_passed = all(results.values()) if all(isinstance(v, bool) for v in results.values()) else False
    
    return {
        "results": results,
        "all_passed": all_passed,
        "tests_run": len(results),
        "tests_passed": sum(1 for v in results.values() if v is True),
    }
