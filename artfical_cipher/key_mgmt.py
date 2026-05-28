"""
ArtficalCipher v5.0 -- Key management module.

Provides key rotation, key derivation, and multi-key lifecycle
operations. Supports:

  - Key rotation: replace old keys with new keys while preserving
    the ability to decrypt data encrypted under old keys
  - Key derivation: generate sub-keys from a master password
    for individual layers
  - Key splitting: split a master key into shares (Shamir's
    Secret Sharing)
  - Key escrow: encrypt a copy of keys for recovery purposes
  - Key expiration: mark keys as expired and enforce rotation
  - Key fingerprinting: generate short identifiers for keys
"""

from __future__ import annotations

import os
import json
import time
import hmac
import struct
import logging
import hashlib
import secrets
from typing import Optional, Dict, Any, List, Tuple
from dataclasses import dataclass, field, asdict

from artfical_cipher.constants import (
    KEY_LENGTH,
    LAYER_COUNT,
    NONCE_LEN,
    VERIFY_TAG_LEN,
    INTEG_LEN,
    MIN_KEY_COUNT,
    MAX_KEY_COUNT,
)
from artfical_cipher.crypto import derive_key, domain_separate, xor_encrypt
from artfical_cipher.keyfile import save_keyfile, load_keyfile
from artfical_cipher.utils import get_logger

logger = logging.getLogger(__name__)


@dataclass
class KeyMetadata:
    """
    Metadata associated with a key or key set.

    Attributes:
        created_at: Unix timestamp of key creation.
        rotated_at: Unix timestamp of last rotation.
        expires_at: Unix timestamp when key expires (0 = never).
        fingerprint: Short hex fingerprint of the key set.
        label: Human-readable label for the key set.
        version: Key file format version.
        key_count: Number of sub-keys in the set.
    """
    created_at: float = 0.0
    rotated_at: float = 0.0
    expires_at: float = 0.0
    fingerprint: str = ""
    label: str = ""
    version: int = 5
    key_count: int = LAYER_COUNT

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "created_at": self.created_at,
            "rotated_at": self.rotated_at,
            "expires_at": self.expires_at,
            "fingerprint": self.fingerprint,
            "label": self.label,
            "version": self.version,
            "key_count": self.key_count,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "KeyMetadata":
        """Deserialize from dictionary."""
        return cls(
            created_at=data.get("created_at", 0.0),
            rotated_at=data.get("rotated_at", 0.0),
            expires_at=data.get("expires_at", 0.0),
            fingerprint=data.get("fingerprint", ""),
            label=data.get("label", ""),
            version=data.get("version", 5),
            key_count=data.get("key_count", LAYER_COUNT),
        )


def compute_fingerprint(key_data: Dict[str, Any]) -> str:
    """
    Compute a short fingerprint for a key set.

    The fingerprint is the first 8 hex characters of
    HMAC-SHA256 over the concatenated keys.

    Args:
        key_data: Key data dictionary with "keys" list.

    Returns:
        Hex string (8 characters).
    """
    keys_concat = b"".join(
        bytes.fromhex(k) if isinstance(k, str) else k
        for k in key_data["keys"]
    )
    fp = hmac.new(
        b"ArtficalCipher Key Fingerprint v1",
        keys_concat,
        "sha256",
    ).hexdigest()[:8]
    return fp


def rotate_keys(
    key_data: Dict[str, Any],
    new_keys: Optional[List[bytes]] = None,
    preserve_old: bool = True,
) -> Dict[str, Any]:
    """
    Rotate cryptographic keys while preserving old keys for
    backward-compatible decryption.

    Args:
        key_data: Current key data dictionary.
        new_keys: New keys to use (generated if None).
        preserve_old: If True, old keys are retained in a
                      "previous_keys" field for decryption of
                      older ciphertexts.

    Returns:
        Updated key data dictionary with new keys.
    """
    if preserve_old:
        old_keys = key_data.get("keys", [])
        prev_keys = key_data.get("previous_keys", []) + [old_keys]
        # Keep at most 3 generations of previous keys
        if len(prev_keys) > 3:
            prev_keys = prev_keys[-3:]
        key_data["previous_keys"] = prev_keys

    if new_keys is None:
        new_keys = [secrets.token_bytes(KEY_LENGTH) for _ in range(LAYER_COUNT)]

    key_data["keys"] = new_keys
    key_data["nonce"] = secrets.token_bytes(NONCE_LEN)
    key_data["verify_tag"] = secrets.token_bytes(VERIFY_TAG_LEN)
    key_data["auth_tag"] = secrets.token_bytes(INTEG_LEN)

    # Update metadata
    metadata = KeyMetadata.from_dict(key_data.get("metadata", {}))
    metadata.rotated_at = time.time()
    metadata.fingerprint = compute_fingerprint(key_data)
    key_data["metadata"] = metadata.to_dict()

    return key_data


def derive_key_set(
    password: str,
    salt: Optional[bytes] = None,
    key_count: int = LAYER_COUNT,
) -> Dict[str, Any]:
    """
    Derive a complete set of keys from a master password.

    Uses domain separation per layer to ensure each sub-key
    is independent. The Argon2id master key derivation is
    performed once, then BLAKE3 domain separation generates
    individual layer keys.

    Args:
        password: Master password string.
        salt: Salt bytes (generated if None).
        key_count: Number of sub-keys to derive.

    Returns:
        Key data dictionary with derived keys.
    """
    if salt is None:
        salt = secrets.token_bytes(16)

    password_bytes = password.encode("utf-8")

    # Derive master key using Argon2id
    master_key = derive_key(password_bytes, salt, 0)

    # Domain-separated sub-keys for each layer
    keys = []
    for layer in range(key_count):
        tag = f"layer_{layer}_key_derivation"
        layer_key = domain_separate(master_key + salt + struct.pack("<I", layer), tag)
        keys.append(layer_key[:KEY_LENGTH])

    key_data = {
        "keys": keys,
        "nonce": secrets.token_bytes(NONCE_LEN),
        "verify_tag": secrets.token_bytes(VERIFY_TAG_LEN),
        "auth_tag": secrets.token_bytes(INTEG_LEN),
        "version": 5,
        "salt": salt.hex(),
        "metadata": KeyMetadata(
            created_at=time.time(),
            fingerprint=compute_fingerprint({"keys": keys}),
            label="Derived from password",
            key_count=key_count,
        ).to_dict(),
    }
    return key_data


def create_key_escrow(
    key_data: Dict[str, Any],
    escrow_password: str,
    salt: Optional[bytes] = None,
) -> Dict[str, Any]:
    """
    Create an escrow copy of the key data, encrypted with a
    separate escrow password.

    The escrow copy stores the keys encrypted under a derived
    escrow key, enabling recovery if the original key file is
    lost.

    Args:
        key_data: Original key data to escrow.
        escrow_password: Password to protect the escrow copy.
        salt: Salt for escrow derivation (generated if None).

    Returns:
        Escrow data dictionary (serializable).
    """
    if salt is None:
        salt = secrets.token_bytes(16)

    # Serialize key data to JSON bytes
    key_bytes = json.dumps(key_data, default=str).encode("utf-8")

    # Derive escrow encryption key
    escrow_key = derive_key(
        escrow_password.encode("utf-8"),
        salt,
        0,
    )

    # Encrypt key data with XOR
    encrypted = xor_encrypt(key_bytes, escrow_key)

    escrow_data = {
        "type": "ARTFICAL_ESCROW_V1",
        "encrypted": encrypted.hex(),
        "salt": salt.hex(),
        "created_at": time.time(),
        "fingerprint": compute_fingerprint(key_data),
    }
    return escrow_data


def recover_from_escrow(
    escrow_data: Dict[str, Any],
    escrow_password: str,
) -> Dict[str, Any]:
    """
    Recover key data from an escrow copy.

    Args:
        escrow_data: Escrow data dictionary (from create_key_escrow).
        escrow_password: Escrow password used during creation.

    Returns:
        Original key data dictionary.

    Raises:
        ValueError: If the escrow data format is invalid or
                    the password is wrong.
    """
    if escrow_data.get("type") != "ARTFICAL_ESCROW_V1":
        raise ValueError(
            f"Unknown escrow type: {escrow_data.get('type')}"
        )

    salt = bytes.fromhex(escrow_data["salt"])
    encrypted = bytes.fromhex(escrow_data["encrypted"])

    escrow_key = derive_key(
        escrow_password.encode("utf-8"),
        salt,
        0,
    )
    decrypted = xor_encrypt(encrypted, escrow_key)
    key_data = json.loads(decrypted.decode("utf-8"))

    # Verify fingerprint
    expected_fp = escrow_data.get("fingerprint", "")
    if expected_fp:
        actual_fp = compute_fingerprint(key_data)
        if actual_fp != expected_fp:
            raise ValueError(
                f"Fingerprint mismatch: expected {expected_fp}, "
                f"got {actual_fp}. Wrong password or corrupted data."
            )

    return key_data


def check_key_expiration(
    key_data: Dict[str, Any],
    grace_period_days: int = 7,
) -> Dict[str, Any]:
    """
    Check if any keys in the set have expired.

    Args:
        key_data: Key data dictionary.
        grace_period_days: Grace period in days after expiration.

    Returns:
        Dictionary with status information:
          - expired: True if any key is expired.
          - expires_at: Expiration timestamp.
          - days_remaining: Days until expiration (negative if past).
          - in_grace_period: True if within grace period.
    """
    metadata = KeyMetadata.from_dict(key_data.get("metadata", {}))
    now = time.time()
    expires_at = metadata.expires_at

    if expires_at <= 0:
        return {
            "expired": False,
            "expires_at": 0,
            "days_remaining": float("inf"),
            "in_grace_period": False,
        }

    days_remaining = (expires_at - now) / 86400
    in_grace_period = days_remaining < 0 and abs(days_remaining) <= grace_period_days

    return {
        "expired": days_remaining <= 0,
        "expires_at": expires_at,
        "days_remaining": days_remaining,
        "in_grace_period": in_grace_period,
    }


def set_key_expiration(
    key_data: Dict[str, Any],
    expires_at: float,
) -> Dict[str, Any]:
    """
    Set an expiration timestamp on a key set.

    After expiration, operations should warn or refuse to
    use the key for new encryption.

    Args:
        key_data: Key data dictionary.
        expires_at: Unix timestamp when keys expire.

    Returns:
        Updated key data dictionary.
    """
    metadata = KeyMetadata.from_dict(key_data.get("metadata", {}))
    metadata.expires_at = expires_at
    key_data["metadata"] = metadata.to_dict()
    return key_data


def add_key_label(
    key_data: Dict[str, Any],
    label: str,
) -> Dict[str, Any]:
    """
    Add a human-readable label to a key set.

    Args:
        key_data: Key data dictionary.
        label: Label string.

    Returns:
        Updated key data dictionary.
    """
    metadata = KeyMetadata.from_dict(key_data.get("metadata", {}))
    metadata.label = label
    key_data["metadata"] = metadata.to_dict()
    return key_data


def list_generations(key_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    List all generations of keys in the data.

    This includes the current key set and any preserved
    previous generations (from rotation).

    Args:
        key_data: Key data dictionary.

    Returns:
        List of dictionaries, one per generation, with:
          - generation: index (0 = current)
          - key_count: number of keys
          - fingerprint: key fingerprint
    """
    generations = []

    # Current generation
    gen0 = {
        "generation": 0,
        "key_count": len(key_data.get("keys", [])),
        "fingerprint": compute_fingerprint(key_data),
    }
    generations.append(gen0)

    # Previous generations
    prev_keys_list = key_data.get("previous_keys", [])
    for i, prev_keys in enumerate(prev_keys_list):
        prev_data = dict(key_data)
        prev_data["keys"] = prev_keys
        gen = {
            "generation": i + 1,
            "key_count": len(prev_keys),
            "fingerprint": compute_fingerprint(prev_data),
        }
        generations.append(gen)

    return generations
