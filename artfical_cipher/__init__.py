"""
ArtficalCipher v5.0 - Hardened multi-key authenticated encryption.
"""

__version__ = "5.0.0"
__author__ = "Artfical DT"

from artfical_cipher.constants import (
    KEY_MAGIC, KEY_VERSION,
    MIN_KEY_COUNT, MAX_KEY_COUNT, KEY_LENGTH,
    LAYER_COUNT, KEY_LEN, SALT_LEN, NONCE_LEN,
    AES_NONCE_LEN, VERIFY_TAG_LEN, INTEG_LEN,
    ARGON_TIME, ARGON_MEM, ARGON_OUT,
    PAD_BLOCK, STREAM_CHUNK_SIZE,
    LAYER_LABELS,
)
from artfical_cipher.crypto import (
    encrypt_8layer, decrypt_8layer,
    generate_keychain, verify_keys,
    encrypt_stream, decrypt_stream,
)
from artfical_cipher.app import encrypt_file, decrypt_file, generate_keys
