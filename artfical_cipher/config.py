"""
ArtficalCipher v5.0 -- Configuration management module.

Provides a centralized configuration system for the entire
cipher suite. Supports loading from JSON files, environment
variables, and programmatic overrides.

Configuration categories:
  - Crypto parameters (Argon2id, block sizes, layer count)
  - File paths (default keyfile, temp directory)
  - Logging (level, format, output destination)
  - Performance (thread count, chunk size)
  - Security (rate limiting, minimum key count)
"""

from __future__ import annotations

import os
import json
import logging
from dataclasses import dataclass, field, asdict
from typing import Optional, Dict, Any

from artfical_cipher.constants import (
    LAYER_COUNT,
    KEY_LENGTH,
    NONCE_LEN,
    PAD_BLOCK,
    VERIFY_TAG_LEN,
    INTEG_LEN,
    ARGON_TIME,
    ARGON_MEM,
    STREAM_CHUNK_SIZE,
    MIN_KEY_COUNT,
    MAX_KEY_COUNT,
)


@dataclass
class CryptoConfig:
    """
    Cryptographic parameter configuration.

    Attributes:
        layer_count: Number of encryption layers (default: 8).
        key_length: Length of each sub-key in bytes (default: 32).
        nonce_len: Length of nonce in bytes (default: 24).
        pad_block: Block size for padding in bytes (default: 256).
        verify_tag_len: Length of verification tag in bytes (default: 32).
        integ_len: Length of integrity tag in bytes (default: 32).
        argon_time: Argon2id time cost parameter (default: 5).
        argon_mem: Argon2id memory cost in KiB (default: 524288).
        stream_chunk_size: Chunk size for streaming I/O (default: 65536).
        min_key_count: Minimum keys allowed (default: 1).
        max_key_count: Maximum keys allowed (default: 100).
    """
    layer_count: int = LAYER_COUNT
    key_length: int = KEY_LENGTH
    nonce_len: int = NONCE_LEN
    pad_block: int = PAD_BLOCK
    verify_tag_len: int = VERIFY_TAG_LEN
    integ_len: int = INTEG_LEN
    argon_time: int = ARGON_TIME
    argon_mem: int = ARGON_MEM
    stream_chunk_size: int = STREAM_CHUNK_SIZE
    min_key_count: int = MIN_KEY_COUNT
    max_key_count: int = MAX_KEY_COUNT

    def validate(self) -> None:
        """
        Validate all cryptographic parameters.

        Raises ValueError if any parameter is out of acceptable range.
        """
        if self.layer_count < 1:
            raise ValueError(
                f"layer_count must be >= 1, got {self.layer_count}"
            )
        if self.key_length < 16:
            raise ValueError(
                f"key_length must be >= 16, got {self.key_length}"
            )
        if self.nonce_len < 8:
            raise ValueError(
                f"nonce_len must be >= 8, got {self.nonce_len}"
            )
        if self.pad_block < 1:
            raise ValueError(
                f"pad_block must be >= 1, got {self.pad_block}"
            )
        if not (1 <= self.verify_tag_len <= 64):
            raise ValueError(
                f"verify_tag_len must be in [1, 64], "
                f"got {self.verify_tag_len}"
            )
        if not (1 <= self.integ_len <= 64):
            raise ValueError(
                f"integ_len must be in [1, 64], got {self.integ_len}"
            )
        if self.argon_time < 1:
            raise ValueError(
                f"argon_time must be >= 1, got {self.argon_time}"
            )
        if self.argon_mem < 1024:
            raise ValueError(
                f"argon_mem must be >= 1024 KiB, got {self.argon_mem}"
            )
        if self.stream_chunk_size < 1024:
            raise ValueError(
                f"stream_chunk_size must be >= 1024, "
                f"got {self.stream_chunk_size}"
            )
        if self.min_key_count < 1:
            raise ValueError(
                f"min_key_count must be >= 1, got {self.min_key_count}"
            )
        if self.max_key_count < self.min_key_count:
            raise ValueError(
                f"max_key_count ({self.max_key_count}) must be >= "
                f"min_key_count ({self.min_key_count})"
            )


@dataclass
class LoggingConfig:
    """
    Logging configuration.

    Attributes:
        level: Logging level (default: "INFO").
        format: Log message format string.
        output: Output destination - "stdout", "stderr", or file path.
        max_bytes: Maximum log file size before rotation (default: 10 MB).
        backup_count: Number of rotated log files to keep (default: 3).
    """
    level: str = "INFO"
    format: str = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    output: str = "stdout"
    max_bytes: int = 10_485_760
    backup_count: int = 3

    def validate(self) -> None:
        """
        Validate logging configuration.

        Raises ValueError if the logging level is invalid.
        """
        valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        if self.level.upper() not in valid_levels:
            raise ValueError(
                f"Invalid log level: {self.level}. "
                f"Must be one of {valid_levels}"
            )


@dataclass
class PerformanceConfig:
    """
    Performance-related configuration.

    Attributes:
        thread_count: Number of threads for parallel operations (default: 4).
        use_multiprocessing: Whether to use multiprocessing (default: False).
        progress_interval: How often to report progress in bytes (default: 1MB).
        cache_derived_keys: Whether to cache derived keys (default: True).
    """
    thread_count: int = 4
    use_multiprocessing: bool = False
    progress_interval: int = 1_048_576
    cache_derived_keys: bool = True

    def validate(self) -> None:
        """Validate performance parameters."""
        if self.thread_count < 1:
            raise ValueError(
                f"thread_count must be >= 1, got {self.thread_count}"
            )
        if self.progress_interval < 1024:
            raise ValueError(
                f"progress_interval must be >= 1024, "
                f"got {self.progress_interval}"
            )


@dataclass
class SecurityConfig:
    """
    Security-related configuration.

    Attributes:
        rate_limit_attempts: Max failed attempts before rate limiting (default: 6).
        rate_limit_delay: Initial delay in seconds (default: 1.0).
        rate_limit_max_delay: Maximum delay in seconds (default: 64.0).
        wipe_passes: Number of passes for secure file wiping (default: 3).
        require_keyfile_password: Whether keyfiles require a password (default: False).
    """
    rate_limit_attempts: int = 6
    rate_limit_delay: float = 1.0
    rate_limit_max_delay: float = 64.0
    wipe_passes: int = 3
    require_keyfile_password: bool = False

    def validate(self) -> None:
        """Validate security parameters."""
        if self.rate_limit_attempts < 1:
            raise ValueError(
                f"rate_limit_attempts must be >= 1, "
                f"got {self.rate_limit_attempts}"
            )
        if self.rate_limit_delay <= 0:
            raise ValueError(
                f"rate_limit_delay must be > 0, "
                f"got {self.rate_limit_delay}"
            )
        if self.rate_limit_max_delay < self.rate_limit_delay:
            raise ValueError(
                f"rate_limit_max_delay ({self.rate_limit_max_delay}) "
                f"must be >= rate_limit_delay ({self.rate_limit_delay})"
            )
        if self.wipe_passes < 1:
            raise ValueError(
                f"wipe_passes must be >= 1, got {self.wipe_passes}"
            )


@dataclass
class ArtficalConfig:
    """
    Top-level configuration for the entire cipher suite.

    Combines all configuration categories and provides
    serialization/deserialization methods.

    Attributes:
        crypto: Cryptographic parameters.
        logging: Logging configuration.
        performance: Performance configuration.
        security: Security configuration.
    """
    crypto: CryptoConfig = field(default_factory=CryptoConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    performance: PerformanceConfig = field(default_factory=PerformanceConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)

    def validate(self) -> None:
        """
        Validate the entire configuration.
        """
        self.crypto.validate()
        self.logging.validate()
        self.performance.validate()
        self.security.validate()

    def to_dict(self) -> Dict[str, Any]:
        """
        Serialize configuration to a dictionary.
        """
        return {
            "crypto": asdict(self.crypto),
            "logging": asdict(self.logging),
            "performance": asdict(self.performance),
            "security": asdict(self.security),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ArtficalConfig":
        """
        Deserialize configuration from a dictionary.

        Args:
            data: Dictionary containing configuration data.

        Returns:
            ArtficalConfig instance.
        """
        config = cls()
        if "crypto" in data:
            config.crypto = CryptoConfig(**data["crypto"])
        if "logging" in data:
            config.logging = LoggingConfig(**data["logging"])
        if "performance" in data:
            config.performance = PerformanceConfig(**data["performance"])
        if "security" in data:
            config.security = SecurityConfig(**data["security"])
        return config

    def save(self, path: str) -> None:
        """
        Save configuration to a JSON file.

        Args:
            path: File path to save to.
        """
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)

    @classmethod
    def load(cls, path: str) -> "ArtficalConfig":
        """
        Load configuration from a JSON file.

        Args:
            path: File path to load from.

        Returns:
            ArtficalConfig instance.
        """
        with open(path, "r") as f:
            data = json.load(f)
        return cls.from_dict(data)

    @classmethod
    def default(cls) -> "ArtficalConfig":
        """
        Create a default configuration.

        Returns:
            ArtficalConfig with default values.
        """
        return cls()

    def merge_env(self) -> "ArtficalConfig":
        """
        Override configuration from environment variables.

        Environment variables follow the pattern:
          ARTFICAL_<CATEGORY>_<KEY> (uppercase)

        Example:
          ARTFICAL_CRYPTO_LAYER_COUNT=16
          ARTFICAL_LOGGING_LEVEL=DEBUG

        Returns:
            Self with environment overrides applied.
        """
        prefix = "ARTFICAL_"
        for key, value in os.environ.items():
            if not key.startswith(prefix):
                continue
            parts = key[len(prefix):].lower().split("_", 1)
            if len(parts) != 2:
                continue
            category, param = parts
            if category == "crypto" and hasattr(self.crypto, param):
                self._set_field(self.crypto, param, value)
            elif category == "logging" and hasattr(self.logging, param):
                self._set_field(self.logging, param, value)
            elif category == "performance" and hasattr(self.performance, param):
                self._set_field(self.performance, param, value)
            elif category == "security" and hasattr(self.security, param):
                self._set_field(self.security, param, value)
        return self

    @staticmethod
    def _set_field(obj: Any, field: str, value: str) -> None:
        """
        Set a field on an object with type coercion.

        Args:
            obj: The dataclass instance.
            field: Field name to set.
            value: String value to parse and assign.
        """
        if not hasattr(obj, field):
            return
        current = getattr(obj, field)
        if isinstance(current, bool):
            setattr(obj, field, value.lower() in ("true", "1", "yes"))
        elif isinstance(current, int):
            setattr(obj, field, int(value))
        elif isinstance(current, float):
            setattr(obj, field, float(value))
        else:
            setattr(obj, field, value)


# Global configuration instance
_default_config: Optional[ArtficalConfig] = None


def get_config() -> ArtficalConfig:
    """
    Get the global configuration instance.

    If no configuration has been loaded, returns the default
    configuration with environment variable overrides.

    Returns:
        ArtficalConfig instance.
    """
    global _default_config
    if _default_config is None:
        _default_config = ArtficalConfig.default().merge_env()
    return _default_config


def set_config(config: ArtficalConfig) -> None:
    """
    Set the global configuration instance.

    Args:
        config: ArtficalConfig instance to use.
    """
    global _default_config
    _default_config = config


def reset_config() -> None:
    """
    Reset the global configuration to default values.
    """
    global _default_config
    _default_config = None


def configure_logging(config: Optional[LoggingConfig] = None) -> None:
    """
    Configure logging based on the provided or global configuration.

    Args:
        config: Logging configuration (uses global if None).
    """
    if config is None:
        config = get_config().logging

    level = getattr(logging, config.level.upper(), logging.INFO)
    fmt = config.format

    handlers = []
    if config.output == "stdout":
        handlers.append(logging.StreamHandler(sys.stdout))
    elif config.output == "stderr":
        handlers.append(logging.StreamHandler(sys.stderr))
    else:
        os.makedirs(os.path.dirname(config.output) or ".", exist_ok=True)
        from logging.handlers import RotatingFileHandler
        handler = RotatingFileHandler(
            config.output,
            maxBytes=config.max_bytes,
            backupCount=config.backup_count,
        )
        handlers.append(handler)

    logging.basicConfig(
        level=level,
        format=fmt,
        handlers=handlers,
    )


import sys  # needed by configure_logging
