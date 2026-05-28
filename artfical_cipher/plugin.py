"""
ArtficalCipher v5.0 -- Plugin System
=====================================

Provides a plugin system for extending ArtficalCipher with
custom encryption layers, compression algorithms, key derivation
functions, and post-processing hooks.

The plugin system supports:
  - Custom encryption layer plugins
  - Custom compression algorithm plugins
  - Custom key derivation function plugins
  - Pre/post processing hooks
  - Event-based plugin triggers

Usage:
    from artfical_cipher.plugin import PluginManager, BasePlugin
    
    class MyPlugin(BasePlugin):
        name = "my_plugin"
        version = "1.0.0"
        
        def on_encrypt(self, data, context):
            # Custom processing before encryption
            return data
    
    manager = PluginManager()
    manager.register(MyPlugin())
    manager.activate("my_plugin")
"""

import os
import sys
import json
import importlib
import inspect
import logging
from typing import Dict, Any, List, Optional, Type, Set, Callable
from dataclasses import dataclass, field
from datetime import datetime
from abc import ABC, abstractmethod

from artfical_cipher.utils import log


class BasePlugin(ABC):
    """Base class for all plugins."""
    
    name: str = "base_plugin"
    version: str = "0.1.0"
    description: str = ""
    author: str = ""
    dependencies: List[str] = []
    
    def __init__(self):
        self.active = False
        self.config: Dict[str, Any] = {}
    
    @abstractmethod
    def initialize(self) -> None:
        """Initialize the plugin."""
        pass
    
    def cleanup(self) -> None:
        """Cleanup resources used by the plugin."""
        pass
    
    def on_encrypt(self, data: bytes, context: Dict[str, Any]) -> bytes:
        """Hook called before encryption."""
        return data
    
    def on_decrypt(self, data: bytes, context: Dict[str, Any]) -> bytes:
        """Hook called after decryption."""
        return data
    
    def on_key_derive(self, password: bytes, salt: bytes, layer: int) -> Optional[bytes]:
        """Hook for custom key derivation."""
        return None
    
    def on_layer_encrypt(self, data: bytes, key: bytes, layer: int) -> Optional[bytes]:
        """Hook for custom layer encryption."""
        return None
    
    def on_layer_decrypt(self, data: bytes, key: bytes, layer: int) -> Optional[bytes]:
        """Hook for custom layer decryption."""
        return None


class EncryptionLayerPlugin(BasePlugin):
    """Plugin for adding custom encryption layers."""
    
    name = "encryption_layer_plugin"
    version = "1.0.0"
    description = "Base class for custom encryption layers"
    
    layer_index: int = -1
    
    def encrypt_layer(self, data: bytes, key: bytes) -> bytes:
        """Encrypt data for this layer."""
        raise NotImplementedError
    
    def decrypt_layer(self, data: bytes, key: bytes) -> bytes:
        """Decrypt data for this layer."""
        raise NotImplementedError
    
    def on_layer_encrypt(self, data: bytes, key: bytes, layer: int) -> Optional[bytes]:
        if layer == self.layer_index:
            return self.encrypt_layer(data, key)
        return None
    
    def on_layer_decrypt(self, data: bytes, key: bytes, layer: int) -> Optional[bytes]:
        if layer == self.layer_index:
            return self.decrypt_layer(data, key)
        return None


class CompressionPlugin(BasePlugin):
    """Plugin for custom compression algorithms."""
    
    name = "compression_plugin"
    version = "1.0.0"
    description = "Base class for custom compression plugins"
    
    algorithm_name: str = "custom"
    
    def compress(self, data: bytes) -> bytes:
        """Compress data."""
        raise NotImplementedError
    
    def decompress(self, data: bytes) -> bytes:
        """Decompress data."""
        raise NotImplementedError


class KeyDerivationPlugin(BasePlugin):
    """Plugin for custom key derivation functions."""
    
    name = "key_derivation_plugin"
    version = "1.0.0"
    description = "Base class for custom KDF plugins"
    
    def derive(self, password: bytes, salt: bytes, context: bytes = b"") -> bytes:
        """Derive a key from password and salt."""
        raise NotImplementedError
    
    def on_key_derive(self, password: bytes, salt: bytes, layer: int) -> Optional[bytes]:
        return self.derive(password, salt, str(layer).encode())


class EventPlugin(BasePlugin):
    """Plugin that responds to lifecycle events."""
    
    name = "event_plugin"
    version = "1.0.0"
    description = "Base class for event-driven plugins"
    
    def on_startup(self) -> None:
        """Called when the plugin system starts."""
        pass
    
    def on_shutdown(self) -> None:
        """Called when the plugin system shuts down."""
        pass
    
    def on_encrypt_start(self, context: Dict[str, Any]) -> None:
        """Called when encryption begins."""
        pass
    
    def on_encrypt_complete(self, context: Dict[str, Any]) -> None:
        """Called when encryption completes."""
        pass
    
    def on_decrypt_start(self, context: Dict[str, Any]) -> None:
        """Called when decryption begins."""
        pass
    
    def on_decrypt_complete(self, context: Dict[str, Any]) -> None:
        """Called when decryption completes."""
        pass
    
    def on_error(self, error: Exception, context: Dict[str, Any]) -> None:
        """Called when an error occurs."""
        pass


@dataclass
class PluginInfo:
    """Information about a registered plugin."""
    name: str
    version: str
    description: str
    author: str
    type: str
    active: bool
    dependencies: List[str]


class PluginManager:
    """
    Manages plugin registration, activation, and lifecycle.
    
    The plugin manager discovers, loads, and manages plugins
    for the ArtficalCipher encryption system.
    """

    def __init__(self):
        self._plugins: Dict[str, BasePlugin] = {}
        self._active_plugins: Dict[str, BasePlugin] = {}
        self._hooks: Dict[str, List[Callable]] = {}
        self._discovery_paths: List[str] = []
    
    @property
    def active_count(self) -> int:
        """Get the number of active plugins."""
        return len(self._active_plugins)
    
    @property
    def registered_count(self) -> int:
        """Get the number of registered plugins."""
        return len(self._plugins)
    
    def register(self, plugin: BasePlugin) -> None:
        """Register a plugin."""
        if plugin.name in self._plugins:
            log.warning("Plugin '%s' is already registered", plugin.name)
            return
        self._plugins[plugin.name] = plugin
        log.info("Plugin registered: %s v%s", plugin.name, plugin.version)
    
    def unregister(self, name: str) -> bool:
        """Unregister a plugin."""
        if name in self._active_plugins:
            self.deactivate(name)
        if name in self._plugins:
            plugin = self._plugins.pop(name)
            plugin.cleanup()
            log.info("Plugin unregistered: %s", name)
            return True
        return False
    
    def activate(self, name: str) -> bool:
        """Activate a registered plugin."""
        if name in self._active_plugins:
            log.warning("Plugin '%s' is already active", name)
            return True
        if name not in self._plugins:
            log.error("Plugin '%s' not found", name)
            return False
        
        plugin = self._plugins[name]
        plugin.initialize()
        plugin.active = True
        self._active_plugins[name] = plugin
        
        # Register hooks
        self._register_hooks(plugin)
        
        log.info("Plugin activated: %s", name)
        return True
    
    def deactivate(self, name: str) -> bool:
        """Deactivate an active plugin."""
        if name not in self._active_plugins:
            log.warning("Plugin '%s' is not active", name)
            return False
        
        plugin = self._active_plugins.pop(name)
        plugin.active = False
        plugin.cleanup()
        
        # Remove hooks
        for hook_type in list(self._hooks.keys()):
            self._hooks[hook_type] = [
                h for h in self._hooks[hook_type]
                if not hasattr(h, "__self__") or h.__self__ is not plugin
            ]
        
        log.info("Plugin deactivated: %s", name)
        return True
    
    def get_plugin(self, name: str) -> Optional[BasePlugin]:
        """Get a plugin by name."""
        return self._plugins.get(name)
    
    def get_active_plugin(self, name: str) -> Optional[BasePlugin]:
        """Get an active plugin by name."""
        return self._active_plugins.get(name)
    
    def list_plugins(self) -> List[PluginInfo]:
        """List all registered plugins."""
        return [
            PluginInfo(
                name=p.name,
                version=p.version,
                description=p.description,
                author=p.author,
                type=type(p).__name__,
                active=p.active,
                dependencies=p.dependencies,
            )
            for p in self._plugins.values()
        ]
    
    def list_active(self) -> List[PluginInfo]:
        """List active plugins."""
        return [
            info for info in self.list_plugins()
            if info.active
        ]
    
    def run_hook(self, hook_type: str, *args, **kwargs) -> List[Any]:
        """Run all hooks of a given type."""
        results = []
        if hook_type in self._hooks:
            for hook in self._hooks[hook_type]:
                try:
                    result = hook(*args, **kwargs)
                    results.append(result)
                except Exception as e:
                    log.error("Hook '%s' failed: %s", hook_type, e)
        return results
    
    def encrypt_hooks(self, data: bytes, context: Dict[str, Any]) -> bytes:
        """Run encrypt hooks on data."""
        for plugin in self._active_plugins.values():
            try:
                data = plugin.on_encrypt(data, context)
            except Exception as e:
                log.warning("Plugin '%s' on_encrypt failed: %s", plugin.name, e)
        return data
    
    def decrypt_hooks(self, data: bytes, context: Dict[str, Any]) -> bytes:
        """Run decrypt hooks on data."""
        for plugin in self._active_plugins.values():
            try:
                data = plugin.on_decrypt(data, context)
            except Exception as e:
                log.warning("Plugin '%s' on_decrypt failed: %s", plugin.name, e)
        return data
    
    def layer_encrypt_hooks(self, data: bytes, key: bytes, layer: int) -> bytes:
        """Run layer encrypt hooks."""
        for plugin in self._active_plugins.values():
            try:
                result = plugin.on_layer_encrypt(data, key, layer)
                if result is not None:
                    data = result
            except Exception as e:
                log.warning("Plugin '%s' on_layer_encrypt failed: %s", plugin.name, e)
        return data
    
    def layer_decrypt_hooks(self, data: bytes, key: bytes, layer: int) -> bytes:
        """Run layer decrypt hooks."""
        for plugin in self._active_plugins.values():
            try:
                result = plugin.on_layer_decrypt(data, key, layer)
                if result is not None:
                    data = result
            except Exception as e:
                log.warning("Plugin '%s' on_layer_decrypt failed: %s", plugin.name, e)
        return data
    
    def key_derive_hooks(self, password: bytes, salt: bytes, layer: int) -> Optional[bytes]:
        """Run key derivation hooks."""
        for plugin in self._active_plugins.values():
            try:
                result = plugin.on_key_derive(password, salt, layer)
                if result is not None:
                    return result
            except Exception as e:
                log.warning("Plugin '%s' on_key_derive failed: %s", plugin.name, e)
        return None
    
    def discover_plugins(self, directory: Optional[str] = None) -> int:
        """Discover plugins in a directory."""
        if directory is None:
            directory = os.path.join(os.path.dirname(__file__), "plugins")
        
        if not os.path.exists(directory):
            os.makedirs(directory, exist_ok=True)
            return 0
        
        count = 0
        for filename in os.listdir(directory):
            if filename.endswith(".py") and not filename.startswith("_"):
                module_name = filename[:-3]
                try:
                    spec = importlib.util.spec_from_file_location(
                        module_name,
                        os.path.join(directory, filename),
                    )
                    if spec and spec.loader:
                        module = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(module)
                        
                        for name, obj in inspect.getmembers(module):
                            if (inspect.isclass(obj) and
                                issubclass(obj, BasePlugin) and
                                obj is not BasePlugin):
                                plugin = obj()
                                self.register(plugin)
                                count += 1
                except Exception as e:
                    log.warning("Failed to load plugin %s: %s", filename, e)
        
        return count
    
    def load_config(self, config_path: str) -> None:
        """Load plugin configuration from a JSON file."""
        if not os.path.exists(config_path):
            return
        with open(config_path, "r") as f:
            config = json.load(f)
        
        for plugin_name, plugin_config in config.items():
            if plugin_name in self._plugins:
                self._plugins[plugin_name].config = plugin_config
                if plugin_config.get("active", False):
                    self.activate(plugin_name)
    
    def save_config(self, config_path: str) -> None:
        """Save plugin configuration to a JSON file."""
        config = {}
        for name, plugin in self._plugins.items():
            config[name] = {
                **plugin.config,
                "active": plugin.active,
            }
        with open(config_path, "w") as f:
            json.dump(config, f, indent=2)
    
    def _register_hooks(self, plugin: BasePlugin) -> None:
        """Register hook methods for a plugin."""
        hook_methods = [
            ("on_encrypt", plugin.on_encrypt),
            ("on_decrypt", plugin.on_decrypt),
            ("on_key_derive", plugin.on_key_derive),
            ("on_layer_encrypt", plugin.on_layer_encrypt),
            ("on_layer_decrypt", plugin.on_layer_decrypt),
        ]
        for hook_type, method in hook_methods:
            if hook_type not in self._hooks:
                self._hooks[hook_type] = []
            self._hooks[hook_type].append(method)
    
    def shutdown(self) -> None:
        """Shutdown all active plugins."""
        for name in list(self._active_plugins.keys()):
            self.deactivate(name)
        self._plugins.clear()
        self._hooks.clear()
        log.info("Plugin system shut down")
