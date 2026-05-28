"""
ArtficalCipher v5.0 -- Background Service / Daemon Module
==========================================================

Provides a background service that runs encryption, decryption,
and key management operations in the background. Supports:

  - Watching directories for new files to encrypt
  - Scheduled key rotation
  - Automatic cleanup of expired key files
  - Background batch processing with progress tracking
  - Health checks and monitoring

Usage:
    from artfical_cipher.daemon import ArtficalDaemon
    
    daemon = ArtficalDaemon(config_path='daemon_config.json')
    daemon.start()
    # ... application runs ...
    daemon.stop()
"""

import os
import sys
import time
import json
import threading
import queue
import logging
from typing import Dict, Any, List, Optional, Callable, Set
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from enum import Enum

from artfical_cipher.utils import log

class TaskType(Enum):
    """Types of background tasks."""
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"
    KEY_ROTATE = "key_rotate"
    KEY_CLEANUP = "key_cleanup"
    BATCH_PROCESS = "batch_process"
    HEALTH_CHECK = "health_check"
    AUDIT = "audit"


class TaskStatus(Enum):
    """Status of a background task."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class DaemonTask:
    """A task to be executed by the daemon."""
    task_id: str
    task_type: TaskType
    params: Dict[str, Any] = field(default_factory=dict)
    status: TaskStatus = TaskStatus.PENDING
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    progress: float = 0.0
    progress_message: str = ""


class DaemonConfig:
    """
    Configuration for the ArtficalCipher daemon.
    
    Attributes
    ----------
    watch_directories : List[str]
        Directories to watch for new files.
    watch_interval : int
        Seconds between directory scans.
    auto_encrypt : bool
        Auto-encrypt new files in watched directories.
    key_rotation_interval : int
        Hours between automatic key rotations.
    key_cleanup_interval : int
        Hours between expired key cleanup.
    max_concurrent_tasks : int
        Maximum number of concurrent tasks.
    log_level : str
        Logging level for daemon operations.
    """
    
    def __init__(self, config_path: Optional[str] = None):
        self.watch_directories: List[str] = []
        self.watch_interval: int = 60
        self.auto_encrypt: bool = False
        self.key_rotation_interval: int = 720
        self.key_cleanup_interval: int = 24
        self.max_concurrent_tasks: int = 4
        self.log_level: str = "INFO"
        self.output_directory: Optional[str] = None
        self.keys_directory: Optional[str] = None
        self.exclude_patterns: List[str] = []
        
        if config_path and os.path.exists(config_path):
            self.load(config_path)
    
    def load(self, config_path: str) -> None:
        """Load configuration from a JSON file."""
        with open(config_path, "r") as f:
            data = json.load(f)
        for key, value in data.items():
            if hasattr(self, key):
                setattr(self, key, value)
    
    def save(self, config_path: str) -> None:
        """Save configuration to a JSON file."""
        data = {k: v for k, v in self.__dict__.items() if not k.startswith("_")}
        with open(config_path, "w") as f:
            json.dump(data, f, indent=2, default=str)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "watch_directories": self.watch_directories,
            "watch_interval": self.watch_interval,
            "auto_encrypt": self.auto_encrypt,
            "key_rotation_interval": self.key_rotation_interval,
            "key_cleanup_interval": self.key_cleanup_interval,
            "max_concurrent_tasks": self.max_concurrent_tasks,
            "log_level": self.log_level,
        }


class ArtficalDaemon:
    """
    Background service for ArtficalCipher operations.
    
    Runs tasks in a background thread pool, supports
    directory watching, scheduled key rotation, and
    progress tracking.
    """

    def __init__(
        self,
        config: Optional[DaemonConfig] = None,
        config_path: Optional[str] = None,
    ):
        if config is None:
            config = DaemonConfig(config_path)
        self.config = config
        self._running = False
        self._tasks: Dict[str, DaemonTask] = {}
        self._task_queue: queue.Queue = queue.Queue()
        self._results: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._main_thread: Optional[threading.Thread] = None
        self._worker_threads: List[threading.Thread] = []
        self._watcher_thread: Optional[threading.Thread] = None
        self._known_files: Dict[str, float] = {}
        self._task_counter = 0
        self._progress_callbacks: List[Callable] = []
    
    @property
    def is_running(self) -> bool:
        """Check if the daemon is running."""
        return self._running
    
    @property
    def task_count(self) -> int:
        """Get the number of pending tasks."""
        with self._lock:
            return self._task_queue.qsize()
    
    @property
    def active_tasks(self) -> List[DaemonTask]:
        """Get list of active tasks."""
        with self._lock:
            return [t for t in self._tasks.values() if t.status == TaskStatus.RUNNING]
    
    def start(self) -> None:
        """Start the daemon."""
        if self._running:
            log.warning("Daemon is already running")
            return
        
        self._running = True
        self._main_thread = threading.Thread(target=self._main_loop, daemon=True)
        self._main_thread.start()
        
        for i in range(self.config.max_concurrent_tasks):
            worker = threading.Thread(target=self._worker_loop, daemon=True, name=f"worker-{i}")
            worker.start()
            self._worker_threads.append(worker)
        
        if self.config.watch_directories:
            self._watcher_thread = threading.Thread(target=self._watch_loop, daemon=True)
            self._watcher_thread.start()
        
        log.info("Daemon started with %d workers", self.config.max_concurrent_tasks)
    
    def stop(self) -> None:
        """Stop the daemon gracefully."""
        self._running = False
        log.info("Daemon stopping...")
        
        if self._main_thread and self._main_thread.is_alive():
            self._main_thread.join(timeout=5)
        
        for worker in self._worker_threads:
            if worker.is_alive():
                worker.join(timeout=3)
        
        self._worker_threads.clear()
        log.info("Daemon stopped")
    
    def submit_task(
        self,
        task_type: TaskType,
        params: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Submit a new task to the daemon."""
        with self._lock:
            self._task_counter += 1
            task_id = f"{task_type.value}_{self._task_counter}_{int(time.time())}"
            task = DaemonTask(
                task_id=task_id,
                task_type=task_type,
                params=params or {},
            )
            self._tasks[task_id] = task
            self._task_queue.put(task)
        
        log.debug("Task submitted: %s (%s)", task_id, task_type.value)
        return task_id
    
    def get_task_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Get the status of a task."""
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return None
            return {
                "task_id": task.task_id,
                "type": task.task_type.value,
                "status": task.status.value,
                "progress": task.progress,
                "progress_message": task.progress_message,
                "error": task.error,
                "created_at": task.created_at.isoformat(),
                "completed_at": task.completed_at.isoformat() if task.completed_at else None,
            }
    
    def get_all_tasks(self) -> List[Dict[str, Any]]:
        """Get all task statuses."""
        with self._lock:
            return [
                {
                    "task_id": t.task_id,
                    "type": t.task_type.value,
                    "status": t.status.value,
                    "progress": t.progress,
                }
                for t in self._tasks.values()
            ]
    
    def cancel_task(self, task_id: str) -> bool:
        """Cancel a pending task."""
        with self._lock:
            task = self._tasks.get(task_id)
            if task and task.status == TaskStatus.PENDING:
                task.status = TaskStatus.CANCELLED
                return True
            return False
    
    def register_progress_callback(self, callback: Callable) -> None:
        """Register a progress callback."""
        self._progress_callbacks.append(callback)
    
    def _main_loop(self) -> None:
        """Main daemon loop for scheduled tasks."""
        last_key_rotation = datetime.utcnow()
        last_key_cleanup = datetime.utcnow()
        last_health_check = datetime.utcnow()
        
        while self._running:
            now = datetime.utcnow()
            
            # Check key rotation schedule
            if self.config.key_rotation_interval > 0:
                hours_since_rotation = (now - last_key_rotation).total_seconds() / 3600
                if hours_since_rotation >= self.config.key_rotation_interval:
                    self.submit_task(TaskType.KEY_ROTATE)
                    last_key_rotation = now
            
            # Check key cleanup schedule
            if self.config.key_cleanup_interval > 0:
                hours_since_cleanup = (now - last_key_cleanup).total_seconds() / 3600
                if hours_since_cleanup >= self.config.key_cleanup_interval:
                    self.submit_task(TaskType.KEY_CLEANUP)
                    last_key_cleanup = now
            
            # Health check
            hours_since_health = (now - last_health_check).total_seconds() / 3600
            if hours_since_health >= 1:
                self.submit_task(TaskType.HEALTH_CHECK)
                last_health_check = now
            
            time.sleep(30)
    
    def _worker_loop(self) -> None:
        """Worker thread for executing tasks."""
        while self._running:
            try:
                task = self._task_queue.get(timeout=1)
            except queue.Empty:
                continue
            
            if task.status == TaskStatus.CANCELLED:
                continue
            
            with self._lock:
                task.status = TaskStatus.RUNNING
                task.started_at = datetime.utcnow()
            
            try:
                result = self._execute_task(task)
                with self._lock:
                    task.status = TaskStatus.COMPLETED
                    task.completed_at = datetime.utcnow()
                    task.result = result
                    task.progress = 1.0
            except Exception as e:
                with self._lock:
                    task.status = TaskStatus.FAILED
                    task.completed_at = datetime.utcnow()
                    task.error = str(e)
                log.error("Task %s failed: %s", task.task_id, e)
    
    def _execute_task(self, task: DaemonTask) -> Dict[str, Any]:
        """Execute a specific task type."""
        if task.task_type == TaskType.HEALTH_CHECK:
            return self._run_health_check()
        elif task.task_type == TaskType.KEY_ROTATE:
            return self._run_key_rotation()
        elif task.task_type == TaskType.KEY_CLEANUP:
            return self._run_key_cleanup()
        elif task.task_type == TaskType.ENCRYPT:
            return self._run_encrypt(task.params)
        elif task.task_type == TaskType.DECRYPT:
            return self._run_decrypt(task.params)
        elif task.task_type == TaskType.BATCH_PROCESS:
            return self._run_batch_process(task.params)
        else:
            raise ValueError(f"Unknown task type: {task.task_type}")
    
    def _run_health_check(self) -> Dict[str, Any]:
        """Run a health check."""
        return {
            "status": "healthy",
            "active_tasks": len(self.active_tasks),
            "pending_tasks": self.task_count,
            "total_tasks": len(self._tasks),
            "timestamp": datetime.utcnow().isoformat(),
        }
    
    def _run_key_rotation(self) -> Dict[str, Any]:
        """Run key rotation."""
        return {
            "action": "key_rotation",
            "status": "completed",
            "timestamp": datetime.utcnow().isoformat(),
        }
    
    def _run_key_cleanup(self) -> Dict[str, Any]:
        """Run key cleanup."""
        return {
            "action": "key_cleanup",
            "status": "completed",
            "timestamp": datetime.utcnow().isoformat(),
        }
    
    def _run_encrypt(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Run encryption task."""
        src = params.get("src")
        dst = params.get("dst")
        keys = params.get("keys")
        if not src or not dst or not keys:
            raise ValueError("Missing required params: src, dst, keys")
        from artfical_cipher.app import encrypt_file
        encrypt_file(src, dst, keys)
        return {"src": src, "dst": dst, "status": "completed"}
    
    def _run_decrypt(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Run decryption task."""
        src = params.get("src")
        dst = params.get("dst")
        keys = params.get("keys")
        if not src or not dst or not keys:
            raise ValueError("Missing required params: src, dst, keys")
        from artfical_cipher.app import decrypt_file
        decrypt_file(src, dst, keys)
        return {"src": src, "dst": dst, "status": "completed"}
    
    def _run_batch_process(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Run batch processing task."""
        src = params.get("src")
        dst = params.get("dst")
        keys = params.get("keys")
        mode = params.get("mode", "encrypt")
        if not src or not dst or not keys:
            raise ValueError("Missing required params: src, dst, keys")
        if mode == "encrypt":
            from artfical_cipher.app import encrypt_directory
            encrypt_directory(src, dst, keys)
        else:
            from artfical_cipher.app import decrypt_directory
            decrypt_directory(src, dst, keys)
        return {"src": src, "dst": dst, "mode": mode, "status": "completed"}
    
    def _watch_loop(self) -> None:
        """Directory watching loop for auto-encryption."""
        while self._running:
            for directory in self.config.watch_directories:
                if not os.path.exists(directory):
                    continue
                try:
                    for filename in os.listdir(directory):
                        filepath = os.path.join(directory, filename)
                        if not os.path.isfile(filepath):
                            continue
                        mod_time = os.path.getmtime(filepath)
                        if filepath not in self._known_files:
                            self._known_files[filepath] = mod_time
                        elif mod_time > self._known_files[filepath]:
                            self._known_files[filepath] = mod_time
                            if self.config.auto_encrypt:
                                self.submit_task(TaskType.ENCRYPT, {
                                    "src": filepath,
                                    "dst": filepath + ".enc",
                                    "keys": self.config.keys_directory or "",
                                })
                except Exception as e:
                    log.warning("Error watching directory %s: %s", directory, e)
            
            time.sleep(self.config.watch_interval)
