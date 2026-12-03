"""
Async-capable Ghidra Bridge - Wrapper around Ghidra headless analyzer.

Enhancements over v1:
- Async subprocess execution (asyncio.create_subprocess_exec) with true cancellation
  support when an SSE stream disconnects or an MCP task is cancelled.
- Cross-platform analyzeHeadless resolution (supports Windows analyzeHeadless.bat
  and Unix analyzeHeadless).
- Stateless program_id handle parsing ("{project_name}/{program_name}") plus
  workspace project listing & metadata caching.
- Backward-compatible synchronous methods preserved for legacy tests and scripts.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
import hashlib
import json
import os
import platform
import re
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple
from weakref import WeakKeyDictionary

from config import (
    DEFAULT_GHIDRA_INSTALL,
    GhidraServerTarget,
    normalize_jvm_max_heap,
    parse_bool_option,
    parse_ghidra_server_url,
    parse_positive_int,
    resolve_ghidra_install,
    sanitize_ghidra_user,
)


class GhidraError(Exception):
    """Base exception for Ghidra operations."""


class GhidraTimeoutError(GhidraError):
    """Analysis or script execution timed out."""


class GhidraImportError(GhidraError):
    """Binary import failed."""


class GhidraScriptError(GhidraError):
    """Script execution failed."""


ProgressCallback = Callable[[float, Optional[float], str], Awaitable[None]]


def make_program_id(project_name: str, program_name: str) -> str:
    """Create a canonical stateless program handle."""
    return f"{project_name}/{program_name}"


def parse_program_id(program_id: str) -> Tuple[str, str]:
    """
    Parse a stateless program_id ("{project_name}/{program_name}") into
    (project_name, program_name).
    """
    if not program_id or "/" not in program_id:
        raise ValueError(
            f"Invalid program_id '{program_id}'. Expected '<project_name>/<program_name>'."
        )
    project_name, program_name = program_id.split("/", 1)
    if not project_name or not program_name:
        raise ValueError(
            f"Invalid program_id '{program_id}'. Both project_name and program_name must be non-empty."
        )
    return project_name, program_name


class GhidraBridge:
    """
    Bridge to Ghidra headless analyzer.

    Manages Ghidra projects and executes Jython analysis scripts via
    analyzeHeadless / analyzeHeadless.bat.
    """

    JSON_START_MARKER = "===JSON_START==="
    JSON_END_MARKER = "===JSON_END==="

    def __init__(
        self,
        ghidra_install: Optional[str] = None,
        workspace: Optional[str] = None,
        *,
        require_install: bool = True,
        max_memory: Optional[str] = None,
        close_programs_on_switch: Optional[bool] = None,
        max_open_programs: Optional[int] = None,
        ghidra_server_url: Optional[str] = None,
        ghidra_server_user: Optional[str] = None,
        ghidra_server_keystore: Optional[str] = None,
        commit_prefix: str = "ghidra-mcp",
    ):
        if ghidra_install is None or not str(ghidra_install).strip():
            prefer_env = parse_bool_option(
                os.environ.get("GHIDRA_MCP_PREFER_ENV_GHIDRA_INSTALL")
                or os.environ.get("CLAUDE_PLUGIN_OPTION_PREFER_ENV_GHIDRA_INSTALL"),
                default=True,
            )
            ghidra_install = (
                resolve_ghidra_install(
                    env_value=os.environ.get("GHIDRA_INSTALL"),
                    config_value=os.environ.get("CLAUDE_PLUGIN_OPTION_GHIDRA_INSTALL"),
                    prefer_env=prefer_env,
                )
                or os.path.expanduser(DEFAULT_GHIDRA_INSTALL)
            )
        self.ghidra_path = Path(ghidra_install).expanduser()

        workspace = workspace or os.environ.get(
            "GHIDRA_WORKSPACE",
            os.path.expanduser("~/.claude/ghidra-workspace"),
        )
        self.workspace = Path(workspace).expanduser()

        self.analyze_headless = self._resolve_analyze_headless(self.ghidra_path)
        self.script_dir = Path(__file__).resolve().parent.parent.parent / "ghidra_scripts"

        raw_mem = (
            max_memory
            if max_memory is not None
            else (
                os.environ.get("GHIDRA_MCP_JVM_MAX_HEAP")
                or os.environ.get("GHIDRA_HEADLESS_MAXMEM")
                or os.environ.get("CLAUDE_PLUGIN_OPTION_JVM_MAX_HEAP")
                or "4G"
            )
        )
        self.max_memory = normalize_jvm_max_heap(raw_mem, default="4G")

        raw_close = (
            close_programs_on_switch
            if close_programs_on_switch is not None
            else (
                os.environ.get("GHIDRA_MCP_CLOSE_PROGRAMS_ON_SWITCH")
                or os.environ.get("CLAUDE_PLUGIN_OPTION_CLOSE_PROGRAMS_ON_SWITCH")
            )
        )
        self.close_programs_on_switch = parse_bool_option(raw_close, default=True)

        raw_max_open = (
            max_open_programs
            if max_open_programs is not None
            else (
                os.environ.get("GHIDRA_MCP_MAX_OPEN_PROGRAMS")
                or os.environ.get("CLAUDE_PLUGIN_OPTION_MAX_OPEN_PROGRAMS")
            )
        )
        self.max_open_programs = parse_positive_int(
            raw_max_open, default=1, name="max_open_programs"
        )

        # Optional Ghidra Server shared repository configuration (ghidra://...)
        raw_srv_url = (
            ghidra_server_url
            if ghidra_server_url is not None
            else (
                os.environ.get("GHIDRA_SERVER_URL")
                or os.environ.get("GHIDRA_MCP_SERVER_URL")
                or os.environ.get("CLAUDE_PLUGIN_OPTION_GHIDRA_SERVER_URL")
            )
        )
        self.server_target: Optional[GhidraServerTarget] = parse_ghidra_server_url(
            raw_srv_url
        )
        self.ghidra_server_url: Optional[str] = (
            self.server_target.url if self.server_target is not None else None
        )

        raw_srv_user = (
            ghidra_server_user
            if ghidra_server_user is not None
            else (
                os.environ.get("GHIDRA_SERVER_USER")
                or os.environ.get("GHIDRA_MCP_SERVER_USER")
                or os.environ.get("CLAUDE_PLUGIN_OPTION_GHIDRA_SERVER_USER")
            )
        )
        self.ghidra_server_user: Optional[str] = sanitize_ghidra_user(raw_srv_user)

        raw_srv_ks = (
            ghidra_server_keystore
            if ghidra_server_keystore is not None
            else (
                os.environ.get("GHIDRA_SERVER_KEYSTORE")
                or os.environ.get("GHIDRA_MCP_SERVER_KEYSTORE")
                or os.environ.get("CLAUDE_PLUGIN_OPTION_GHIDRA_SERVER_KEYSTORE")
            )
        )
        self.ghidra_server_keystore: Optional[Path] = (
            Path(raw_srv_ks.strip()).expanduser()
            if isinstance(raw_srv_ks, str) and raw_srv_ks.strip()
            else None
        )
        self.commit_prefix: str = str(commit_prefix or "ghidra-mcp").strip() or "ghidra-mcp"

        # Open-program LRU registry & active subprocess tracking
        self._state_lock = threading.Lock()
        self._open_programs: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._active_procs: Dict[str, Set[Any]] = {}
        self._loop_semaphores: "WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = WeakKeyDictionary()
        self._loop_project_locks: "WeakKeyDictionary[asyncio.AbstractEventLoop, Dict[str, asyncio.Lock]]" = WeakKeyDictionary()

        self.projects_dir = self.workspace / "projects"
        self.temp_dir = self.workspace / "temp"
        self.cache_dir = self.workspace / "meta"
        self.projects_dir.mkdir(parents=True, exist_ok=True)
        self.temp_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        if require_install and not self.analyze_headless.exists():
            raise GhidraError(
                f"Ghidra analyzeHeadless not found at {self.analyze_headless}. "
                "Please set GHIDRA_INSTALL to your Ghidra installation directory."
            )

    @property
    def jvm_heap_arg(self) -> str:
        """Return the JVM -Xmx flag corresponding to max_memory (e.g. '-Xmx8g')."""
        return f"-Xmx{self.max_memory}"

    @property
    def is_shared_mode(self) -> bool:
        """True when backed by a Ghidra Server repository (`ghidra://...`)."""
        return self.server_target is not None

    def _format_commit_message(self, action: str) -> str:
        actor = f" ({self.ghidra_server_user})" if self.ghidra_server_user else ""
        return f"{self.commit_prefix}{actor}: {action}"

    def _build_headless_cmd(
        self,
        project_dir: Path,
        project_name: str,
        args: List[str],
        *,
        read_only: bool = True,
        commit_message: Optional[str] = None,
    ) -> List[str]:
        if self.server_target is not None:
            target_url = self.server_target.url_for_project(project_name)
            cmd = [str(self.analyze_headless), target_url] + list(args)
            if self.ghidra_server_user:
                cmd.extend(["-connect", self.ghidra_server_user])
            if self.ghidra_server_keystore is not None:
                cmd.extend(["-keystore", str(self.ghidra_server_keystore)])
            if not read_only:
                cmd.extend(
                    ["-commit", commit_message or self._format_commit_message("update")]
                )
            return cmd
        return [str(self.analyze_headless), str(project_dir), project_name] + list(args)

    def _get_async_semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        sem = self._loop_semaphores.get(loop)
        if sem is None:
            sem = asyncio.Semaphore(self.max_open_programs)
            self._loop_semaphores[loop] = sem
        return sem

    def _get_project_lock(self, project_name: str) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        locks = self._loop_project_locks.get(loop)
        if locks is None:
            locks = {}
            self._loop_project_locks[loop] = locks
        lock = locks.get(project_name)
        if lock is None:
            lock = asyncio.Lock()
            locks[project_name] = lock
        return lock

    @staticmethod
    def _terminate_process_tree(proc: Any) -> None:
        """Terminate a subprocess and any child JVM/decompiler processes."""
        if proc is None:
            return
        if getattr(proc, "returncode", None) is not None:
            return
        pid = getattr(proc, "pid", None)
        if pid is None:
            try:
                proc.kill()
            except Exception:
                pass
            return

        if platform.system() == "Windows":
            try:
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(pid)],
                    capture_output=True,
                    timeout=10,
                )
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        else:
            try:
                os.killpg(pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _cleanup_project_locks(self, project_name: str) -> None:
        """Remove stale local Ghidra project lock files when a program is closed and idle."""
        if self.is_shared_mode:
            return
        for suffix in (".lock", ".lock~"):
            lock_path = self.projects_dir / f"{project_name}{suffix}"
            if lock_path.exists():
                try:
                    lock_path.unlink()
                except OSError:
                    pass

    def get_open_programs(self) -> List[str]:
        """Return currently tracked open program_ids in LRU -> MRU order."""
        with self._state_lock:
            return list(self._open_programs.keys())

    def get_runtime_status(self) -> Dict[str, Any]:
        """Return JVM heap cap, program-switching config, shared mode, and open program state."""
        with self._state_lock:
            open_programs = list(self._open_programs.keys())
            active_processes = sum(len(procs) for procs in self._active_procs.values())
        return {
            "mode": "shared" if self.is_shared_mode else "local",
            "ghidra_server_url": self.ghidra_server_url,
            "ghidra_server_user": self.ghidra_server_user,
            "jvm_max_heap": self.max_memory,
            "jvm_heap_arg": self.jvm_heap_arg,
            "close_programs_on_switch": self.close_programs_on_switch,
            "max_open_programs": self.max_open_programs,
            "open_programs": open_programs,
            "open_program_count": len(open_programs),
            "active_processes": active_processes,
        }

    def _select_evictions_locked(self, program_id: str) -> List[str]:
        """Determine which open program_ids must be closed before activating program_id."""
        if program_id in self._open_programs:
            self._open_programs.move_to_end(program_id)
            self._open_programs[program_id]["last_used"] = time.monotonic()
            return []

        if len(self._open_programs) < self.max_open_programs:
            return []

        if not self.close_programs_on_switch:
            open_list = ", ".join(self._open_programs.keys())
            raise GhidraError(
                f"Maximum open programs limit ({self.max_open_programs}) reached "
                f"(currently open: [{open_list}]). Close an open program, enable "
                "close_programs_on_switch, or increase max_open_programs."
            )

        evict_count = len(self._open_programs) - self.max_open_programs + 1
        return list(self._open_programs.keys())[:evict_count]

    def _register_open_program_locked(self, program_id: str) -> None:
        now = time.monotonic()
        if program_id in self._open_programs:
            self._open_programs.move_to_end(program_id)
            self._open_programs[program_id]["last_used"] = now
            return
        project_name, program_name = parse_program_id(program_id)
        self._open_programs[program_id] = {
            "program_id": program_id,
            "project_name": project_name,
            "program_name": program_name,
            "opened_at": now,
            "last_used": now,
        }

    def close_program(self, program_id: str) -> Dict[str, Any]:
        """Close/release an open program slot and terminate any active subprocesses for it."""
        procs_to_kill: List[Any] = []
        project_name: Optional[str] = None
        should_clean_lock = False
        existed = False

        with self._state_lock:
            entry = self._open_programs.pop(program_id, None)
            if entry is not None:
                existed = True
                project_name = entry.get("project_name")
            procs = self._active_procs.pop(program_id, set())
            if procs:
                procs_to_kill = list(procs)
            if project_name is None and "/" in program_id:
                project_name = program_id.split("/", 1)[0]
            if project_name is not None:
                still_used = any(
                    e.get("project_name") == project_name
                    for e in self._open_programs.values()
                )
                should_clean_lock = not still_used

        terminated = 0
        for proc in procs_to_kill:
            self._terminate_process_tree(proc)
            terminated += 1

        if should_clean_lock and project_name:
            self._cleanup_project_locks(project_name)

        return {
            "program_id": program_id,
            "closed": existed or terminated > 0,
            "terminated_processes": terminated,
            "open_programs": self.get_open_programs(),
        }

    async def close_program_async(self, program_id: str) -> Dict[str, Any]:
        """Async variant of close_program that awaits terminated asyncio subprocesses."""
        procs_to_kill: List[Any] = []
        project_name: Optional[str] = None
        should_clean_lock = False
        existed = False

        with self._state_lock:
            entry = self._open_programs.pop(program_id, None)
            if entry is not None:
                existed = True
                project_name = entry.get("project_name")
            procs = self._active_procs.pop(program_id, set())
            if procs:
                procs_to_kill = list(procs)
            if project_name is None and "/" in program_id:
                project_name = program_id.split("/", 1)[0]
            if project_name is not None:
                still_used = any(
                    e.get("project_name") == project_name
                    for e in self._open_programs.values()
                )
                should_clean_lock = not still_used

        terminated = 0
        for proc in procs_to_kill:
            self._terminate_process_tree(proc)
            if hasattr(proc, "wait") and asyncio.iscoroutinefunction(proc.wait):
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5.0)
                except Exception:
                    pass
            terminated += 1

        if should_clean_lock and project_name:
            self._cleanup_project_locks(project_name)

        return {
            "program_id": program_id,
            "closed": existed or terminated > 0,
            "terminated_processes": terminated,
            "open_programs": self.get_open_programs(),
        }

    def close_all_programs(self) -> List[Dict[str, Any]]:
        """Close all open programs and terminate any active subprocesses."""
        with self._state_lock:
            pids = list(set(self._open_programs.keys()) | set(self._active_procs.keys()))
        return [self.close_program(pid) for pid in pids]

    async def close_all_programs_async(self) -> List[Dict[str, Any]]:
        """Async variant of close_all_programs for clean server shutdown."""
        with self._state_lock:
            pids = list(set(self._open_programs.keys()) | set(self._active_procs.keys()))
        results = []
        for pid in pids:
            results.append(await self.close_program_async(pid))
        return results

    def activate_program(self, program_id: str) -> List[str]:
        """
        Mark program_id as active, closing/evicting LRU programs if switching
        exceeds max_open_programs (when close_programs_on_switch is enabled).
        Returns the list of evicted program_ids.
        """
        with self._state_lock:
            to_evict = self._select_evictions_locked(program_id)

        evicted: List[str] = []
        for old_pid in to_evict:
            self.close_program(old_pid)
            evicted.append(old_pid)

        with self._state_lock:
            self._register_open_program_locked(program_id)
        return evicted

    async def activate_program_async(self, program_id: str) -> List[str]:
        """Async variant of activate_program."""
        with self._state_lock:
            to_evict = self._select_evictions_locked(program_id)

        evicted: List[str] = []
        for old_pid in to_evict:
            await self.close_program_async(old_pid)
            evicted.append(old_pid)

        with self._state_lock:
            self._register_open_program_locked(program_id)
        return evicted

    @staticmethod
    def _resolve_analyze_headless(ghidra_path: Path) -> Path:
        support = ghidra_path / "support"
        if platform.system() == "Windows":
            bat = support / "analyzeHeadless.bat"
            if bat.exists():
                return bat
        unix = support / "analyzeHeadless"
        if unix.exists():
            return unix
        return support / ("analyzeHeadless.bat" if platform.system() == "Windows" else "analyzeHeadless")

    def _ensure_installed(self) -> None:
        if not self.analyze_headless.exists():
            raise GhidraError(
                f"Ghidra analyzeHeadless not found at {self.analyze_headless}. "
                "Set GHIDRA_INSTALL to your Ghidra installation directory."
            )

    def _parse_json_output(self, stdout: str) -> Dict[str, Any]:
        start_idx = stdout.find(self.JSON_START_MARKER)
        end_idx = stdout.find(self.JSON_END_MARKER)

        if start_idx == -1 or end_idx == -1:
            json_match = re.search(r"\{[^{}]*\}", stdout, re.DOTALL)
            if json_match:
                try:
                    return json.loads(json_match.group())
                except json.JSONDecodeError:
                    pass
            raise GhidraScriptError(
                "Could not find JSON output markers in script output. "
                f"Stdout: {stdout[:500]}..."
            )

        json_str = stdout[start_idx + len(self.JSON_START_MARKER) : end_idx].strip()
        try:
            return json.loads(json_str)
        except json.JSONDecodeError as exc:
            raise GhidraScriptError(
                f"Failed to parse JSON output: {exc}\nJSON: {json_str[:500]}"
            )

    def _metadata_file(self, project_name: str, program_name: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{project_name}__{program_name}")
        return self.cache_dir / f"{safe}.json"

    def _save_program_metadata(
        self, project_name: str, program_name: str, data: Dict[str, Any]
    ) -> None:
        try:
            record = {
                "program_id": make_program_id(project_name, program_name),
                "project_name": project_name,
                "program_name": program_name,
                "language": data.get("language"),
                "compiler": data.get("compiler"),
                "executable_format": data.get("executable_format"),
                "executable_path": data.get("executable_path"),
                "image_base": data.get("image_base"),
                "function_count": data.get("function_count"),
                "md5": data.get("md5"),
                "memory_blocks": data.get("memory_blocks", []),
                "shared": self.is_shared_mode,
                "ghidra_server_url": (
                    self.server_target.url_for_project(project_name)
                    if self.server_target is not None
                    else None
                ),
            }
            self._metadata_file(project_name, program_name).write_text(
                json.dumps(record, separators=(",", ":")), encoding="utf-8"
            )
        except Exception:
            pass

    def list_cached_projects(self) -> List[Dict[str, Any]]:
        """List analyzed programs known in the local workspace."""
        items: List[Dict[str, Any]] = []
        seen: set[str] = set()

        if self.cache_dir.exists():
            for meta_file in sorted(self.cache_dir.glob("*.json")):
                try:
                    rec = json.loads(meta_file.read_text(encoding="utf-8"))
                    pid = rec.get("program_id")
                    if pid and pid not in seen:
                        seen.add(pid)
                        items.append(rec)
                except Exception:
                    continue

        if self.projects_dir.exists():
            for gpr in sorted(self.projects_dir.glob("*.gpr")):
                proj = gpr.stem
                if not any(i.get("project_name") == proj for i in items):
                    items.append(
                        {
                            "project_name": proj,
                            "program_name": None,
                            "program_id": None,
                            "gpr_path": str(gpr),
                        }
                    )
        return items

    def _build_env(self, env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        run_env = os.environ.copy()
        run_env["GHIDRA_HEADLESS_MAXMEM"] = self.max_memory
        run_env["GHIDRA_MAXMEM"] = self.max_memory
        if env:
            run_env.update(env)
        return run_env

    def _track_proc(self, program_id: Optional[str], proc: Any) -> None:
        if not program_id:
            return
        with self._state_lock:
            self._active_procs.setdefault(program_id, set()).add(proc)

    def _untrack_proc(self, program_id: Optional[str], proc: Any) -> None:
        if not program_id:
            return
        with self._state_lock:
            procs = self._active_procs.get(program_id)
            if procs is not None:
                procs.discard(proc)
                if not procs:
                    self._active_procs.pop(program_id, None)

    def _run_headless(
        self,
        project_dir: Path,
        project_name: str,
        args: List[str],
        timeout: int = 300,
        env: Optional[Dict[str, str]] = None,
        program_id: Optional[str] = None,
        read_only: bool = True,
        commit_message: Optional[str] = None,
    ) -> subprocess.CompletedProcess:
        self._ensure_installed()
        cmd = self._build_headless_cmd(
            project_dir,
            project_name,
            args,
            read_only=read_only,
            commit_message=commit_message,
        )
        popen_kwargs: Dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "env": self._build_env(env),
        }
        if platform.system() != "Windows":
            popen_kwargs["start_new_session"] = True
        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
        except Exception as exc:
            raise GhidraError(f"Failed to execute analyzeHeadless: {exc}")

        self._track_proc(program_id, proc)
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            return subprocess.CompletedProcess(
                cmd, proc.returncode, stdout=stdout, stderr=stderr
            )
        except subprocess.TimeoutExpired:
            self._terminate_process_tree(proc)
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
            raise GhidraTimeoutError(f"Operation timed out after {timeout} seconds")
        except Exception as exc:
            self._terminate_process_tree(proc)
            raise GhidraError(f"Failed to execute analyzeHeadless: {exc}")
        finally:
            self._untrack_proc(program_id, proc)

    async def _run_headless_async(
        self,
        project_dir: Path,
        project_name: str,
        args: List[str],
        timeout: int = 300,
        env: Optional[Dict[str, str]] = None,
        program_id: Optional[str] = None,
        read_only: bool = True,
        commit_message: Optional[str] = None,
    ) -> Tuple[int, str, str]:
        self._ensure_installed()
        cmd = self._build_headless_cmd(
            project_dir,
            project_name,
            args,
            read_only=read_only,
            commit_message=commit_message,
        )
        exec_kwargs: Dict[str, Any] = {
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "env": self._build_env(env),
        }
        if platform.system() != "Windows":
            exec_kwargs["start_new_session"] = True

        async def _exec() -> Tuple[int, str, str]:
            proc = await asyncio.create_subprocess_exec(*cmd, **exec_kwargs)
            self._track_proc(program_id, proc)
            try:
                stdout_b, stderr_b = await asyncio.wait_for(
                    proc.communicate(), timeout=timeout
                )
            except asyncio.TimeoutError:
                self._terminate_process_tree(proc)
                await proc.wait()
                raise GhidraTimeoutError(f"Operation timed out after {timeout} seconds")
            except asyncio.CancelledError:
                self._terminate_process_tree(proc)
                await proc.wait()
                raise
            finally:
                self._untrack_proc(program_id, proc)
            return (
                proc.returncode if proc.returncode is not None else -1,
                stdout_b.decode("utf-8", errors="replace"),
                stderr_b.decode("utf-8", errors="replace"),
            )

        sem = self._get_async_semaphore()
        # Shared Ghidra Server supports concurrent -readOnly readers without local .gpr locks;
        # serialize writes (and all local .gpr operations) per project_name.
        if self.is_shared_mode and read_only:
            async with sem:
                return await _exec()

        proj_lock = self._get_project_lock(project_name)
        async with sem, proj_lock:
            return await _exec()

    def _get_binary_hash(self, binary_path: Path) -> str:
        sha256 = hashlib.sha256()
        with open(binary_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()[:16]

    def is_binary_cached(
        self, binary_path: str, project_name: Optional[str] = None
    ) -> bool:
        binary = Path(binary_path).expanduser().resolve()
        if not binary.exists():
            return False
        if project_name is None:
            project_name = f"claude_{self._get_binary_hash(binary)}"
        if self.is_shared_mode:
            return self._metadata_file(project_name, binary.name).exists()
        return (self.projects_dir / f"{project_name}.gpr").exists()

    # ------------------------------------------------------------------
    # Synchronous API (preserved for backwards compatibility)
    # ------------------------------------------------------------------

    def analyze_binary(
        self,
        binary_path: str,
        project_name: Optional[str] = None,
        timeout: int = 600,
        force: bool = False,
        analysis_mode: str = "default",
    ) -> Dict[str, Any]:
        binary = Path(binary_path).expanduser().resolve()
        if not binary.exists():
            return {"status": "error", "error": f"Binary not found: {binary_path}"}

        if project_name is None:
            project_name = f"claude_{self._get_binary_hash(binary)}"

        project_dir = self.projects_dir
        program_name = binary.name
        program_id = make_program_id(project_name, program_name)
        gpr_file = project_dir / f"{project_name}.gpr"
        is_cached = (
            self._metadata_file(project_name, program_name).exists()
            if self.is_shared_mode
            else gpr_file.exists()
        )
        shared_url = (
            self.server_target.url_for_project(project_name)
            if self.server_target is not None
            else None
        )

        self.activate_program(program_id)

        if is_cached and not force:
            try:
                data = self.execute_script(
                    project_name, program_name, "analyze_binary.py", read_only=True
                )
                if data.get("status") == "success":
                    data["project_name"] = project_name
                    data["project_dir"] = str(project_dir)
                    data["program_id"] = program_id
                    data["cached"] = True
                    data["shared"] = self.is_shared_mode
                    if shared_url:
                        data["ghidra_server_url"] = shared_url
                    self._save_program_metadata(project_name, program_name, data)
                    return data
            except (GhidraError, Exception):
                pass

        args = ["-import", str(binary), "-scriptPath", str(self.script_dir)]
        if analysis_mode == "minimal":
            args.extend(["-preScript", "set_analysis_options.py", "minimal"])
            args.extend(["-analysisTimeoutPerFile", "300"])
            args.extend(["-max-cpu", "4"])
        args.extend(["-postScript", "analyze_binary.py"])
        if force or (not self.is_shared_mode and gpr_file.exists()):
            args.append("-overwrite")

        result = self._run_headless(
            project_dir,
            project_name,
            args,
            timeout=timeout,
            program_id=program_id,
            read_only=False,
            commit_message=self._format_commit_message(f"import {program_name}"),
        )
        if result.returncode != 0 and "ERROR" in result.stderr:
            return {
                "status": "error",
                "error": f"Import failed: {result.stderr[:500]}",
                "stdout": result.stdout[:500],
            }

        try:
            data = self._parse_json_output(result.stdout)
            data["project_name"] = project_name
            data["project_dir"] = str(project_dir)
            data["program_id"] = make_program_id(project_name, program_name)
            data["shared"] = self.is_shared_mode
            if shared_url:
                data["ghidra_server_url"] = shared_url
            if data.get("status") == "success":
                self._save_program_metadata(project_name, program_name, data)
            return data
        except GhidraScriptError as exc:
            return {
                "status": "error",
                "error": str(exc),
                "stdout": result.stdout[:1000],
                "stderr": result.stderr[:1000],
            }

    def execute_script(
        self,
        project_name: str,
        program_name: str,
        script_name: str,
        script_args: Optional[List[str]] = None,
        timeout: int = 300,
        read_only: bool = True,
    ) -> Dict[str, Any]:
        program_id = make_program_id(project_name, program_name)
        self.activate_program(program_id)
        args = self._build_script_args(program_name, script_name, script_args, read_only)
        commit_msg = (
            None
            if read_only
            else self._format_commit_message(f"{script_name} on {program_name}")
        )
        result = self._run_headless(
            self.projects_dir,
            project_name,
            args,
            timeout=timeout,
            program_id=program_id,
            read_only=read_only,
            commit_message=commit_msg,
        )
        return self._handle_script_result(result.returncode, result.stdout, result.stderr)

    def _build_script_args(
        self,
        program_name: str,
        script_name: str,
        script_args: Optional[List[str]],
        read_only: bool,
    ) -> List[str]:
        args = [
            "-process",
            program_name,
            "-scriptPath",
            str(self.script_dir),
            "-postScript",
            script_name,
        ]
        if script_args:
            args.extend(script_args)
        args.append("-noanalysis")
        if read_only:
            args.append("-readOnly")
        return args

    def _handle_script_result(
        self, returncode: int, stdout: str, stderr: str
    ) -> Dict[str, Any]:
        if returncode != 0 and "ERROR" in stderr:
            return {"status": "error", "error": f"Script execution failed: {stderr[:500]}"}
        try:
            return self._parse_json_output(stdout)
        except GhidraScriptError as exc:
            return {
                "status": "error",
                "error": str(exc),
                "stdout": stdout[:1000],
                "stderr": stderr[:1000],
            }

    # ------------------------------------------------------------------
    # Async API (non-blocking, cancellable, progress-reporting)
    # ------------------------------------------------------------------

    async def analyze_binary_async(
        self,
        binary_path: str,
        project_name: Optional[str] = None,
        timeout: int = 600,
        force: bool = False,
        analysis_mode: str = "default",
        on_progress: Optional[ProgressCallback] = None,
    ) -> Dict[str, Any]:
        binary = Path(binary_path).expanduser().resolve()
        if not binary.exists():
            return {"status": "error", "error": f"Binary not found: {binary_path}"}

        if on_progress:
            await on_progress(0.1, 1.0, f"Hashing {binary.name}")

        if project_name is None:
            project_name = f"claude_{self._get_binary_hash(binary)}"

        project_dir = self.projects_dir
        program_name = binary.name
        program_id = make_program_id(project_name, program_name)
        gpr_file = project_dir / f"{project_name}.gpr"
        is_cached = (
            self._metadata_file(project_name, program_name).exists()
            if self.is_shared_mode
            else gpr_file.exists()
        )
        shared_url = (
            self.server_target.url_for_project(project_name)
            if self.server_target is not None
            else None
        )

        await self.activate_program_async(program_id)

        if is_cached and not force:
            if on_progress:
                await on_progress(0.5, 1.0, f"Loading cached project {project_name}")
            try:
                data = await self.execute_script_async(
                    project_name, program_name, "analyze_binary.py", read_only=True
                )
                if data.get("status") == "success":
                    data["project_name"] = project_name
                    data["project_dir"] = str(project_dir)
                    data["program_id"] = program_id
                    data["cached"] = True
                    data["shared"] = self.is_shared_mode
                    if shared_url:
                        data["ghidra_server_url"] = shared_url
                    self._save_program_metadata(project_name, program_name, data)
                    if on_progress:
                        await on_progress(1.0, 1.0, "Loaded cached program metadata")
                    return data
            except (GhidraError, Exception):
                pass

        if on_progress:
            await on_progress(
                0.25, 1.0, f"Running Ghidra headless ({analysis_mode}) on {binary.name}"
            )

        args = ["-import", str(binary), "-scriptPath", str(self.script_dir)]
        if analysis_mode == "minimal":
            args.extend(["-preScript", "set_analysis_options.py", "minimal"])
            args.extend(["-analysisTimeoutPerFile", "300"])
            args.extend(["-max-cpu", "4"])
        args.extend(["-postScript", "analyze_binary.py"])
        if force or (not self.is_shared_mode and gpr_file.exists()):
            args.append("-overwrite")

        rc, stdout, stderr = await self._run_headless_async(
            project_dir,
            project_name,
            args,
            timeout=timeout,
            program_id=program_id,
            read_only=False,
            commit_message=self._format_commit_message(f"import {program_name}"),
        )
        if rc != 0 and "ERROR" in stderr:
            return {
                "status": "error",
                "error": f"Import failed: {stderr[:500]}",
                "stdout": stdout[:500],
            }

        try:
            data = self._parse_json_output(stdout)
            data["project_name"] = project_name
            data["project_dir"] = str(project_dir)
            data["program_id"] = make_program_id(project_name, program_name)
            data["cached"] = False
            data["shared"] = self.is_shared_mode
            if shared_url:
                data["ghidra_server_url"] = shared_url
            if data.get("status") == "success":
                self._save_program_metadata(project_name, program_name, data)
            if on_progress:
                await on_progress(1.0, 1.0, f"Analysis complete ({data.get('function_count', 0)} functions)")
            return data
        except GhidraScriptError as exc:
            return {
                "status": "error",
                "error": str(exc),
                "stdout": stdout[:1000],
                "stderr": stderr[:1000],
            }

    async def execute_script_async(
        self,
        project_name: str,
        program_name: str,
        script_name: str,
        script_args: Optional[List[str]] = None,
        timeout: int = 300,
        read_only: bool = True,
    ) -> Dict[str, Any]:
        program_id = make_program_id(project_name, program_name)
        await self.activate_program_async(program_id)
        args = self._build_script_args(program_name, script_name, script_args, read_only)
        commit_msg = (
            None
            if read_only
            else self._format_commit_message(f"{script_name} on {program_name}")
        )
        rc, stdout, stderr = await self._run_headless_async(
            self.projects_dir,
            project_name,
            args,
            timeout=timeout,
            program_id=program_id,
            read_only=read_only,
            commit_message=commit_msg,
        )
        return self._handle_script_result(rc, stdout, stderr)

    # ------------------------------------------------------------------
    # High-level operations (sync + async pairs)
    # ------------------------------------------------------------------

    def list_functions(
        self,
        project_name: str,
        program_name: str,
        filter_pattern: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Dict[str, Any]:
        args = []
        if filter_pattern:
            args.append(filter_pattern)
        args.append(f"limit:{limit}")
        args.append(f"offset:{offset}")
        return self.execute_script(project_name, program_name, "list_functions.py", args)

    async def list_functions_async(
        self,
        project_name: str,
        program_name: str,
        filter_pattern: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        args = []
        if filter_pattern:
            args.append(filter_pattern)
        args.append(f"limit:{limit}")
        args.append(f"offset:{offset}")
        return await self.execute_script_async(
            project_name, program_name, "list_functions.py", args
        )

    def decompile_function(
        self, project_name: str, program_name: str, function: str
    ) -> Dict[str, Any]:
        return self.execute_script(
            project_name, program_name, "decompile_function.py", [function], timeout=120
        )

    async def decompile_function_async(
        self, project_name: str, program_name: str, function: str
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name, program_name, "decompile_function.py", [function], timeout=120
        )

    def search_strings(
        self,
        project_name: str,
        program_name: str,
        min_length: int = 4,
        pattern: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = [str(min_length)]
        if pattern:
            args.append(pattern)
        return self.execute_script(project_name, program_name, "search_strings.py", args)

    async def search_strings_async(
        self,
        project_name: str,
        program_name: str,
        min_length: int = 4,
        pattern: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = [str(min_length)]
        if pattern:
            args.append(pattern)
        return await self.execute_script_async(
            project_name, program_name, "search_strings.py", args
        )

    def get_xrefs(
        self,
        project_name: str,
        program_name: str,
        address: str,
        direction: str = "both",
    ) -> Dict[str, Any]:
        return self.execute_script(
            project_name, program_name, "get_xrefs.py", [address, direction]
        )

    async def get_xrefs_async(
        self,
        project_name: str,
        program_name: str,
        address: str,
        direction: str = "both",
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name, program_name, "get_xrefs.py", [address, direction]
        )

    def get_symbols(
        self, project_name: str, program_name: str, symbol_type: str = "all"
    ) -> Dict[str, Any]:
        return self.execute_script(
            project_name, program_name, "get_symbols.py", [symbol_type]
        )

    async def get_symbols_async(
        self, project_name: str, program_name: str, symbol_type: str = "all"
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name, program_name, "get_symbols.py", [symbol_type]
        )

    def get_disassembly(
        self,
        project_name: str,
        program_name: str,
        identifier: str,
        end_address: Optional[str] = None,
        max_instructions: int = 500,
    ) -> Dict[str, Any]:
        args = [identifier, end_address or "", str(max_instructions)]
        return self.execute_script(
            project_name, program_name, "get_disassembly.py", args
        )

    async def get_disassembly_async(
        self,
        project_name: str,
        program_name: str,
        identifier: str,
        end_address: Optional[str] = None,
        max_instructions: int = 80,
    ) -> Dict[str, Any]:
        args = [identifier, end_address or "", str(max_instructions)]
        return await self.execute_script_async(
            project_name, program_name, "get_disassembly.py", args
        )

    def get_memory_map(self, project_name: str, program_name: str) -> Dict[str, Any]:
        return self.execute_script(project_name, program_name, "get_memory_map.py")

    async def get_memory_map_async(
        self, project_name: str, program_name: str
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name, program_name, "get_memory_map.py"
        )

    def search_bytes(
        self,
        project_name: str,
        program_name: str,
        pattern: str,
        max_results: int = 100,
        start_address: Optional[str] = None,
        end_address: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = [pattern, str(max_results)]
        if start_address:
            args.append(start_address)
        if end_address:
            args.append(end_address)
        return self.execute_script(project_name, program_name, "search_bytes.py", args)

    async def search_bytes_async(
        self,
        project_name: str,
        program_name: str,
        pattern: str,
        max_results: int = 50,
        start_address: Optional[str] = None,
        end_address: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = [pattern, str(max_results)]
        if start_address:
            args.append(start_address)
        if end_address:
            args.append(end_address)
        return await self.execute_script_async(
            project_name, program_name, "search_bytes.py", args
        )

    def rename_symbol(
        self, project_name: str, program_name: str, identifier: str, new_name: str
    ) -> Dict[str, Any]:
        return self.execute_script(
            project_name,
            program_name,
            "rename_symbol.py",
            [identifier, new_name],
            read_only=False,
        )

    async def rename_symbol_async(
        self, project_name: str, program_name: str, identifier: str, new_name: str
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name,
            program_name,
            "rename_symbol.py",
            [identifier, new_name],
            read_only=False,
        )

    def add_comment(
        self,
        project_name: str,
        program_name: str,
        address: str,
        comment: str,
        comment_type: str = "eol",
    ) -> Dict[str, Any]:
        return self.execute_script(
            project_name,
            program_name,
            "add_comment.py",
            [address, comment, comment_type],
            read_only=False,
        )

    async def add_comment_async(
        self,
        project_name: str,
        program_name: str,
        address: str,
        comment: str,
        comment_type: str = "eol",
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name,
            program_name,
            "add_comment.py",
            [address, comment, comment_type],
            read_only=False,
        )

    def get_basic_blocks(
        self, project_name: str, program_name: str, function: str
    ) -> Dict[str, Any]:
        return self.execute_script(
            project_name, program_name, "get_basic_blocks.py", [function]
        )

    async def get_basic_blocks_async(
        self, project_name: str, program_name: str, function: str
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name, program_name, "get_basic_blocks.py", [function]
        )

    def get_data_at_address(
        self,
        project_name: str,
        program_name: str,
        address: str,
        length_or_type: str = "32",
        format_type: str = "hex",
    ) -> Dict[str, Any]:
        return self.execute_script(
            project_name,
            program_name,
            "get_data_at_address.py",
            [address, length_or_type, format_type],
        )

    async def get_data_at_address_async(
        self,
        project_name: str,
        program_name: str,
        address: str,
        length_or_type: str = "32",
        format_type: str = "hex",
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name,
            program_name,
            "get_data_at_address.py",
            [address, length_or_type, format_type],
        )

    def list_classes(
        self,
        project_name: str,
        program_name: str,
        filter_pattern: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = [filter_pattern] if filter_pattern else []
        return self.execute_script(project_name, program_name, "list_classes.py", args)

    async def list_classes_async(
        self,
        project_name: str,
        program_name: str,
        filter_pattern: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = [filter_pattern] if filter_pattern else []
        return await self.execute_script_async(
            project_name, program_name, "list_classes.py", args
        )

    def set_function_signature(
        self, project_name: str, program_name: str, function: str, signature: str
    ) -> Dict[str, Any]:
        return self.execute_script(
            project_name,
            program_name,
            "set_function_signature.py",
            [function, signature],
            read_only=False,
        )

    async def set_function_signature_async(
        self, project_name: str, program_name: str, function: str, signature: str
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name,
            program_name,
            "set_function_signature.py",
            [function, signature],
            read_only=False,
        )

    def get_call_graph(
        self, project_name: str, program_name: str, function: str, depth: int = 2
    ) -> Dict[str, Any]:
        args = [function]
        if depth > 1:
            args.extend(["recursive", str(depth)])
        return self.execute_script(project_name, program_name, "get_call_graph.py", args)

    async def get_call_graph_async(
        self, project_name: str, program_name: str, function: str, depth: int = 2
    ) -> Dict[str, Any]:
        args = [function]
        if depth > 1:
            args.extend(["recursive", str(depth)])
        return await self.execute_script_async(
            project_name, program_name, "get_call_graph.py", args
        )

    def emulate_function(
        self,
        project_name: str,
        program_name: str,
        function: str,
        registers: Optional[Any] = None,
        memory: Optional[Any] = None,
        max_steps: int = 1000,
    ) -> Dict[str, Any]:
        reg_str = json.dumps(registers) if registers else "{}"
        mem_str = json.dumps(memory) if memory else "{}"
        return self.execute_script(
            project_name,
            program_name,
            "emulate_function.py",
            [function, reg_str, mem_str, str(max_steps)],
        )

    async def emulate_function_async(
        self,
        project_name: str,
        program_name: str,
        function: str,
        registers: Optional[Any] = None,
        memory: Optional[Any] = None,
        max_steps: int = 1000,
    ) -> Dict[str, Any]:
        reg_str = json.dumps(registers) if registers else "{}"
        mem_str = json.dumps(memory) if memory else "{}"
        return await self.execute_script_async(
            project_name,
            program_name,
            "emulate_function.py",
            [function, reg_str, mem_str, str(max_steps)],
        )

    def patch_bytes(
        self, project_name: str, program_name: str, address: str, hex_bytes: str
    ) -> Dict[str, Any]:
        return self.execute_script(
            project_name,
            program_name,
            "patch_bytes.py",
            [address, hex_bytes],
            read_only=False,
        )

    async def patch_bytes_async(
        self, project_name: str, program_name: str, address: str, hex_bytes: str
    ) -> Dict[str, Any]:
        return await self.execute_script_async(
            project_name,
            program_name,
            "patch_bytes.py",
            [address, hex_bytes],
            read_only=False,
        )
