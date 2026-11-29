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
import hashlib
import json
import os
import platform
import re
import subprocess
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple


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
    ):
        ghidra_install = ghidra_install or os.environ.get(
            "GHIDRA_INSTALL",
            os.path.expanduser("~/work/reverse/ghidra_12.0.2_PUBLIC"),
        )
        self.ghidra_path = Path(ghidra_install).expanduser()

        workspace = workspace or os.environ.get(
            "GHIDRA_WORKSPACE",
            os.path.expanduser("~/.claude/ghidra-workspace"),
        )
        self.workspace = Path(workspace).expanduser()

        self.analyze_headless = self._resolve_analyze_headless(self.ghidra_path)
        self.script_dir = Path(__file__).resolve().parent.parent.parent / "ghidra_scripts"
        self.max_memory = os.environ.get("GHIDRA_HEADLESS_MAXMEM", "4G")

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
        if env:
            run_env.update(env)
        return run_env

    def _run_headless(
        self,
        project_dir: Path,
        project_name: str,
        args: List[str],
        timeout: int = 300,
        env: Optional[Dict[str, str]] = None,
    ) -> subprocess.CompletedProcess:
        self._ensure_installed()
        cmd = [str(self.analyze_headless), str(project_dir), project_name] + args
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=self._build_env(env),
            )
        except subprocess.TimeoutExpired:
            raise GhidraTimeoutError(f"Operation timed out after {timeout} seconds")
        except Exception as exc:
            raise GhidraError(f"Failed to execute analyzeHeadless: {exc}")

    async def _run_headless_async(
        self,
        project_dir: Path,
        project_name: str,
        args: List[str],
        timeout: int = 300,
        env: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, str, str]:
        self._ensure_installed()
        cmd = [str(self.analyze_headless), str(project_dir), project_name] + args
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self._build_env(env),
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise GhidraTimeoutError(f"Operation timed out after {timeout} seconds")
        except asyncio.CancelledError:
            proc.kill()
            await proc.wait()
            raise
        return (
            proc.returncode if proc.returncode is not None else -1,
            stdout_b.decode("utf-8", errors="replace"),
            stderr_b.decode("utf-8", errors="replace"),
        )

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
        gpr_file = project_dir / f"{project_name}.gpr"

        if gpr_file.exists() and not force:
            try:
                data = self.execute_script(project_name, program_name, "analyze_binary.py")
                if data.get("status") == "success":
                    data["project_name"] = project_name
                    data["project_dir"] = str(project_dir)
                    data["program_id"] = make_program_id(project_name, program_name)
                    data["cached"] = True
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
        if gpr_file.exists():
            args.append("-overwrite")

        result = self._run_headless(project_dir, project_name, args, timeout=timeout)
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
        args = self._build_script_args(program_name, script_name, script_args, read_only)
        result = self._run_headless(self.projects_dir, project_name, args, timeout=timeout)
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
        gpr_file = project_dir / f"{project_name}.gpr"

        if gpr_file.exists() and not force:
            if on_progress:
                await on_progress(0.5, 1.0, f"Loading cached project {project_name}")
            try:
                data = await self.execute_script_async(
                    project_name, program_name, "analyze_binary.py"
                )
                if data.get("status") == "success":
                    data["project_name"] = project_name
                    data["project_dir"] = str(project_dir)
                    data["program_id"] = make_program_id(project_name, program_name)
                    data["cached"] = True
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
        if gpr_file.exists():
            args.append("-overwrite")

        rc, stdout, stderr = await self._run_headless_async(
            project_dir, project_name, args, timeout=timeout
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
        args = self._build_script_args(program_name, script_name, script_args, read_only)
        rc, stdout, stderr = await self._run_headless_async(
            self.projects_dir, project_name, args, timeout=timeout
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
