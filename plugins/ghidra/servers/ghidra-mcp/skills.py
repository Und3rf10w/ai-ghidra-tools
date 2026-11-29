"""
MCP Skills Extension (io.modelcontextprotocol/skills, Beta / SEP-2640).

Implements:
- Skill discovery from plugins/ghidra/skills/<skill-name>/SKILL.md
- Deterministic YAML frontmatter parsing (zero external YAML dependency required)
- Exact sha256:{64-hex} digests and byte sizes over raw UTF-8 file bytes
- Enforce <= 512 files and <= 16 MiB per skill (per SEP-2640)
- skills/list (paginated + ttlMs/cacheScope)
- skills/get (by SKILL.md URI + ttlMs/cacheScope)
- resources/directory/read (directory URI without trailing slash, inode/directory
  for child dirs, paginated + ttlMs/cacheScope)
- resources/read support for skill:// URIs (text/markdown for SKILL.md, MIME detection)
"""

from __future__ import annotations

import hashlib
import mimetypes
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config import ServerConfig
from protocol import (
    INVALID_PARAMS,
    MCPProtocolError,
    RequestContext,
    complete_result,
    paginate_items,
)


MAX_FILES_PER_SKILL = 512
MAX_BYTES_PER_SKILL = 16 * 1024 * 1024


def parse_yaml_frontmatter(raw_bytes: bytes) -> Dict[str, Any]:
    """
    Parse YAML frontmatter from a SKILL.md file.
    Uses PyYAML if installed, otherwise falls back to a clean scalar/list parser
    matching standard SKILL.md frontmatter conventions.
    """
    text = raw_bytes.decode("utf-8")
    if not text.startswith("---"):
        return {}
    lines = text.splitlines()
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}

    fm_text = "\n".join(lines[1:end_idx])
    try:
        import yaml  # type: ignore[import-not-found]

        loaded = yaml.safe_load(fm_text)
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        pass

    result: Dict[str, Any] = {}
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            if not inner:
                result[key] = []
            else:
                result[key] = [
                    item.strip().strip('"').strip("'")
                    for item in inner.split(",")
                    if item.strip()
                ]
        elif (val.startswith('"') and val.endswith('"')) or (
            val.startswith("'") and val.endswith("'")
        ):
            result[key] = val[1:-1]
        elif val.lower() in ("true", "false"):
            result[key] = val.lower() == "true"
        elif re.fullmatch(r"-?\d+", val):
            result[key] = int(val)
        else:
            result[key] = val
    return result


def _guess_mime(path: Path) -> str:
    if path.suffix.lower() == ".md":
        return "text/markdown"
    if path.suffix.lower() == ".py":
        return "text/x-python"
    if path.suffix.lower() == ".json":
        return "application/json"
    guessed, _ = mimetypes.guess_type(path.name)
    return guessed or "text/plain"


@dataclass
class SkillEntry:
    skill_name: str
    root_dir: Path
    uri: str
    frontmatter: Dict[str, Any]
    resources: List[Dict[str, Any]]
    file_map: Dict[str, Path]  # uri -> filesystem path
    dir_map: Dict[str, List[Dict[str, Any]]]  # dir_uri (no trailing slash) -> child Resource[]

    def to_mcp_skill(self) -> Dict[str, Any]:
        return {
            "uri": self.uri,
            "frontmatter": self.frontmatter,
            "resources": self.resources,
        }


class SkillRegistry:
    """Indexes skills from disk and serves SEP-2640 Skills over MCP methods."""

    def __init__(self, config: ServerConfig):
        self.config = config
        self._skills_by_uri: Dict[str, SkillEntry] = {}
        self._files_by_uri: Dict[str, Tuple[Path, str]] = {}
        self._dirs_by_uri: Dict[str, List[Dict[str, Any]]] = {}
        self.reload()

    def reload(self) -> None:
        self._skills_by_uri.clear()
        self._files_by_uri.clear()
        self._dirs_by_uri.clear()

        skills_dir = self.config.skills_dir
        if not skills_dir.exists() or not skills_dir.is_dir():
            return

        for child in sorted(skills_dir.iterdir()):
            if not child.is_dir():
                continue
            skill_md = child / "SKILL.md"
            if not skill_md.is_file():
                continue
            entry = self._load_skill(child, skill_md)
            if entry is not None:
                self._skills_by_uri[entry.uri] = entry
                for f_uri, f_path in entry.file_map.items():
                    self._files_by_uri[f_uri] = (f_path, _guess_mime(f_path))
                for d_uri, children in entry.dir_map.items():
                    self._dirs_by_uri[d_uri] = children

    def _load_skill(self, skill_dir: Path, skill_md: Path) -> Optional[SkillEntry]:
        raw_md = skill_md.read_bytes()
        frontmatter = parse_yaml_frontmatter(raw_md)
        dir_name = skill_dir.name
        if not frontmatter.get("name"):
            frontmatter["name"] = dir_name
        if not frontmatter.get("description"):
            frontmatter["description"] = f"Ghidra skill: {dir_name}"

        skill_uri = f"skill://{dir_name}/SKILL.md"
        manifest: List[Dict[str, Any]] = []
        file_map: Dict[str, Path] = {}
        dir_map: Dict[str, List[Dict[str, Any]]] = {}
        total_bytes = 0

        all_files = sorted(
            p for p in skill_dir.rglob("*") if p.is_file() and not p.name.startswith(".")
        )
        if len(all_files) > MAX_FILES_PER_SKILL:
            all_files = all_files[:MAX_FILES_PER_SKILL]

        for fpath in all_files:
            raw = fpath.read_bytes()
            total_bytes += len(raw)
            if total_bytes > MAX_BYTES_PER_SKILL:
                break
            rel = fpath.relative_to(skill_dir).as_posix()
            f_uri = f"skill://{dir_name}/{rel}"
            digest = "sha256:" + hashlib.sha256(raw).hexdigest()
            manifest.append({"uri": f_uri, "digest": digest, "size": len(raw)})
            file_map[f_uri] = fpath

        # Build directory index (without trailing slashes per SEP-2640)
        all_dirs = [skill_dir] + sorted(
            p for p in skill_dir.rglob("*") if p.is_dir() and not p.name.startswith(".")
        )
        for dpath in all_dirs:
            rel_dir = dpath.relative_to(skill_dir).as_posix()
            d_uri = f"skill://{dir_name}" if rel_dir == "." else f"skill://{dir_name}/{rel_dir}"
            entries: List[Dict[str, Any]] = []
            for item in sorted(dpath.iterdir()):
                if item.name.startswith("."):
                    continue
                item_rel = item.relative_to(skill_dir).as_posix()
                item_uri = f"skill://{dir_name}/{item_rel}"
                if item.is_dir():
                    entries.append(
                        {
                            "uri": item_uri,
                            "name": item.name,
                            "mimeType": "inode/directory",
                        }
                    )
                elif item.is_file() and item_uri in file_map:
                    entries.append(
                        {
                            "uri": item_uri,
                            "name": item.name,
                            "mimeType": _guess_mime(item),
                            "size": item.stat().st_size,
                        }
                    )
            dir_map[d_uri] = entries

        return SkillEntry(
            skill_name=dir_name,
            root_dir=skill_dir,
            uri=skill_uri,
            frontmatter=frontmatter,
            resources=manifest,
            file_map=file_map,
            dir_map=dir_map,
        )

    def handle_list(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        skills = [entry.to_mcp_skill() for entry in self._skills_by_uri.values()]
        page, next_cursor = paginate_items(skills, ctx.params.get("cursor"), page_size=50)
        payload: Dict[str, Any] = {"skills": page}
        if next_cursor is not None:
            payload["nextCursor"] = next_cursor
        return complete_result(
            payload,
            server_info=server_info,
            ttl_ms=300_000,
            cache_scope="public",
        )

    def handle_get(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        uri = ctx.params.get("uri")
        if not isinstance(uri, str) or not uri:
            raise MCPProtocolError(INVALID_PARAMS, "Missing required string 'uri'")
        entry = self._skills_by_uri.get(uri)
        if entry is None:
            raise MCPProtocolError(INVALID_PARAMS, f"Unknown skill URI: '{uri}'")
        return complete_result(
            {"skill": entry.to_mcp_skill()},
            server_info=server_info,
            ttl_ms=300_000,
            cache_scope="public",
        )

    def handle_directory_read(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        uri = ctx.params.get("uri")
        if not isinstance(uri, str) or not uri or uri.endswith("/"):
            raise MCPProtocolError(
                INVALID_PARAMS,
                "Directory 'uri' must be a non-empty string with no trailing slash",
            )
        children = self._dirs_by_uri.get(uri)
        if children is None:
            raise MCPProtocolError(INVALID_PARAMS, f"Unknown skill directory URI: '{uri}'")
        page, next_cursor = paginate_items(children, ctx.params.get("cursor"), page_size=100)
        payload: Dict[str, Any] = {"resources": page}
        if next_cursor is not None:
            payload["nextCursor"] = next_cursor
        return complete_result(
            payload,
            server_info=server_info,
            ttl_ms=300_000,
            cache_scope="public",
        )

    def read_skill_resource(self, uri: str) -> Optional[Dict[str, Any]]:
        """Read a skill:// file for core resources/read."""
        found = self._files_by_uri.get(uri)
        if found is None:
            return None
        path, mime = found
        text = path.read_text(encoding="utf-8")
        return {
            "uri": uri,
            "mimeType": mime,
            "text": text,
        }

    def list_skill_resources_metadata(self) -> List[Dict[str, Any]]:
        """Expose skill SKILL.md files as discoverable MCP Resources."""
        resources: List[Dict[str, Any]] = []
        for entry in self._skills_by_uri.values():
            fm = entry.frontmatter
            resources.append(
                {
                    "uri": entry.uri,
                    "name": entry.skill_name,
                    "title": str(fm.get("title") or entry.skill_name),
                    "description": str(fm.get("description") or ""),
                    "mimeType": "text/markdown",
                }
            )
        return resources
