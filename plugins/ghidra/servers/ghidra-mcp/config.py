"""
Configuration for the Ghidra MCP Server (2026-07-28 Streamable HTTP).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlsplit


PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_VERSIONS = [PROTOCOL_VERSION]

SERVER_NAME = "ghidra-mcp"
SERVER_CARD_NAME = "io.github.und3rf10w/ghidra-mcp"
SERVER_VERSION = "2.0.1"
SERVER_TITLE = "Ghidra Reverse Engineering MCP Server"
SERVER_DESCRIPTION = (
    "Binary analysis, decompilation, CFG, emulation, and patching via Ghidra."
)

# Official MCP extension identifiers
EXT_UI = "io.modelcontextprotocol/ui"
EXT_TASKS = "io.modelcontextprotocol/tasks"
EXT_SKILLS = "io.modelcontextprotocol/skills"
EXT_EVENTS = "io.modelcontextprotocol/events"
EXT_OAUTH_CLIENT_CREDENTIALS = "io.modelcontextprotocol/oauth-client-credentials"
EXT_ENTERPRISE_AUTH = "io.modelcontextprotocol/enterprise-managed-authorization"

# Supported OAuth scopes (in hierarchy order)
SCOPE_READ = "ghidra:read"
SCOPE_ANALYZE = "ghidra:analyze"
SCOPE_WRITE = "ghidra:write"
SCOPE_EVENTS = "ghidra:events"
SCOPE_ADMIN = "ghidra:admin"

ALL_SCOPES = [SCOPE_READ, SCOPE_ANALYZE, SCOPE_WRITE, SCOPE_EVENTS]


def _split_csv(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _parse_static_tokens(raw: Optional[str]) -> Dict[str, Dict[str, object]]:
    """
    Parse GHIDRA_MCP_TOKENS env var.

    Format: "token1=sub1:scope1+scope2,token2=sub2:ghidra:admin"
    """
    tokens: Dict[str, Dict[str, object]] = {}
    if not raw:
        return tokens
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry or "=" not in entry:
            continue
        token, spec = entry.split("=", 1)
        token = token.strip()
        if not token:
            continue
        if ":" in spec:
            sub, scopes_str = spec.split(":", 1)
            scopes = [s.strip() for s in scopes_str.split("+") if s.strip()]
        else:
            sub = spec.strip() or "local-user"
            scopes = list(ALL_SCOPES)
        tokens[token] = {"sub": sub.strip() or "local-user", "scopes": scopes}
    return tokens


_JVM_HEAP_RE = re.compile(r"^(?:-?[Xx][Mm][Xx])?([1-9]\d*[kKmMgG])$")


def normalize_jvm_max_heap(value: Optional[str], default: str = "4G") -> str:
    """
    Normalize a JVM max heap setting (e.g. '8g', '6G', '4096m', '-Xmx8g')
    into the bare size form expected by Ghidra's GHIDRA_HEADLESS_MAXMEM ('8g').
    """
    if value is None:
        return default
    raw = str(value).strip()
    if not raw:
        return default
    match = _JVM_HEAP_RE.match(raw)
    if not match:
        raise ValueError(
            f"Invalid jvm_max_heap value '{value}'. "
            "Expected '<digits><k|m|g>' or '-Xmx<digits><k|m|g>' (e.g. '8g', '6G', '-Xmx6g')."
        )
    return match.group(1)


def parse_bool_option(value: Any, default: bool) -> bool:
    """Parse boolean config values from JSON or environment strings."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    raw = str(value).strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Invalid boolean option value: '{value}'")


def parse_positive_int(value: Any, default: int, *, name: str = "value") -> int:
    """Parse a positive integer (>= 1) from JSON or environment strings."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    if isinstance(value, bool):
        raise ValueError(f"Invalid integer for {name}: {value!r}")
    if isinstance(value, float):
        if not value.is_integer():
            raise ValueError(f"Invalid integer for {name}: {value!r}")
        parsed = int(value)
    else:
        parsed = int(str(value).strip())
    if parsed < 1:
        raise ValueError(f"{name} must be >= 1, got {parsed}")
    return parsed


def _read_json_dict(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def load_plugin_config_options(
    plugin_root: Path,
    *,
    config_file: Optional[Path] = None,
    include_user_settings: bool = True,
) -> Dict[str, Any]:
    """
    Load plugin configuration options in ascending precedence order:
      1. <plugin_root>/.claude-plugin/plugin.json -> userConfig.<key>.default
      2. ~/.claude/settings.json -> pluginConfigs["ghidra" | "ghidra@*"].options
      3. <plugin_root>/config.json
      4. <plugin_root>/config.local.json
      5. explicit config_file (e.g. GHIDRA_MCP_CONFIG / --config)
    """
    merged: Dict[str, Any] = {}

    manifest = _read_json_dict(plugin_root / ".claude-plugin" / "plugin.json")
    user_config = manifest.get("userConfig")
    if isinstance(user_config, dict):
        for key, spec in user_config.items():
            if isinstance(spec, dict) and "default" in spec:
                merged[key] = spec["default"]

    if include_user_settings:
        settings = _read_json_dict(Path.home() / ".claude" / "settings.json")
        plugin_configs = settings.get("pluginConfigs")
        if isinstance(plugin_configs, dict):
            # Prefer exact/marketplace keys deterministically before inline overrides
            matching_keys = sorted(
                k for k in plugin_configs if k == "ghidra" or k.startswith("ghidra@")
            )
            for key in matching_keys:
                entry = plugin_configs.get(key)
                if isinstance(entry, dict) and isinstance(entry.get("options"), dict):
                    merged.update(entry["options"])

    for candidate in (plugin_root / "config.json", plugin_root / "config.local.json"):
        data = _read_json_dict(candidate)
        if data:
            merged.update(data)

    if config_file is not None:
        data = _read_json_dict(config_file)
        if data:
            merged.update(data)

    return merged


_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")
DEFAULT_GHIDRA_INSTALL = "~/work/reverse/ghidra_12.0.2_PUBLIC"


def resolve_ghidra_install(
    *,
    env_value: Optional[str] = None,
    config_value: Optional[str] = None,
    prefer_env: bool = True,
) -> Optional[str]:
    """
    Resolve the configured Ghidra installation directory from environment and
    plugin userConfig values according to `prefer_env`.

    - When `prefer_env` is True (default): non-empty `env_value` (`GHIDRA_INSTALL`)
      takes precedence over `config_value` (`CLAUDE_PLUGIN_OPTION_GHIDRA_INSTALL`
      or plugin config `ghidra_install`).
    - When `prefer_env` is False: non-empty `config_value` takes precedence over
      `env_value`, falling back to `env_value` when `config_value` is empty.
    - Returns None when neither source provides a non-empty value.
    """
    env_clean = (
        env_value.strip()
        if isinstance(env_value, str) and env_value.strip()
        else None
    )
    cfg_clean = (
        config_value.strip()
        if isinstance(config_value, str) and config_value.strip()
        else None
    )
    if prefer_env:
        return env_clean or cfg_clean
    return cfg_clean or env_clean


_GHIDRA_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]+$")
_GHIDRA_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._ -]+$")
_GHIDRA_USER_RE = re.compile(r"^[A-Za-z0-9._@+-]{1,128}$")
DEFAULT_GHIDRA_SERVER_PORT = 13100


@dataclass(frozen=True)
class GhidraServerTarget:
    """Parsed Ghidra Server shared repository URL (`ghidra://host[:port]/repo[/folder]`)."""

    host: str
    port: Optional[int]
    repository: str
    folder_path: Optional[str] = None

    @property
    def authority(self) -> str:
        host_fmt = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        if self.port is not None:
            return f"{host_fmt}:{self.port}"
        return host_fmt

    @property
    def base_url(self) -> str:
        return f"ghidra://{self.authority}/{self.repository}"

    @property
    def url(self) -> str:
        if self.folder_path:
            return f"{self.base_url}/{self.folder_path}"
        return self.base_url

    def url_for_project(self, project_name: Optional[str] = None) -> str:
        """
        Map a logical `project_name` (from `program_id = "<project>/<program>"`)
        onto a Ghidra Server repository URL:
          - If `project_name` is empty or matches the repository name (or the
            configured folder leaf), target `self.url` directly so existing
            programs at the repository/folder root can be opened as `<repo>/<prog>`.
          - Otherwise append `project_name` as a subfolder under `self.url` so
            distinct binaries / analyses never collide in the shared repository.
        """
        if not project_name or not str(project_name).strip():
            return self.url
        seg = str(project_name).strip().strip("/")
        if not seg or seg in (".", "..") or "/" in seg or "\\" in seg:
            raise ValueError(
                f"Invalid project_name '{project_name}' for Ghidra Server repository URL"
            )
        if seg == self.repository:
            return self.url
        if self.folder_path and seg == self.folder_path.rsplit("/", 1)[-1]:
            return self.url
        return f"{self.url}/{seg}"


def parse_ghidra_server_url(raw: Optional[str]) -> Optional[GhidraServerTarget]:
    """
    Validate and parse a Ghidra Server URL of the form:
      ghidra://<host>[:<port>]/<repository_name>[/<folder_path>]
    Returns None if `raw` is None or blank.
    """
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if any(ch in text for ch in ("\r", "\n", "\t", "\x00")):
        raise ValueError("Invalid ghidra_server_url: control characters are not allowed")

    parsed = urlsplit(text)
    if parsed.scheme.lower() != "ghidra":
        raise ValueError(
            f"Invalid ghidra_server_url '{raw}'. Expected 'ghidra://<host>[:<port>]/<repository>[/<folder>]'."
        )
    if parsed.username or parsed.password:
        raise ValueError(
            "Invalid ghidra_server_url: embed credentials via ghidra_server_user / ghidra_server_keystore, not in the URL."
        )
    if parsed.query or parsed.fragment:
        raise ValueError(
            "Invalid ghidra_server_url: query strings and fragments are not supported by analyzeHeadless."
        )

    host = parsed.hostname
    if not host or not _GHIDRA_HOST_RE.match(host):
        raise ValueError(f"Invalid host in ghidra_server_url '{raw}'.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in ghidra_server_url '{raw}': {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Port out of range in ghidra_server_url '{raw}'.")

    raw_segments = [s for s in parsed.path.split("/") if s]
    if not raw_segments:
        raise ValueError(
            f"Invalid ghidra_server_url '{raw}': missing repository name (expected ghidra://<host>/<repo>)."
        )
    for seg in raw_segments:
        if seg in (".", "..") or "\\" in seg or not _GHIDRA_SEGMENT_RE.match(seg):
            raise ValueError(
                f"Invalid path segment '{seg}' in ghidra_server_url '{raw}'."
            )

    repo = raw_segments[0]
    folder = "/".join(raw_segments[1:]) if len(raw_segments) > 1 else None
    return GhidraServerTarget(host=host, port=port, repository=repo, folder_path=folder)


def sanitize_ghidra_user(raw: Optional[str]) -> Optional[str]:
    """Validate an optional Ghidra Server userID passed to `-connect <userID>`."""
    if raw is None:
        return None
    val = str(raw).strip()
    if not val:
        return None
    if not _GHIDRA_USER_RE.match(val):
        raise ValueError(
            f"Invalid Ghidra Server userID '{raw}'. Allowed characters: letters, digits, '.', '_', '@', '+', '-'."
        )
    return val


def resolve_data_dir(raw: Optional[Union[str, Path]] = None) -> Path:
    """
    Resolve the directory used for disk-spilled dumps and split findings.

    Precedence when `raw` is empty/None:
      1. CLAUDE_PLUGIN_DATA (Claude Code persistent plugin data directory)
      2. <system temp dir>/ghidra-mcp
    """
    if raw is not None:
        raw_str = str(raw).strip()
        if raw_str:
            return Path(raw_str).expanduser().resolve()
    plugin_data = os.environ.get("CLAUDE_PLUGIN_DATA")
    if plugin_data and plugin_data.strip():
        return Path(plugin_data.strip()).expanduser().resolve()
    return (Path(tempfile.gettempdir()) / "ghidra-mcp").resolve()


def safe_path_segment(value: str, *, fallback: str = "item", max_len: int = 80) -> str:
    """
    Convert an arbitrary project/program/function name into a safe single path
    segment with no traversal sequences and collision resistance when sanitized.
    """
    raw = str(value or "").strip()
    if not raw:
        return fallback
    cleaned = _SAFE_SEGMENT_RE.sub("_", raw).strip("._-")
    if not cleaned or cleaned in (".", ".."):
        cleaned = fallback
    needs_hash = cleaned != raw or len(cleaned) > max_len
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip("._-") or fallback
    if needs_hash:
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        return f"{cleaned}_{digest}"
    return cleaned


def _ensure_within(root: Path, candidate: Path) -> Path:
    resolved_root = root.resolve()
    resolved_candidate = candidate.resolve()
    try:
        resolved_candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(
            f"Resolved path '{resolved_candidate}' escapes root '{resolved_root}'"
        ) from exc
    return resolved_candidate


def _first_env(*names: str) -> Optional[str]:
    for name in names:
        val = os.environ.get(name)
        if val is not None and val.strip() != "":
            return val
    return None


@dataclass
class ServerConfig:
    """Runtime configuration for Ghidra MCP Server."""

    host: str = "127.0.0.1"
    port: int = 8765
    mcp_path: str = "/mcp"
    public_base_url: Optional[str] = None

    # Origin allowlist for DNS rebinding protection.
    # Empty list defaults to localhost/127.0.0.1/[::1] origins.
    allowed_origins: List[str] = field(default_factory=list)

    # Authorization settings
    # Modes:
    #   "none"   - unauthenticated local development (default when bound to 127.0.0.1)
    #   "bearer" - enforce OAuth 2.1 Bearer tokens & scopes (401/403 + RFC 9728)
    auth_mode: str = "none"
    authorization_servers: List[str] = field(default_factory=list)
    jwt_secret: Optional[str] = None
    jwt_algorithms: List[str] = field(default_factory=lambda: ["HS256"])
    jwks_url: Optional[str] = None
    introspection_url: Optional[str] = None
    introspection_client_id: Optional[str] = None
    introspection_client_secret: Optional[str] = None
    static_tokens: Dict[str, Dict[str, object]] = field(default_factory=dict)
    enable_dev_oauth_metadata: bool = False

    # HMAC secret for MRTR requestState integrity protection
    state_secret: bytes = field(default_factory=lambda: secrets.token_bytes(32))

    # Ghidra paths & JVM/program resource management
    ghidra_install: Optional[str] = None
    prefer_env_ghidra_install: bool = True
    ghidra_workspace: Optional[str] = None
    ghidra_server_url: Optional[str] = None
    ghidra_server_user: Optional[str] = None
    ghidra_server_keystore: Optional[str] = None
    ghidra_server_commit_prefix: str = "ghidra-mcp"
    ghidra_server_map_oauth_user: bool = False
    jvm_max_heap: str = "4G"
    close_programs_on_switch: bool = True
    max_open_programs: int = 1
    plugin_root: Path = field(
        default_factory=lambda: Path(__file__).resolve().parent.parent.parent
    )

    # Plugin data / temp storage for disk-spilled dumps & split findings
    data_dir: Optional[Union[str, Path]] = None
    dump_line_threshold: int = 60
    dump_char_threshold: int = 4096

    # Limits & caching
    default_ttl_ms: int = 60_000
    discover_ttl_ms: int = 3_600_000
    task_default_ttl_ms: int = 3_600_000
    task_poll_interval_ms: int = 2_000
    event_buffer_size: int = 1_000
    max_webhooks_per_event: int = 32
    sse_keepalive_seconds: float = 15.0
    allow_insecure_local_webhooks: bool = False
    allow_client_paths: bool = False

    # Optional repository metadata for Server Card
    website_url: str = "https://github.com/und3rf10w/ai-ghidra-tools"
    repository_url: str = "https://github.com/und3rf10w/ai-ghidra-tools"
    repository_source: str = "github"

    def __post_init__(self) -> None:
        if isinstance(self.ghidra_install, str):
            self.ghidra_install = self.ghidra_install.strip() or None
        self.prefer_env_ghidra_install = parse_bool_option(
            self.prefer_env_ghidra_install, default=True
        )
        parsed_srv = parse_ghidra_server_url(self.ghidra_server_url)
        self.ghidra_server_url = parsed_srv.url if parsed_srv is not None else None
        self.ghidra_server_user = sanitize_ghidra_user(self.ghidra_server_user)
        if isinstance(self.ghidra_server_keystore, str):
            self.ghidra_server_keystore = self.ghidra_server_keystore.strip() or None
        self.ghidra_server_commit_prefix = (
            str(self.ghidra_server_commit_prefix or "ghidra-mcp").strip() or "ghidra-mcp"
        )
        self.ghidra_server_map_oauth_user = parse_bool_option(
            self.ghidra_server_map_oauth_user, default=False
        )
        self.jvm_max_heap = normalize_jvm_max_heap(self.jvm_max_heap, default="4G")
        self.close_programs_on_switch = parse_bool_option(
            self.close_programs_on_switch, default=True
        )
        self.max_open_programs = parse_positive_int(
            self.max_open_programs, default=1, name="max_open_programs"
        )
        self.data_dir = resolve_data_dir(self.data_dir)
        self.dump_line_threshold = parse_positive_int(
            self.dump_line_threshold, default=60, name="dump_line_threshold"
        )
        self.dump_char_threshold = parse_positive_int(
            self.dump_char_threshold, default=4096, name="dump_char_threshold"
        )

    @property
    def ghidra_server_target(self) -> Optional[GhidraServerTarget]:
        return parse_ghidra_server_url(self.ghidra_server_url)

    @property
    def is_shared_project_mode(self) -> bool:
        return self.ghidra_server_url is not None

    @property
    def resolved_ghidra_install(self) -> Path:
        raw = self.ghidra_install or DEFAULT_GHIDRA_INSTALL
        return Path(raw).expanduser()

    @property
    def resolved_data_dir(self) -> Path:
        return resolve_data_dir(self.data_dir)

    @property
    def dumps_root(self) -> Path:
        return self.resolved_data_dir / "dumps"

    @property
    def findings_root(self) -> Path:
        return self.resolved_data_dir / "findings"

    def program_dumps_dir(self, project: str, program: str) -> Path:
        candidate = (
            self.dumps_root
            / safe_path_segment(project, fallback="project")
            / safe_path_segment(program, fallback="program")
        )
        return _ensure_within(self.dumps_root, candidate)

    def program_findings_dir(self, project: str, program: str) -> Path:
        candidate = (
            self.findings_root
            / safe_path_segment(project, fallback="project")
            / safe_path_segment(program, fallback="program")
        )
        return _ensure_within(self.findings_root, candidate)

    @property
    def jvm_heap_arg(self) -> str:
        return f"-Xmx{self.jvm_max_heap}"

    @property
    def canonical_base_url(self) -> str:
        if self.public_base_url:
            return self.public_base_url.rstrip("/")
        return f"http://{self.host}:{self.port}"

    @property
    def canonical_mcp_url(self) -> str:
        path = self.mcp_path if self.mcp_path.startswith("/") else f"/{self.mcp_path}"
        return f"{self.canonical_base_url}{path}"

    @property
    def server_card_url(self) -> str:
        return f"{self.canonical_mcp_url}/server-card"

    @property
    def protected_resource_metadata_url(self) -> str:
        path = self.mcp_path.lstrip("/")
        if path:
            return f"{self.canonical_base_url}/.well-known/oauth-protected-resource/{path}"
        return f"{self.canonical_base_url}/.well-known/oauth-protected-resource"

    @property
    def effective_authorization_servers(self) -> List[str]:
        if self.authorization_servers:
            return list(self.authorization_servers)
        return [self.canonical_base_url]

    @property
    def skills_dir(self) -> Path:
        return self.plugin_root / "skills"

    @classmethod
    def from_env(
        cls,
        *,
        plugin_root: Optional[Path] = None,
        config_file: Optional[Path] = None,
        include_user_settings: bool = True,
        prefer_env_ghidra_install: Optional[bool] = None,
    ) -> "ServerConfig":
        resolved_root = (
            Path(plugin_root).expanduser().resolve()
            if plugin_root is not None
            else Path(__file__).resolve().parent.parent.parent
        )
        env_cfg_path = os.environ.get("GHIDRA_MCP_CONFIG")
        resolved_cfg_file = (
            Path(config_file).expanduser()
            if config_file is not None
            else (Path(env_cfg_path).expanduser() if env_cfg_path else None)
        )
        plugin_opts = load_plugin_config_options(
            resolved_root,
            config_file=resolved_cfg_file,
            include_user_settings=include_user_settings,
        )

        # Ghidra install path precedence:
        #   prefer_env_ghidra_install=True (default):
        #     GHIDRA_INSTALL > CLAUDE_PLUGIN_OPTION_GHIDRA_INSTALL / plugin_opts["ghidra_install"]
        #   prefer_env_ghidra_install=False:
        #     CLAUDE_PLUGIN_OPTION_GHIDRA_INSTALL / plugin_opts["ghidra_install"] > GHIDRA_INSTALL
        if prefer_env_ghidra_install is not None:
            resolved_prefer_env_ghidra = bool(prefer_env_ghidra_install)
        else:
            prefer_env_raw: Any = _first_env(
                "GHIDRA_MCP_PREFER_ENV_GHIDRA_INSTALL",
                "CLAUDE_PLUGIN_OPTION_PREFER_ENV_GHIDRA_INSTALL",
            )
            if prefer_env_raw is None:
                prefer_env_raw = plugin_opts.get("prefer_env_ghidra_install")
            resolved_prefer_env_ghidra = parse_bool_option(
                prefer_env_raw, default=True
            )

        env_ghidra_install = _first_env("GHIDRA_INSTALL")
        config_ghidra_install = _first_env("CLAUDE_PLUGIN_OPTION_GHIDRA_INSTALL")
        if config_ghidra_install is None:
            cfg_install = plugin_opts.get("ghidra_install")
            if isinstance(cfg_install, str) and cfg_install.strip():
                config_ghidra_install = cfg_install.strip()
        ghidra_install = resolve_ghidra_install(
            env_value=env_ghidra_install,
            config_value=config_ghidra_install,
            prefer_env=resolved_prefer_env_ghidra,
        )

        # Optional Ghidra Server shared repository settings
        ghidra_server_url_raw: Any = _first_env(
            "GHIDRA_SERVER_URL",
            "GHIDRA_MCP_SERVER_URL",
            "CLAUDE_PLUGIN_OPTION_GHIDRA_SERVER_URL",
        )
        if ghidra_server_url_raw is None:
            cfg_srv_url = plugin_opts.get("ghidra_server_url")
            if isinstance(cfg_srv_url, str) and cfg_srv_url.strip():
                ghidra_server_url_raw = cfg_srv_url.strip()

        ghidra_server_user_raw: Any = _first_env(
            "GHIDRA_SERVER_USER",
            "GHIDRA_MCP_SERVER_USER",
            "CLAUDE_PLUGIN_OPTION_GHIDRA_SERVER_USER",
        )
        if ghidra_server_user_raw is None:
            cfg_srv_user = plugin_opts.get("ghidra_server_user")
            if isinstance(cfg_srv_user, str) and cfg_srv_user.strip():
                ghidra_server_user_raw = cfg_srv_user.strip()

        ghidra_server_keystore_raw: Any = _first_env(
            "GHIDRA_SERVER_KEYSTORE",
            "GHIDRA_MCP_SERVER_KEYSTORE",
            "CLAUDE_PLUGIN_OPTION_GHIDRA_SERVER_KEYSTORE",
        )
        if ghidra_server_keystore_raw is None:
            cfg_srv_ks = plugin_opts.get("ghidra_server_keystore")
            if isinstance(cfg_srv_ks, str) and cfg_srv_ks.strip():
                ghidra_server_keystore_raw = cfg_srv_ks.strip()

        ghidra_server_commit_prefix = (
            _first_env("GHIDRA_SERVER_COMMIT_PREFIX", "GHIDRA_MCP_COMMIT_PREFIX")
            or str(plugin_opts.get("ghidra_server_commit_prefix") or "ghidra-mcp")
        )
        ghidra_server_map_oauth_user = parse_bool_option(
            _first_env("GHIDRA_SERVER_MAP_OAUTH_USER", "GHIDRA_MCP_MAP_OAUTH_USER"),
            default=parse_bool_option(
                plugin_opts.get("ghidra_server_map_oauth_user"), default=False
            ),
        )

        jvm_heap_raw = _first_env(
            "GHIDRA_MCP_JVM_MAX_HEAP",
            "GHIDRA_HEADLESS_MAXMEM",
            "CLAUDE_PLUGIN_OPTION_JVM_MAX_HEAP",
        )
        if jvm_heap_raw is None:
            jvm_heap_raw = plugin_opts.get("jvm_max_heap")
        jvm_max_heap = normalize_jvm_max_heap(jvm_heap_raw, default="4G")

        close_on_switch_raw: Any = _first_env(
            "GHIDRA_MCP_CLOSE_PROGRAMS_ON_SWITCH",
            "CLAUDE_PLUGIN_OPTION_CLOSE_PROGRAMS_ON_SWITCH",
        )
        if close_on_switch_raw is None:
            close_on_switch_raw = plugin_opts.get("close_programs_on_switch")
        close_programs_on_switch = parse_bool_option(close_on_switch_raw, default=True)

        max_open_raw: Any = _first_env(
            "GHIDRA_MCP_MAX_OPEN_PROGRAMS",
            "CLAUDE_PLUGIN_OPTION_MAX_OPEN_PROGRAMS",
        )
        if max_open_raw is None:
            max_open_raw = plugin_opts.get("max_open_programs")
        max_open_programs = parse_positive_int(
            max_open_raw, default=1, name="max_open_programs"
        )

        # Data directory precedence:
        # 1. Explicit env override (GHIDRA_MCP_DATA_DIR / CLAUDE_PLUGIN_OPTION_DATA_DIR)
        # 2. Explicit non-empty plugin config option (data_dir)
        # 3. CLAUDE_PLUGIN_DATA (Claude Code plugin data directory)
        # 4. <system temp>/ghidra-mcp
        data_dir_raw: Any = _first_env(
            "GHIDRA_MCP_DATA_DIR",
            "CLAUDE_PLUGIN_OPTION_DATA_DIR",
        )
        if data_dir_raw is None:
            cfg_data_dir = plugin_opts.get("data_dir")
            if isinstance(cfg_data_dir, str) and cfg_data_dir.strip():
                data_dir_raw = cfg_data_dir.strip()
        resolved_data_dir = resolve_data_dir(data_dir_raw)

        dump_line_raw: Any = _first_env(
            "GHIDRA_MCP_DUMP_LINE_THRESHOLD",
            "CLAUDE_PLUGIN_OPTION_DUMP_LINE_THRESHOLD",
        )
        if dump_line_raw is None:
            dump_line_raw = plugin_opts.get("dump_line_threshold")
        dump_line_threshold = parse_positive_int(
            dump_line_raw, default=60, name="dump_line_threshold"
        )

        dump_char_raw: Any = _first_env(
            "GHIDRA_MCP_DUMP_CHAR_THRESHOLD",
            "CLAUDE_PLUGIN_OPTION_DUMP_CHAR_THRESHOLD",
        )
        if dump_char_raw is None:
            dump_char_raw = plugin_opts.get("dump_char_threshold")
        dump_char_threshold = parse_positive_int(
            dump_char_raw, default=4096, name="dump_char_threshold"
        )

        state_secret_raw = os.environ.get("GHIDRA_MCP_STATE_SECRET")
        state_secret = (
            state_secret_raw.encode("utf-8")
            if state_secret_raw
            else secrets.token_bytes(32)
        )
        return cls(
            host=os.environ.get("GHIDRA_MCP_HOST", "127.0.0.1"),
            port=int(os.environ.get("GHIDRA_MCP_PORT", "8765")),
            mcp_path=os.environ.get("GHIDRA_MCP_PATH", "/mcp"),
            public_base_url=os.environ.get("GHIDRA_MCP_PUBLIC_URL"),
            allowed_origins=_split_csv(os.environ.get("GHIDRA_MCP_ALLOWED_ORIGINS")),
            auth_mode=os.environ.get("GHIDRA_MCP_AUTH_MODE", "none").lower(),
            authorization_servers=_split_csv(
                os.environ.get("GHIDRA_MCP_AUTH_SERVERS")
            ),
            jwt_secret=os.environ.get("GHIDRA_MCP_JWT_SECRET"),
            jwt_algorithms=_split_csv(os.environ.get("GHIDRA_MCP_JWT_ALGS")) or ["HS256"],
            jwks_url=os.environ.get("GHIDRA_MCP_JWKS_URL"),
            introspection_url=os.environ.get("GHIDRA_MCP_INTROSPECTION_URL"),
            introspection_client_id=os.environ.get("GHIDRA_MCP_INTROSPECTION_CLIENT_ID"),
            introspection_client_secret=os.environ.get(
                "GHIDRA_MCP_INTROSPECTION_CLIENT_SECRET"
            ),
            static_tokens=_parse_static_tokens(os.environ.get("GHIDRA_MCP_TOKENS")),
            enable_dev_oauth_metadata=(
                os.environ.get("GHIDRA_MCP_DEV_OAUTH_METADATA", "false").lower()
                in ("1", "true", "yes")
            ),
            state_secret=state_secret,
            ghidra_install=ghidra_install,
            prefer_env_ghidra_install=resolved_prefer_env_ghidra,
            ghidra_workspace=os.environ.get("GHIDRA_WORKSPACE"),
            ghidra_server_url=ghidra_server_url_raw,
            ghidra_server_user=ghidra_server_user_raw,
            ghidra_server_keystore=ghidra_server_keystore_raw,
            ghidra_server_commit_prefix=ghidra_server_commit_prefix,
            ghidra_server_map_oauth_user=ghidra_server_map_oauth_user,
            jvm_max_heap=jvm_max_heap,
            close_programs_on_switch=close_programs_on_switch,
            max_open_programs=max_open_programs,
            plugin_root=resolved_root,
            data_dir=resolved_data_dir,
            dump_line_threshold=dump_line_threshold,
            dump_char_threshold=dump_char_threshold,
            allow_insecure_local_webhooks=(
                os.environ.get("GHIDRA_MCP_ALLOW_LOCAL_WEBHOOKS", "false").lower()
                in ("1", "true", "yes")
            ),
            allow_client_paths=parse_bool_option(
                os.environ.get("GHIDRA_MCP_ALLOW_CLIENT_PATHS"), default=False
            ),
        )
