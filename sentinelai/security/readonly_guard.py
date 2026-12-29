"""Multi-layered technical read-only enforcement guards.

Read-only guarantees do NOT rely on LLM prompts alone. They enforce restrictions at:
1. Tool allowlist & naming policy layer (ReadOnlyToolPolicy)
2. Protocol/query validation layer (SQLReadOnlyValidator, HTTPReadOnlyValidator, FilesystemReadOnlyValidator)
3. Storage/OS engine layer (SQLite URI mode=ro + PRAGMA query_only=ON, open('r'/'rb'))
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import sqlite3
import stat
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import quote, urlparse

from pydantic import BaseModel, Field


class ReadOnlyViolationError(PermissionError):
    """Raised whenever an agent or tool attempts a forbidden mutating or unsafe action."""


class ToolAccessMode(str, Enum):
    """Tool access classification."""

    READ_ONLY = "read_only"
    WRITE_FORBIDDEN = "write_forbidden"


_FORBIDDEN_TOOL_VERBS = frozenset(
    {
        "execute",
        "remediate",
        "deploy",
        "restart",
        "delete",
        "drop",
        "write",
        "update",
        "insert",
        "patch",
        "put",
        "post",
        "alter",
        "mutate",
        "apply",
        "kill",
        "terminate",
        "modify",
        "rollback",
    }
)

_ALLOWED_SQL_START_KEYWORDS = frozenset(
    {"SELECT", "WITH", "EXPLAIN", "SHOW", "DESCRIBE", "DESC", "PRAGMA"}
)

_ALLOWED_READONLY_PRAGMAS = frozenset(
    {
        "TABLE_INFO",
        "TABLE_LIST",
        "TABLE_XINFO",
        "INDEX_LIST",
        "INDEX_INFO",
        "FOREIGN_KEY_LIST",
        "DATABASE_LIST",
        "COLLATION_LIST",
        "SCHEMA_VERSION",
    }
)

_FORBIDDEN_SQL_KEYWORDS = re.compile(
    r"\b("
    r"INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|"
    r"ATTACH|DETACH|VACUUM|REINDEX|GRANT|REVOKE|MERGE|CALL|EXEC|EXECUTE|"
    r"COPY|LOAD_FILE|WRITABLE_SCHEMA|SAVEPOINT|BEGIN|COMMIT|ROLLBACK"
    r")\b",
    re.IGNORECASE,
)

_FORBIDDEN_SQL_PHRASES = re.compile(r"\bINTO\s+OUTFILE\b|\bINTO\s+DUMPFILE\b", re.IGNORECASE)

_ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD"})

_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
        "fd00:ec2::254",
    }
)

_INTERNAL_HOST_SUFFIXES = (".localhost", ".local", ".internal")
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


class ReadOnlyToolSpec(BaseModel):
    """Metadata describing an allowlisted read-only tool."""

    name: str = Field(..., min_length=1)
    description: str
    access_mode: ToolAccessMode = ToolAccessMode.READ_ONLY
    allowed_arg_keys: Optional[list[str]] = None


class ReadOnlyToolPolicy:
    """Allowlist policy enforcing strictly read-only tool registration and invocation."""

    def __init__(self) -> None:
        self._tools: dict[str, ReadOnlyToolSpec] = {}
        self._validators: dict[str, Callable[[dict[str, Any]], None]] = {}

    def register(
        self,
        spec: ReadOnlyToolSpec,
        validator: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        if spec.access_mode != ToolAccessMode.READ_ONLY:
            raise ReadOnlyViolationError(
                f"Refusing to register non-read-only tool '{spec.name}' ({spec.access_mode.value})."
            )
        tokens = set(re.split(r"[^a-zA-Z0-9]+", spec.name.lower()))
        forbidden_hits = tokens & _FORBIDDEN_TOOL_VERBS
        if forbidden_hits:
            raise ReadOnlyViolationError(
                f"Refusing to register tool '{spec.name}': contains forbidden mutating verb(s) "
                f"{sorted(forbidden_hits)}."
            )
        self._tools[spec.name] = spec
        if validator is not None:
            self._validators[spec.name] = validator

    def list_tools(self) -> list[ReadOnlyToolSpec]:
        return list(self._tools.values())

    def validate_invocation(self, tool_name: str, arguments: dict[str, Any]) -> None:
        if tool_name not in self._tools:
            raise ReadOnlyViolationError(
                f"Tool '{tool_name}' is not in the read-only allowlist."
            )
        spec = self._tools[tool_name]
        if spec.access_mode != ToolAccessMode.READ_ONLY:
            raise ReadOnlyViolationError(
                f"Tool '{tool_name}' is not read-only."
            )
        if spec.allowed_arg_keys is not None:
            unexpected = sorted(set(arguments.keys()) - set(spec.allowed_arg_keys))
            if unexpected:
                raise ReadOnlyViolationError(
                    f"Tool '{tool_name}' received disallowed argument(s): {unexpected}."
                )
        validator = self._validators.get(tool_name)
        if validator is not None:
            validator(arguments)


class SQLReadOnlyValidator:
    """Validates SQL strings to allow only single read-only inspection queries.

    NOTE: This validator is ONE defense layer. Always pair with least-privilege
    read-only database credentials / engine read-only mode (e.g., open_sqlite_readonly).
    """

    @staticmethod
    def _strip_comments_and_literals(sql: str) -> str:
        """Remove SQL comments and quoted string literals without allowing obfuscation."""
        result: list[str] = []
        i = 0
        length = len(sql)
        while i < length:
            ch = sql[i]
            nxt = sql[i + 1] if i + 1 < length else ""
            # Line comment --
            if ch == "-" and nxt == "-":
                i += 2
                while i < length and sql[i] != "\n":
                    i += 1
                result.append(" ")
            # Block comment /* ... */
            elif ch == "/" and nxt == "*":
                end = sql.find("*/", i + 2)
                if end == -1:
                    raise ReadOnlyViolationError("Unterminated SQL block comment rejected.")
                i = end + 2
                result.append(" ")
            # Single-quoted literal '...'
            elif ch == "'":
                i += 1
                while i < length:
                    if sql[i] == "'":
                        if i + 1 < length and sql[i + 1] == "'":
                            i += 2
                            continue
                        i += 1
                        break
                    i += 1
                result.append(" '' ")
            # Double-quoted identifier/literal "..."
            elif ch == '"':
                i += 1
                while i < length:
                    if sql[i] == '"':
                        if i + 1 < length and sql[i + 1] == '"':
                            i += 2
                            continue
                        i += 1
                        break
                    i += 1
                result.append(' "" ')
            else:
                result.append(ch)
                i += 1
        return "".join(result)

    def validate(self, sql: str) -> str:
        if not sql or not sql.strip():
            raise ReadOnlyViolationError("Empty SQL statement is not allowed.")

        cleaned = self._strip_comments_and_literals(sql).strip()
        if not cleaned:
            raise ReadOnlyViolationError("SQL statement contains only comments.")

        # Allow at most a single trailing semicolon; forbid multi-statement queries
        without_trailing = cleaned[:-1].strip() if cleaned.endswith(";") else cleaned
        if ";" in without_trailing:
            raise ReadOnlyViolationError("Multiple SQL statements are prohibited.")

        match = re.match(r"^\s*([A-Za-z]+)", without_trailing)
        if not match:
            raise ReadOnlyViolationError("SQL statement must begin with an allowlisted keyword.")

        first_keyword = match.group(1).upper()
        if first_keyword not in _ALLOWED_SQL_START_KEYWORDS:
            raise ReadOnlyViolationError(
                f"SQL statement starting with '{first_keyword}' is prohibited (read-only only)."
            )

        if first_keyword == "PRAGMA":
            pragma_match = re.match(
                r"^\s*PRAGMA\s+(?:[A-Za-z0-9_]+\.)?([A-Za-z0-9_]+)\s*(?:\([^)]*\))?\s*$",
                without_trailing,
                re.IGNORECASE,
            )
            if not pragma_match or pragma_match.group(1).upper() not in _ALLOWED_READONLY_PRAGMAS:
                raise ReadOnlyViolationError(
                    "Only read-only metadata PRAGMA queries (e.g., table_info) are permitted."
                )
            if "=" in without_trailing:
                raise ReadOnlyViolationError("PRAGMA assignment is prohibited.")

        forbidden_match = _FORBIDDEN_SQL_KEYWORDS.search(without_trailing)
        if forbidden_match:
            raise ReadOnlyViolationError(
                f"Forbidden SQL keyword '{forbidden_match.group(1).upper()}' detected."
            )

        phrase_match = _FORBIDDEN_SQL_PHRASES.search(without_trailing)
        if phrase_match:
            raise ReadOnlyViolationError(
                f"Forbidden SQL clause '{phrase_match.group(0).upper()}' detected."
            )

        return sql.strip()


def open_sqlite_readonly(db_path: Path) -> sqlite3.Connection:
    """Open an existing SQLite database strictly in engine-enforced read-only mode."""
    resolved = Path(db_path).resolve()
    if not resolved.exists() or not resolved.is_file():
        raise FileNotFoundError(f"SQLite database not found: {resolved}")

    posix_path = resolved.as_posix()
    encoded_path = quote(posix_path, safe="/:")
    uri = f"file:{encoded_path}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.execute("PRAGMA query_only = ON;")
    return conn


class HTTPReadOnlyValidator:
    """Validates HTTP requests to permit only GET/HEAD to safe, allowlisted public hosts."""

    def __init__(
        self,
        allowed_hosts: Optional[list[str]] = None,
        *,
        check_dns: bool = False,
        dns_resolver: Optional[Callable[[str], list[str]]] = None,
        allow_private_networks: bool = False,
    ) -> None:
        self.allowed_hosts = {h.lower().strip() for h in (allowed_hosts or []) if h.strip()}
        self.check_dns = check_dns
        self.dns_resolver = dns_resolver
        self.allow_private_networks = allow_private_networks

    def _validate_ip(self, ip_str: str) -> None:
        ip = ipaddress.ip_address(ip_str)
        # Recursively check IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            self._validate_ip(str(ip.ipv4_mapped))
            return

        if str(ip).lower() in _BLOCKED_METADATA_HOSTS or ip.is_link_local:
            raise ReadOnlyViolationError(
                f"Access to link-local or cloud metadata IP '{ip_str}' is blocked."
            )

        if self.allow_private_networks:
            return

        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ReadOnlyViolationError(
                f"Access to internal/private/non-public IP '{ip_str}' is blocked."
            )

    def _validate_hostname_and_url(self, method: str, url: str) -> str:
        upper_method = (method or "").upper().strip()
        if upper_method not in _ALLOWED_HTTP_METHODS:
            raise ReadOnlyViolationError(
                f"HTTP method '{upper_method}' is prohibited. Only GET and HEAD are allowed."
            )

        parsed = urlparse(url)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ReadOnlyViolationError(
                f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed."
            )

        if parsed.username is not None or parsed.password is not None:
            raise ReadOnlyViolationError(
                "Embedded credentials in HTTP URLs are prohibited."
            )

        hostname = (parsed.hostname or "").lower().strip().rstrip(".")
        if not hostname:
            raise ReadOnlyViolationError("URL must include a valid hostname.")

        if hostname in _BLOCKED_METADATA_HOSTS:
            raise ReadOnlyViolationError(
                f"Access to cloud metadata host '{hostname}' is blocked."
            )

        if self.allowed_hosts and hostname not in self.allowed_hosts:
            raise ReadOnlyViolationError(
                f"Host '{hostname}' is not in the configured read-only HTTP allowlist."
            )

        is_internal_name = hostname == "localhost" or any(
            hostname.endswith(suffix) for suffix in _INTERNAL_HOST_SUFFIXES
        )
        if is_internal_name and not (self.allow_private_networks and hostname in self.allowed_hosts):
            raise ReadOnlyViolationError(
                f"Access to internal/local hostname '{hostname}' is blocked."
            )

        try:
            # Literal IP check
            ipaddress.ip_address(hostname)
            self._validate_ip(hostname)
        except ValueError:
            pass

        return hostname

    def _resolve_ips(self, hostname: str) -> list[str]:
        if self.dns_resolver is not None:
            try:
                ips = self.dns_resolver(hostname)
            except Exception as exc:
                raise ReadOnlyViolationError(
                    f"DNS resolution failed closed for '{hostname}': {exc}"
                ) from exc
        else:
            try:
                infos = socket.getaddrinfo(hostname, None)
            except socket.gaierror as exc:
                raise ReadOnlyViolationError(
                    f"DNS resolution failed closed for '{hostname}': {exc}"
                ) from exc
            ips = list(dict.fromkeys(info[4][0] for info in infos if info and info[4]))

        if not ips:
            raise ReadOnlyViolationError(
                f"DNS resolution returned no addresses for '{hostname}' (fail-closed)."
            )
        return ips

    def validate_with_dns(self, method: str, url: str) -> list[str]:
        """Validate URL and resolve DNS, ensuring every resolved IP is safe."""
        hostname = self._validate_hostname_and_url(method, url)
        try:
            ip = ipaddress.ip_address(hostname)
            self._validate_ip(str(ip))
            return [str(ip)]
        except ValueError:
            resolved_ips = self._resolve_ips(hostname)
            for ip_str in resolved_ips:
                self._validate_ip(ip_str)
            return resolved_ips

    def validate(self, method: str, url: str) -> None:
        if self.check_dns:
            self.validate_with_dns(method, url)
        else:
            self._validate_hostname_and_url(method, url)


class FilesystemReadOnlyValidator:
    """Restricts file reads strictly within canonicalized allowed root directories."""

    def __init__(
        self,
        allowed_roots: list[Path],
        *,
        reject_symlinks: bool = True,
        max_bytes: int = 2 * 1024 * 1024,
    ) -> None:
        self.allowed_roots = [Path(r).resolve() for r in allowed_roots]
        self.reject_symlinks = reject_symlinks
        self.max_bytes = max_bytes

    @staticmethod
    def _is_link_or_reparse_point(path: Path) -> bool:
        try:
            if path.is_symlink() or os.path.islink(str(path)):
                return True
            lstat_res = os.lstat(str(path))
            if stat.S_ISLNK(lstat_res.st_mode):
                return True
            attrs = getattr(lstat_res, "st_file_attributes", 0)
            if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return False
        return False

    def _is_within_allowed_roots(self, candidate: Path) -> bool:
        for root in self.allowed_roots:
            try:
                candidate.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def _check_symlinks_under_roots(self, raw_path: Path) -> None:
        abs_candidate = Path(os.path.abspath(str(raw_path)))
        current = abs_candidate
        checked: set[str] = set()
        while True:
            key = str(current)
            if key in checked:
                break
            checked.add(key)
            # Stop checking ancestors once we reach an allowed root itself
            # (system temp roots on some platforms may live behind OS aliases).
            if current in self.allowed_roots:
                break
            if self._is_link_or_reparse_point(current):
                raise ReadOnlyViolationError(
                    f"Symbolic link or reparse point traversal is prohibited: '{current}'."
                )
            parent = current.parent
            if parent == current:
                break
            current = parent

    def resolve_and_validate(self, target_path: Path, *, allow_directory: bool = False) -> Path:
        if not self.allowed_roots:
            raise ReadOnlyViolationError("No allowed read-only filesystem roots configured.")

        raw_path = Path(target_path)
        if self.reject_symlinks:
            self._check_symlinks_under_roots(raw_path)

        resolved = Path(os.path.realpath(str(raw_path)))
        if not self._is_within_allowed_roots(resolved):
            raise ReadOnlyViolationError(
                f"Path '{resolved}' is outside all allowed read-only root directories."
            )

        if self.reject_symlinks and self._is_link_or_reparse_point(resolved):
            raise ReadOnlyViolationError(
                f"Symbolic link or reparse point target is prohibited: '{resolved}'."
            )

        if resolved.exists():
            st = os.lstat(str(resolved))
            if allow_directory and stat.S_ISDIR(st.st_mode):
                return resolved
            if stat.S_ISDIR(st.st_mode):
                raise ReadOnlyViolationError(
                    f"Expected a regular file, got directory: '{resolved}'."
                )
            if not stat.S_ISREG(st.st_mode):
                raise ReadOnlyViolationError(
                    f"Non-regular file access is prohibited: '{resolved}'."
                )
            if st.st_size > self.max_bytes:
                raise ReadOnlyViolationError(
                    f"File '{resolved.name}' ({st.st_size} bytes) exceeds maximum read limit "
                    f"({self.max_bytes} bytes)."
                )
        return resolved

    def read_text_readonly(self, target_path: Path, encoding: str = "utf-8") -> str:
        safe_path = self.resolve_and_validate(target_path)
        with open(safe_path, mode="r", encoding=encoding, errors="replace") as handle:
            return handle.read()

    def read_bytes_readonly(self, target_path: Path) -> bytes:
        safe_path = self.resolve_and_validate(target_path)
        with open(safe_path, mode="rb") as handle:
            return handle.read()
