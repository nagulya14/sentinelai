"""Read-only Git (pure-Python .git reader) and optional GitHub REST API connector.

Security note: Local Git inspection uses ZERO shell commands and ZERO subprocess
calls. It reads .git metadata and zlib-compressed loose commit objects directly
through FilesystemReadOnlyValidator.
"""

from __future__ import annotations

import json
import re
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urljoin

import httpx
from pydantic import SecretStr

from sentinelai.connectors.base import (
    BaseEvidenceConnector,
    ConnectorQuery,
    ConnectorResult,
    ConnectorStatus,
)
from sentinelai.schemas import EvidenceSourceType, SourceReliability
from sentinelai.security import (
    FilesystemReadOnlyValidator,
    HTTPReadOnlyValidator,
    ReadOnlyViolationError,
)

_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_COMMIT_TIME_RE = re.compile(r"^(?P<person>.+?)\s+(?P<epoch>\d+)\s+(?P<tz>[+-]\d{4})$")


def _parse_commit_timestamp(person_line: str) -> tuple[str, Optional[datetime]]:
    match = _COMMIT_TIME_RE.match(person_line.strip())
    if not match:
        return person_line.strip(), None
    person = match.group("person").strip()
    epoch = int(match.group("epoch"))
    tz_raw = match.group("tz")
    sign = 1 if tz_raw[0] == "+" else -1
    hours = int(tz_raw[1:3])
    minutes = int(tz_raw[3:5])
    offset = timezone.utc if (hours == 0 and minutes == 0) else timezone(
        sign * (datetime(1970, 1, 1, hours, minutes) - datetime(1970, 1, 1))
    )
    dt = datetime.fromtimestamp(epoch, tz=offset)
    return person, dt


class GitGitHubConnector(BaseEvidenceConnector):
    """Inspects local .git commit history (no shell calls) or GitHub REST API (GET only)."""

    name = "read_git_history"
    description = "Read-only inspection of local Git commit history or GitHub commits API."
    source_type = EvidenceSourceType.GITHUB_REPO

    def __init__(
        self,
        allowed_repo_roots: list[Path],
        *,
        github_token: Optional[SecretStr] = None,
        timeout_seconds: float = 15.0,
        max_redirects: int = 3,
        max_bytes: int = 2 * 1024 * 1024,
        http_transport: Optional[httpx.BaseTransport] = None,
        dns_resolver: Optional[Callable[[str], list[str]]] = None,
    ) -> None:
        super().__init__()
        self.allowed_repo_roots = [Path(r).resolve() for r in allowed_repo_roots]
        self._github_token = github_token
        self.timeout_seconds = timeout_seconds
        self.max_redirects = max_redirects
        self.max_bytes = max_bytes
        self._http_transport = http_transport
        self._dns_resolver = dns_resolver
        self._fs_validator = FilesystemReadOnlyValidator(
            allowed_roots=self.allowed_repo_roots,
            reject_symlinks=True,
            max_bytes=max_bytes,
        )

    def _resolve_ref(self, git_dir: Path, ref_name: str) -> Optional[str]:
        ref_path = git_dir / ref_name
        safe_ref = self._fs_validator.resolve_and_validate(ref_path)
        if safe_ref.exists():
            sha = self._fs_validator.read_text_readonly(safe_ref).strip()
            if _HEX_SHA_RE.match(sha):
                return sha.lower()

        packed_refs = git_dir / "packed-refs"
        safe_packed = self._fs_validator.resolve_and_validate(packed_refs)
        if safe_packed.exists():
            for line in self._fs_validator.read_text_readonly(safe_packed).splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("^"):
                    continue
                parts = line.split(" ", 1)
                if len(parts) == 2 and parts[1].strip() == ref_name and _HEX_SHA_RE.match(parts[0]):
                    return parts[0].lower()
        return None

    def _read_loose_commit(self, git_dir: Path, sha: str) -> Optional[dict[str, Any]]:
        if not _HEX_SHA_RE.match(sha):
            return None
        obj_path = git_dir / "objects" / sha[:2] / sha[2:]
        safe_obj = self._fs_validator.resolve_and_validate(obj_path)
        if not safe_obj.exists():
            return None
        compressed = self._fs_validator.read_bytes_readonly(safe_obj)
        raw = zlib.decompress(compressed)
        header_end = raw.find(b"\x00")
        if header_end == -1:
            return None
        header = raw[:header_end].decode("ascii", errors="replace")
        if not header.startswith("commit "):
            return None
        body = raw[header_end + 1 :].decode("utf-8", errors="replace")
        if "\n\n" in body:
            meta_block, message = body.split("\n\n", 1)
        else:
            meta_block, message = body, ""

        parents: list[str] = []
        author = ""
        committer = ""
        committed_at: Optional[datetime] = None
        for line in meta_block.splitlines():
            if line.startswith("parent "):
                parents.append(line[len("parent ") :].strip())
            elif line.startswith("author "):
                author, _ = _parse_commit_timestamp(line[len("author ") :])
            elif line.startswith("committer "):
                committer, committed_at = _parse_commit_timestamp(line[len("committer ") :])

        return {
            "sha": sha,
            "parents": parents,
            "author": author,
            "committer": committer,
            "committed_at": committed_at,
            "message": message.strip(),
        }

    def _collect_local_git(self, query: ConnectorQuery, started: float) -> ConnectorResult:
        if not self.allowed_repo_roots:
            return self._unavailable_result(
                query=query,
                source_identifier="git_repo:unconfigured",
                reason="No allowed_readonly_file_roots configured for local Git connector.",
                diagnostic_impact="Cannot inspect recent local repository commits.",
                started_at=started,
            )

        target = query.target.strip()
        if not target:
            return self._unavailable_result(
                query=query,
                source_identifier="git_repo:unspecified",
                reason="No local repository path provided in query.target.",
                diagnostic_impact="Commit history evidence not collected.",
                started_at=started,
            )

        repo_path = self._fs_validator.resolve_and_validate(Path(target), allow_directory=True)
        git_dir = self._fs_validator.resolve_and_validate(repo_path / ".git", allow_directory=True)
        if not git_dir.exists():
            return self._unavailable_result(
                query=query,
                source_identifier=str(target),
                reason=f"No .git directory found at '{repo_path.name}'.",
                diagnostic_impact="Cannot correlate incident with recent commits.",
                started_at=started,
            )

        head_file = self._fs_validator.resolve_and_validate(git_dir / "HEAD")
        if not head_file.exists():
            return self._unavailable_result(
                query=query,
                source_identifier=f"{repo_path.name}/.git/HEAD",
                reason=".git/HEAD file not found.",
                diagnostic_impact="Cannot determine repository HEAD commit.",
                started_at=started,
            )

        head_content = self._fs_validator.read_text_readonly(head_file).strip()
        branch = "detached"
        head_sha: Optional[str] = None
        if head_content.startswith("ref: "):
            ref_name = head_content[len("ref: ") :].strip()
            branch = ref_name
            head_sha = self._resolve_ref(git_dir, ref_name)
        elif _HEX_SHA_RE.match(head_content):
            head_sha = head_content.lower()

        if not head_sha:
            return self._unavailable_result(
                query=query,
                source_identifier=f"{repo_path.name}/.git",
                reason="Could not resolve HEAD commit SHA from refs or packed-refs.",
                diagnostic_impact="Repository has no readable commit history.",
                started_at=started,
            )

        max_commits = min(query.max_items, 20)
        items = []
        notes: list[str] = []
        queue = [head_sha]
        visited: set[str] = set()

        while queue and len(items) < max_commits:
            current_sha = queue.pop(0)
            if current_sha in visited:
                continue
            visited.add(current_sha)
            commit = self._read_loose_commit(git_dir, current_sha)
            if commit is None:
                notes.append(
                    f"Commit object {current_sha[:12]} unavailable as loose object (may be packed)."
                )
                continue
            items.append(
                self._build_evidence(
                    query=query,
                    source_identifier=f"{repo_path.name}#commit={current_sha[:12]}",
                    raw_content=json.dumps(
                        {
                            "sha": commit["sha"],
                            "branch": branch,
                            "author": commit["author"],
                            "committer": commit["committer"],
                            "message": commit["message"],
                            "parents": commit["parents"],
                        },
                        indent=2,
                    ),
                    source_reliability=SourceReliability.HIGH,
                    original_timestamp=commit["committed_at"],
                    metadata={
                        "repo_name": repo_path.name,
                        "branch": branch,
                        "commit_sha": commit["sha"],
                        "read_method": "pure_python_git_objects_no_shell",
                    },
                )
            )
            for parent_sha in commit["parents"]:
                if parent_sha not in visited:
                    queue.append(parent_sha)

        status = ConnectorStatus.SUCCESS if items else ConnectorStatus.UNAVAILABLE
        unavailable = []
        if not items:
            return self._unavailable_result(
                query=query,
                source_identifier=f"{repo_path.name}/.git",
                reason="; ".join(notes) or "No loose commit objects readable.",
                diagnostic_impact="Packed-only Git objects are not parsed without git pack index support.",
                started_at=started,
            )
        if notes:
            status = ConnectorStatus.PARTIAL

        return ConnectorResult(
            connector_name=self.name,
            source_type=self.source_type,
            status=status,
            evidence_items=items,
            unavailable_sources=unavailable,
            error_message="; ".join(notes) if notes else None,
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            provenance=self._provenance_for(query),
        )

    def _collect_github_api(self, query: ConnectorQuery, started: float) -> ConnectorResult:
        repo = query.target.strip().strip("/")
        if not repo or "/" not in repo:
            return self._unavailable_result(
                query=query,
                source_identifier="github_api:unspecified",
                reason="Expected GitHub target in 'owner/repo' format.",
                diagnostic_impact="Cannot query GitHub commits API.",
                started_at=started,
            )

        if self._github_token is None or not self._github_token.get_secret_value().strip():
            return self._unavailable_result(
                query=query,
                source_identifier=f"github:{repo}",
                reason="GITHUB_TOKEN is not configured; live GitHub API integration unavailable.",
                diagnostic_impact="Cannot verify remote GitHub commit history or pull requests.",
                started_at=started,
            )

        validator = HTTPReadOnlyValidator(
            allowed_hosts=["api.github.com"],
            check_dns=True,
            dns_resolver=self._dns_resolver,
            allow_private_networks=False,
        )
        per_page = min(query.max_items, 20)
        url = f"https://api.github.com/repos/{repo}/commits?per_page={per_page}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._github_token.get_secret_value()}",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=self.timeout_seconds,
                transport=self._http_transport,
            ) as client:
                current_url = url
                response: Optional[httpx.Response] = None
                for hop in range(self.max_redirects + 1):
                    validator.validate("GET", current_url)
                    response = client.get(current_url, headers=headers)
                    if response.status_code in {301, 302, 303, 307, 308}:
                        if hop >= self.max_redirects:
                            raise ReadOnlyViolationError("Exceeded maximum HTTP redirect hops.")
                        location = response.headers.get("location")
                        if not location:
                            break
                        current_url = urljoin(current_url, location)
                        continue
                    break
        except ReadOnlyViolationError:
            raise
        except httpx.HTTPError as exc:
            return self._unavailable_result(
                query=query,
                source_identifier=f"github:{repo}",
                reason=f"GitHub API request failed: {type(exc).__name__}",
                diagnostic_impact="Remote GitHub commit history could not be retrieved.",
                started_at=started,
            )

        if response is None or response.status_code != 200:
            code = response.status_code if response is not None else "no_response"
            return self._unavailable_result(
                query=query,
                source_identifier=f"github:{repo}",
                reason=f"GitHub API returned HTTP {code}.",
                diagnostic_impact="Remote GitHub commit history unavailable for correlation.",
                started_at=started,
            )

        if len(response.content) > self.max_bytes:
            return self._unavailable_result(
                query=query,
                source_identifier=f"github:{repo}",
                reason="GitHub API response exceeded configured size limit.",
                diagnostic_impact="Oversized commit response skipped safely.",
                started_at=started,
            )

        try:
            commits = response.json()
        except ValueError:
            return self._unavailable_result(
                query=query,
                source_identifier=f"github:{repo}",
                reason="GitHub API returned malformed JSON.",
                diagnostic_impact="Remote commit evidence unavailable.",
                started_at=started,
            )

        items = []
        for entry in (commits if isinstance(commits, list) else [])[: query.max_items]:
            sha = str(entry.get("sha", ""))
            commit_obj = entry.get("commit", {}) or {}
            author_obj = commit_obj.get("author", {}) or {}
            items.append(
                self._build_evidence(
                    query=query,
                    source_identifier=f"github:{repo}#commit={sha[:12]}",
                    raw_content=json.dumps(
                        {
                            "sha": sha,
                            "author": author_obj.get("name", "unknown"),
                            "date": author_obj.get("date"),
                            "message": commit_obj.get("message", ""),
                        },
                        indent=2,
                    ),
                    source_reliability=SourceReliability.HIGH,
                    metadata={"repo": repo, "commit_sha": sha, "source_mode": "github_api"},
                )
            )

        return ConnectorResult(
            connector_name=self.name,
            source_type=self.source_type,
            status=ConnectorStatus.SUCCESS,
            evidence_items=items,
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            provenance=self._provenance_for(query),
        )

    def collect(self, query: ConnectorQuery) -> ConnectorResult:
        started = time.perf_counter()
        mode = str(query.parameters.get("mode", "local_git")).strip().lower()
        if mode == "github_api":
            return self._collect_github_api(query, started)
        if mode == "local_git":
            return self._collect_local_git(query, started)
        raise ReadOnlyViolationError(
            f"Unsupported git connector mode '{mode}'. Allowed: 'local_git', 'github_api'."
        )
