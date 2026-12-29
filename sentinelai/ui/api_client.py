"""Typed HTTP client used by the Streamlit SRE dashboard to talk to FastAPI.

Includes HTTP/1.1 keep-alive connection pooling and a short 15-second GET read cache
(live HTTP mode only; automatically invalidated on every mutating POST) to eliminate
duplicate sidebar/page requests and keep navigation snappy.
"""

from __future__ import annotations

from datetime import datetime, timezone
import threading
import time
from typing import Any, Optional

import httpx


class ApiClientError(RuntimeError):
    """Raised when the SentinelAI backend API returns an error or is unreachable."""

    def __init__(self, message: str, *, status_code: Optional[int] = None, detail: str = "") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.detail = detail or message


class SentinelApiClient:
    """Thin typed client wrapping SentinelAI's FastAPI backend (never logs secrets/tokens)."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        timeout: float = 30.0,
        transport: Optional[httpx.BaseTransport] = None,
        cache_ttl_seconds: Optional[float] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._transport = transport
        # Live HTTP mode defaults to a 15s deduplication TTL; MockTransport tests stay uncached.
        self._cache_ttl = (
            (15.0 if transport is None else 0.0)
            if cache_ttl_seconds is None
            else max(0.0, float(cache_ttl_seconds))
        )
        self._lock = threading.Lock()
        self._get_cache: dict[tuple[str, tuple[tuple[str, str], ...]], tuple[float, Any]] = {}
        self._shared_client: Optional[httpx.Client] = None
        self.last_sync_at: Optional[datetime] = None
        self.last_sync_monotonic: Optional[float] = None
        self.last_error: Optional[str] = None

    def get_sync_status(self) -> dict[str, Any]:
        """Return actual backend sync timestamp, age, and last error (never fabricated)."""
        with self._lock:
            last_at = self.last_sync_at
            last_mono = self.last_sync_monotonic
            last_err = self.last_error
        age = max(0.0, time.monotonic() - last_mono) if last_mono is not None else None
        return {
            "last_sync_at": last_at,
            "age_seconds": age,
            "last_error": last_err,
        }

    def _record_success(self) -> None:
        with self._lock:
            self.last_sync_at = datetime.now(timezone.utc)
            self.last_sync_monotonic = time.monotonic()
            self.last_error = None

    def _record_error(self, message: str) -> None:
        with self._lock:
            self.last_error = message

    def _get_client(self) -> httpx.Client:
        with self._lock:
            if self._shared_client is None or self._shared_client.is_closed:
                self._shared_client = httpx.Client(
                    base_url=self.base_url,
                    timeout=self.timeout,
                    transport=self._transport,
                    limits=httpx.Limits(max_keepalive_connections=10, max_connections=20),
                )
            return self._shared_client

    def invalidate_cache(self) -> None:
        """Clear cached GET responses (called automatically on all POST mutations)."""
        with self._lock:
            self._get_cache.clear()

    def close(self) -> None:
        """Close the pooled HTTP client."""
        with self._lock:
            if self._shared_client is not None and not self._shared_client.is_closed:
                self._shared_client.close()
            self._shared_client = None

    @staticmethod
    def _extract_detail(response: httpx.Response) -> str:
        try:
            body = response.json()
            if isinstance(body, dict) and "detail" in body:
                return str(body["detail"])
        except ValueError:
            pass
        return response.text[:300] or f"HTTP {response.status_code}"

    @staticmethod
    def _cache_key(path: str, params: Optional[dict[str, Any]]) -> tuple[str, tuple[tuple[str, str], ...]]:
        items = tuple(sorted((str(k), str(v)) for k, v in (params or {}).items()))
        return (path, items)

    def _request_json(
        self,
        method: str,
        path: str,
        **kwargs: Any,
    ) -> dict[str, Any]:
        is_get = method.upper() == "GET"
        use_cache = is_get and self._cache_ttl > 0.0 and "headers" not in kwargs
        key = self._cache_key(path, kwargs.get("params")) if use_cache else None

        if use_cache and key is not None:
            now = time.monotonic()
            with self._lock:
                cached = self._get_cache.get(key)
                if cached is not None and (now - cached[0]) < self._cache_ttl:
                    return cached[1]

        if not is_get:
            self.invalidate_cache()

        try:
            client = self._get_client()
            response = client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            self._record_error(f"{type(exc).__name__}: {exc}")
            raise ApiClientError(
                f"Cannot reach SentinelAI API at {self.base_url}: {type(exc).__name__}",
                detail=str(exc),
            ) from exc

        if response.status_code >= 400:
            detail = self._extract_detail(response)
            self._record_error(f"HTTP {response.status_code}: {detail}")
            raise ApiClientError(
                f"API error {response.status_code}: {detail}",
                status_code=response.status_code,
                detail=detail,
            )
        data = response.json()
        self._record_success()

        if use_cache and key is not None:
            with self._lock:
                self._get_cache[key] = (time.monotonic(), data)
        elif not is_get:
            self.invalidate_cache()

        return data

    def _request_text(self, method: str, path: str, **kwargs: Any) -> str:
        is_get = method.upper() == "GET"
        use_cache = is_get and self._cache_ttl > 0.0 and "headers" not in kwargs
        key = self._cache_key(f"TEXT:{path}", kwargs.get("params")) if use_cache else None

        if use_cache and key is not None:
            now = time.monotonic()
            with self._lock:
                cached = self._get_cache.get(key)
                if cached is not None and (now - cached[0]) < self._cache_ttl:
                    return cached[1]

        try:
            client = self._get_client()
            response = client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            self._record_error(f"{type(exc).__name__}: {exc}")
            raise ApiClientError(
                f"Cannot reach SentinelAI API at {self.base_url}: {type(exc).__name__}",
                detail=str(exc),
            ) from exc

        if response.status_code >= 400:
            detail = self._extract_detail(response)
            self._record_error(f"HTTP {response.status_code}: {detail}")
            raise ApiClientError(
                f"API error {response.status_code}: {detail}",
                status_code=response.status_code,
                detail=detail,
            )
        text = response.text
        self._record_success()

        if use_cache and key is not None:
            with self._lock:
                self._get_cache[key] = (time.monotonic(), text)
        return text

    def health(self) -> dict[str, Any]:
        return self._request_json("GET", "/health")

    def get_overview(self) -> dict[str, Any]:
        return self._request_json("GET", "/api/v1/overview")

    def list_incidents(self, limit: int = 100) -> dict[str, Any]:
        return self._request_json("GET", "/api/v1/incidents", params={"limit": limit})

    def get_incident_bundle(self, incident_id: str) -> dict[str, Any]:
        return self._request_json("GET", f"/api/v1/incidents/{incident_id}/investigation")

    def submit_manual(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request_json("POST", "/api/v1/incidents/manual", json=payload)

    def submit_file_upload(
        self,
        filename: str,
        content_bytes: bytes,
        *,
        title: Optional[str] = None,
        description: Optional[str] = None,
        source_system: str = "file_upload",
        environment: str = "production",
    ) -> dict[str, Any]:
        data: dict[str, str] = {
            "source_system": source_system,
            "environment": environment,
        }
        if title:
            data["title"] = title
        if description:
            data["description"] = description
        files = {"file": (filename, content_bytes, "application/octet-stream")}
        return self._request_json("POST", "/api/v1/incidents/upload", files=files, data=data)

    def submit_webhook(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request_json("POST", "/api/v1/incidents/webhook", json=payload)

    def run_investigation(self, incident_id: str) -> dict[str, Any]:
        return self._request_json("POST", f"/api/v1/incidents/{incident_id}/investigate")

    def get_approval_package(self, incident_id: str) -> dict[str, Any]:
        return self._request_json("GET", f"/api/v1/incidents/{incident_id}/approval-package")

    def get_approval_report(self, incident_id: str) -> str:
        return self._request_text("GET", f"/api/v1/incidents/{incident_id}/approval-report")

    def get_reasoning_trace(self, incident_id: str) -> dict[str, Any]:
        return self._request_json("GET", f"/api/v1/incidents/{incident_id}/reasoning-trace")

    def submit_approval(
        self,
        incident_id: str,
        *,
        decision: str,
        reviewer_id: str,
        reviewer_role: str,
        comment: str,
        approval_token: str,
        expected_package_sha256: Optional[str] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "decision": decision,
            "reviewer_id": reviewer_id,
            "reviewer_role": reviewer_role,
            "comment": comment,
        }
        if expected_package_sha256:
            payload["expected_package_sha256"] = expected_package_sha256
        return self._request_json(
            "POST",
            f"/api/v1/incidents/{incident_id}/approval",
            headers={"X-Approval-Token": approval_token},
            json=payload,
        )

    def list_approvals(self, incident_id: str) -> dict[str, Any]:
        return self._request_json("GET", f"/api/v1/incidents/{incident_id}/approvals")
