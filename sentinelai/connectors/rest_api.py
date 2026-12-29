"""Read-only REST API connector with hardened SSRF and redirect-hop re-validation."""

from __future__ import annotations

import time
from typing import Callable, Optional
from urllib.parse import urljoin

import httpx

from sentinelai.connectors.base import (
    BaseEvidenceConnector,
    ConnectorQuery,
    ConnectorResult,
    ConnectorStatus,
)
from sentinelai.schemas import EvidenceSourceType, SourceReliability
from sentinelai.security import HTTPReadOnlyValidator, ReadOnlyViolationError


class RestApiConnector(BaseEvidenceConnector):
    """Performs strictly GET/HEAD requests with DNS-to-IP SSRF checks on every redirect hop."""

    name = "query_rest_api_readonly"
    description = "Read-only GET/HEAD REST API evidence fetcher with SSRF & redirect protection."
    source_type = EvidenceSourceType.REST_API

    def __init__(
        self,
        allowed_hosts: Optional[list[str]] = None,
        *,
        timeout_seconds: float = 15.0,
        max_redirects: int = 3,
        max_bytes: int = 2 * 1024 * 1024,
        check_dns: bool = True,
        dns_resolver: Optional[Callable[[str], list[str]]] = None,
        allow_private_networks: bool = False,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        super().__init__()
        self.validator = HTTPReadOnlyValidator(
            allowed_hosts=allowed_hosts,
            check_dns=check_dns,
            dns_resolver=dns_resolver,
            allow_private_networks=allow_private_networks,
        )
        self.timeout_seconds = timeout_seconds
        self.max_redirects = max_redirects
        self.max_bytes = max_bytes
        self._transport = transport

    def collect(self, query: ConnectorQuery) -> ConnectorResult:
        started = time.perf_counter()
        url = query.target.strip()
        if not url:
            return self._unavailable_result(
                query=query,
                source_identifier="rest_api:unspecified",
                reason="No URL provided in query.target.",
                diagnostic_impact="REST API status/telemetry evidence not collected.",
                started_at=started,
            )

        method = str(query.parameters.get("method", "GET")).upper().strip()
        # Validate method and initial URL (including DNS check) BEFORE opening any request
        self.validator.validate(method, url)

        raw_headers = query.parameters.get("headers")
        headers: dict[str, str] = {}
        if isinstance(raw_headers, dict):
            headers = {str(k): str(v) for k, v in raw_headers.items()}

        redirect_chain: list[str] = []
        current_url = url

        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=self.timeout_seconds,
                transport=self._transport,
            ) as client:
                response: Optional[httpx.Response] = None
                for hop in range(self.max_redirects + 1):
                    # Re-validate every single hop against allowlist, metadata, private IPs & DNS
                    self.validator.validate(method, current_url)
                    response = client.request(method, current_url, headers=headers)
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if not location:
                            break
                        if hop >= self.max_redirects:
                            raise ReadOnlyViolationError(
                                f"Redirect limit exceeded (max {self.max_redirects} hops)."
                            )
                        next_url = urljoin(current_url, location)
                        # Validate redirect target immediately before requesting it
                        self.validator.validate(method, next_url)
                        redirect_chain.append(next_url)
                        current_url = next_url
                        continue
                    break
        except ReadOnlyViolationError:
            raise
        except httpx.HTTPError as exc:
            return self._unavailable_result(
                query=query,
                source_identifier=url,
                reason=f"HTTP request failed: {type(exc).__name__}",
                diagnostic_impact="Target REST endpoint was unreachable during investigation.",
                started_at=started,
            )

        if response is None:
            return self._unavailable_result(
                query=query,
                source_identifier=url,
                reason="No HTTP response received.",
                diagnostic_impact="REST API evidence unavailable.",
                started_at=started,
            )

        body_bytes = response.content
        if len(body_bytes) > self.max_bytes:
            raise ReadOnlyViolationError(
                f"HTTP response size ({len(body_bytes)} bytes) exceeds max limit "
                f"({self.max_bytes} bytes)."
            )

        body_text = body_bytes.decode("utf-8", errors="replace")
        item = self._build_evidence(
            query=query,
            source_identifier=f"{method} {current_url}",
            raw_content=body_text if method == "GET" else f"HEAD status={response.status_code}",
            source_reliability=SourceReliability.MEDIUM,
            metadata={
                "initial_url": url,
                "final_url": current_url,
                "method": method,
                "status_code": response.status_code,
                "redirect_chain": redirect_chain,
                "content_type": response.headers.get("content-type", ""),
            },
        )

        return ConnectorResult(
            connector_name=self.name,
            source_type=self.source_type,
            status=ConnectorStatus.SUCCESS,
            evidence_items=[item],
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            provenance=self._provenance_for(query),
        )
