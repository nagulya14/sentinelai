"""Phase 2 FastAPI ingestion and read-only incident retrieval endpoints.

Strictly advisory-only: NO remediation, deployment, or write-to-target endpoints exist.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile, status
from fastapi.responses import JSONResponse, PlainTextResponse

from sentinelai.approval import (
    ApprovalAuthError,
    ApprovalConfigError,
    ApprovalIntegrityError,
    ApprovalSubmissionRequest,
    ApprovalWorkflowError,
    HumanApprovalService,
)
from sentinelai.config import Settings
from sentinelai.connectors import (
    ApplicationLogConnector,
    ConfigInfraConnector,
    ConnectorRegistry,
    GCPReadOnlyConnector,
    GitGitHubConnector,
    RestApiConnector,
    SQLReadOnlyConnector,
    UploadedFileConnector,
)
from sentinelai.ingestion import (
    IncidentIngestionError,
    IncidentIngestionService,
    IncidentPayloadTooLargeError,
    ManualIncidentRequest,
)
from sentinelai.llm import BaseLLMProvider
from sentinelai.orchestrator import InvestigationOrchestrator
from sentinelai.reporting import ApprovalPackageBuilder
from sentinelai.schemas import ApprovalPackage, IncidentSignal, InputChannel
from sentinelai.storage import SentinelDatabase


def _build_default_registry(cfg: Settings, db: SentinelDatabase) -> ConnectorRegistry:
    file_roots = [Path(p) for p in cfg.allowed_readonly_file_roots]
    db_roots = [Path(p) for p in cfg.allowed_readonly_sql_databases]
    reg = ConnectorRegistry(db=db)
    reg.register(UploadedFileConnector(cfg.uploads_dir, max_bytes=cfg.max_connector_read_bytes))
    reg.register(ApplicationLogConnector(file_roots, max_bytes=cfg.max_connector_read_bytes))
    reg.register(ConfigInfraConnector(file_roots, max_bytes=cfg.max_connector_read_bytes))
    reg.register(SQLReadOnlyConnector(db_roots, max_rows=cfg.max_sql_rows))
    reg.register(
        GitGitHubConnector(
            file_roots,
            github_token=cfg.github_token,
            timeout_seconds=cfg.tool_timeout_seconds,
            max_redirects=cfg.max_http_redirects,
            max_bytes=cfg.max_connector_read_bytes,
        )
    )
    reg.register(
        RestApiConnector(
            allowed_hosts=cfg.allowed_readonly_http_hosts,
            timeout_seconds=cfg.tool_timeout_seconds,
            max_redirects=cfg.max_http_redirects,
            max_bytes=cfg.max_connector_read_bytes,
        )
    )
    reg.register(
        GCPReadOnlyConnector(
            project_id=cfg.gcp_project_id,
            credentials_path=cfg.google_application_credentials,
            allowed_export_roots=file_roots,
            max_bytes=cfg.max_connector_read_bytes,
        )
    )
    return reg


def create_app(
    settings: Optional[Settings] = None,
    db: Optional[SentinelDatabase] = None,
    *,
    connector_registry: Optional[ConnectorRegistry] = None,
    llm_provider: Optional[BaseLLMProvider] = None,
) -> FastAPI:
    """Create the SentinelAI FastAPI application."""
    cfg = settings or Settings()
    database = db or SentinelDatabase(cfg.db_path)
    ingestion = IncidentIngestionService(db=database, settings=cfg)
    registry = connector_registry or _build_default_registry(cfg, database)
    orchestrator = InvestigationOrchestrator(
        db=database,
        settings=cfg,
        connector_registry=registry,
        llm_provider=llm_provider,
    )
    approval_service = HumanApprovalService(db=database, settings=cfg)
    package_builder = ApprovalPackageBuilder()

    app = FastAPI(
        title="SentinelAI API",
        version="0.6.0",
        description=(
            "Advisory-only AI Agentic Incident Intelligence Platform. "
            "Human approval records governance decisions only; no remediation execution endpoints exist."
        ),
    )
    app.state.settings = cfg
    app.state.db = database
    app.state.ingestion = ingestion
    app.state.orchestrator = orchestrator
    app.state.approval_service = approval_service

    @app.exception_handler(Exception)
    async def redacted_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        # Never leak stack traces, env vars, or secret details in HTTP 500 responses.
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error (sensitive details redacted)."},
        )

    @app.get("/health")
    def health() -> dict[str, Any]:
        chain_ok, chain_issues = database.verify_audit_chain()
        return {
            "status": "ok",
            "advisory_only": True,
            "audit_chain_valid": chain_ok,
            "audit_chain_issues": chain_issues,
            "config": cfg.safe_summary(),
        }

    @app.post("/api/v1/incidents/manual", status_code=status.HTTP_201_CREATED)
    def submit_manual_incident(payload: ManualIncidentRequest) -> dict[str, Any]:
        result = ingestion.submit_manual(payload)
        return result.model_dump(mode="json")

    @app.post("/api/v1/incidents/upload", status_code=status.HTTP_201_CREATED)
    async def submit_upload_incident(
        file: UploadFile = File(...),
        title: Optional[str] = Form(default=None),
        description: Optional[str] = Form(default=None),
        source_system: str = Form(default="file_upload"),
        environment: str = Form(default="production"),
    ) -> dict[str, Any]:
        raw_bytes = await file.read(cfg.max_upload_bytes + 1)
        try:
            result = ingestion.submit_file_upload(
                filename=file.filename or "",
                content_bytes=raw_bytes,
                title=title,
                description=description,
                source_system=source_system,
                environment=environment,
            )
        except IncidentPayloadTooLargeError as exc:
            raise HTTPException(
                status_code=413,
                detail=str(exc),
            ) from exc
        except IncidentIngestionError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
        return result.model_dump(mode="json")

    @app.post("/api/v1/incidents/webhook", status_code=status.HTTP_201_CREATED)
    async def submit_webhook_incident(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Malformed JSON body: {exc}",
            ) from exc
        try:
            result = ingestion.submit_webhook(
                body,
                headers=dict(request.headers),
            )
        except IncidentIngestionError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
        return result.model_dump(mode="json")

    @app.get("/api/v1/overview")
    def get_overview() -> dict[str, Any]:
        incidents = database.list_incidents(limit=500)
        severity_dist: dict[str, int] = {}
        status_dist: dict[str, int] = {}
        domain_dist: dict[str, int] = {}
        genuine_count = 0
        false_alarm_count = 0
        inconclusive_count = 0
        pending_items: list[dict[str, Any]] = []
        recent_items: list[dict[str, Any]] = []

        for inc in incidents:
            inc_id = inc["incident_id"]
            st_val = inc["status"]
            status_dist[st_val] = status_dist.get(st_val, 0) + 1
            inv = database.get_investigation_state(inc_id)
            detection = (inv or {}).get("detection") or {}
            audit_rep = (inv or {}).get("audit_report") or {}
            pkg = (inv or {}).get("approval_package") or {}
            diag = (inv or {}).get("diagnosis") or {}

            verdict = detection.get("verdict")
            severity = detection.get("severity")
            domain = diag.get("failure_domain") or detection.get("failure_domain")
            approval_status = pkg.get("human_approval_status") if pkg else None

            if verdict == "genuine_incident":
                genuine_count += 1
            elif verdict == "false_alarm" or st_val == "false_positive":
                false_alarm_count += 1
            elif verdict == "inconclusive" or st_val == "inconclusive":
                inconclusive_count += 1

            if severity:
                severity_dist[severity] = severity_dist.get(severity, 0) + 1
            if domain:
                domain_dist[domain] = domain_dist.get(domain, 0) + 1

            if pkg and (approval_status == "pending" or st_val == "awaiting_approval"):
                pending_items.append(
                    {
                        "incident_id": inc_id,
                        "title": inc["title"],
                        "severity": severity or "unknown",
                        "failure_domain": domain or "unknown",
                        "package_id": pkg.get("package_id"),
                        "diagnosis_status": diag.get("diagnosis_status") or pkg.get("diagnosis_status"),
                        "audit_outcome": audit_rep.get("overall_outcome"),
                        "generated_at": pkg.get("generated_at"),
                    }
                )

            if len(recent_items) < 20:
                recent_items.append(
                    {
                        "incident_id": inc_id,
                        "title": inc["title"],
                        "input_channel": inc["input_channel"],
                        "status": st_val,
                        "verdict": verdict or "pending",
                        "severity": severity or "pending",
                        "failure_domain": domain or "pending",
                        "approval_status": approval_status or "n/a",
                        "received_at": inc["received_at"],
                    }
                )

        chain_ok, chain_issues = database.verify_audit_chain()
        return {
            "total_incidents": len(incidents),
            "genuine_incidents": genuine_count,
            "false_alarms": false_alarm_count,
            "inconclusive_incidents": inconclusive_count,
            "pending_approvals": len(pending_items),
            "severity_distribution": severity_dist,
            "status_distribution": status_dist,
            "domain_distribution": domain_dist,
            "pending_approval_items": pending_items,
            "recent_incidents": recent_items,
            "audit_chain_valid": chain_ok,
            "audit_chain_issues": chain_issues,
            "runtime_mode": cfg.safe_summary()["resolved_runtime_mode"],
            "advisory_only": True,
        }

    @app.get("/api/v1/incidents/{incident_id}/investigation")
    def get_incident_investigation_bundle(incident_id: str) -> dict[str, Any]:
        incident = database.get_incident(incident_id)
        if incident is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Incident '{incident_id}' not found.",
            )
        inv_state = database.get_investigation_state(incident_id)
        evidence = [
            e.model_dump(mode="json")
            for e in database.get_evidence_for_incident(incident_id)
        ]
        unavailable = [
            u.model_dump(mode="json")
            for u in database.get_unavailable_sources(incident_id)
        ]
        approvals = [
            d.model_dump(mode="json")
            for d in database.get_approval_decisions(incident_id)
        ]
        audit_events = [
            a.model_dump(mode="json")
            for a in database.get_audit_events(incident_id)
        ]
        return {
            "incident": incident,
            "investigation": inv_state,
            "evidence_items": evidence,
            "unavailable_sources": unavailable,
            "approvals": approvals,
            "audit_events": audit_events,
            "advisory_only": True,
        }

    @app.get("/api/v1/incidents")
    def list_incidents(limit: int = 100) -> dict[str, Any]:
        bounded_limit = max(1, min(limit, 500))
        items = database.list_incidents(limit=bounded_limit)
        return {"count": len(items), "incidents": items}

    @app.get("/api/v1/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict[str, Any]:
        incident = database.get_incident(incident_id)
        if incident is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Incident '{incident_id}' not found.",
            )
        evidence = [e.model_dump(mode="json") for e in database.get_evidence_for_incident(incident_id)]
        unavailable = [u.model_dump(mode="json") for u in database.get_unavailable_sources(incident_id)]
        return {
            "incident": incident,
            "evidence_items": evidence,
            "unavailable_sources": unavailable,
        }

    @app.post("/api/v1/incidents/{incident_id}/investigate")
    def investigate_incident(incident_id: str) -> dict[str, Any]:
        inc_row = database.get_incident(incident_id)
        if inc_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Incident '{incident_id}' not found.",
            )
        signal = IncidentSignal(
            incident_id=inc_row["incident_id"],
            title=inc_row["title"],
            description=inc_row["description"],
            source_system=inc_row["source_system"],
            input_channel=InputChannel(inc_row["input_channel"]),
            observed_at=(
                datetime.fromisoformat(inc_row["observed_at"])
                if inc_row["observed_at"]
                else None
            ),
            received_at=datetime.fromisoformat(inc_row["received_at"]),
            raw_payload=inc_row["raw_payload"],
            affected_service_hints=inc_row["affected_service_hints"],
            environment=inc_row["environment"],
            metadata=inc_row["metadata"],
            uploaded_file_paths=inc_row["uploaded_file_paths"],
        )
        result = orchestrator.run_level2_workflow(signal, export_artifacts=True)
        return {
            "incident_id": result.incident_id,
            "final_status": result.final_status.value,
            "state_history": result.state_history,
            "package_id": result.approval_package.package_id if result.approval_package else None,
            "advisory_only": True,
            "runtime_mode": result.usage_metadata.runtime_mode,
        }

    @app.get("/api/v1/incidents/{incident_id}/approval-package")
    def get_approval_package(incident_id: str) -> dict[str, Any]:
        inv_state = database.get_investigation_state(incident_id)
        if inv_state is None or not inv_state.get("approval_package"):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No approval package found for incident '{incident_id}'.",
            )
        pkg = ApprovalPackage.model_validate(inv_state["approval_package"])
        return pkg.model_dump(mode="json")

    @app.get("/api/v1/incidents/{incident_id}/approval-report", response_class=PlainTextResponse)
    def get_approval_report(incident_id: str) -> PlainTextResponse:
        inv_state = database.get_investigation_state(incident_id)
        if inv_state is None or not inv_state.get("approval_package"):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No approval report found for incident '{incident_id}'.",
            )
        pkg = ApprovalPackage.model_validate(inv_state["approval_package"])
        markdown = package_builder.render_markdown_report(pkg)
        return PlainTextResponse(content=markdown, media_type="text/markdown; charset=utf-8")

    @app.get("/api/v1/incidents/{incident_id}/reasoning-trace")
    def get_reasoning_trace(incident_id: str) -> dict[str, Any]:
        inv_state = database.get_investigation_state(incident_id)
        if inv_state is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No investigation found for incident '{incident_id}'.",
            )
        trace = inv_state.get("reasoning_trace") or []
        return {"incident_id": incident_id, "count": len(trace), "reasoning_trace": trace}

    @app.post("/api/v1/incidents/{incident_id}/approval", status_code=status.HTTP_201_CREATED)
    def submit_human_approval(
        incident_id: str,
        payload: ApprovalSubmissionRequest,
        x_approval_token: Optional[str] = Header(default=None, alias="X-Approval-Token"),
    ) -> dict[str, Any]:
        try:
            decision = approval_service.record_decision(
                incident_id,
                payload,
                provided_token=x_approval_token,
            )
        except ApprovalConfigError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(exc),
            ) from exc
        except ApprovalAuthError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc
        except ApprovalIntegrityError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        except ApprovalWorkflowError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        return {
            "decision": decision.model_dump(mode="json"),
            "execution_authorized": False,
            "notice": (
                "Human governance decision recorded. SentinelAI does NOT execute "
                "remediation or modify investigated systems."
            ),
        }

    @app.get("/api/v1/incidents/{incident_id}/approvals")
    def list_approvals(incident_id: str) -> dict[str, Any]:
        decisions = [d.model_dump(mode="json") for d in database.get_approval_decisions(incident_id)]
        return {"incident_id": incident_id, "count": len(decisions), "approvals": decisions}

    return app
