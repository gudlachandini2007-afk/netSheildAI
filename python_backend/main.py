"""
NetShield's optional Python web API.

Beginner overview:
- FastAPI receives HTTP requests from a frontend or another app.
- Pydantic classes describe and validate the JSON request fields.
- Each route calls agent_engine.py to make a security decision.
- The route returns the decision as JSON (or a download for exports).

Run from this folder with:
    uvicorn main:app --reload --port 8000
"""

from __future__ import annotations

import os
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import unquote

from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel
from dotenv import load_dotenv

from agent_engine import SOURCE_NODE_MAP, agent_engine

load_dotenv()

app = FastAPI(title="NetShield AI Backend", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Apex Trust Bank portal definitions (staff/admin checked server-side only, never stored/logged)
# Customer Banking ('net-banking') authenticates exclusively against registered SQLite users.
BANK_PORTALS: Dict[str, Dict[str, Any]] = {
    "net-banking": {
        "name": "Customer Banking",
        "critical": False,
    },
    "staff-teller": {
        "name": "Bank Staff",
        "username": "arryan",
        "password": os.environ.get("BANK_STAFF_PASSWORD"),
        "critical": True,
    },
    "wire-approval": {
        "name": "Money Transfer",
        "username": "harsha",
        "password": os.environ.get("BANK_WIRE_PASSWORD"),
        "critical": True,
    },
    "bank-admin": {
        "name": "Bank Admin",
        "username": "pragnanth",
        "password": os.environ.get("BANK_ADMIN_PASSWORD"),
        "critical": True,
    },
}

USER_ASSIGNED_PORTAL: Dict[str, str] = {
    "arryan": "staff-teller",
    "harsha": "wire-approval",
    "pragnanth": "bank-admin",
}

CAPTCHA_TTL_SECONDS = 5 * 60
captcha_challenges: Dict[str, Dict[str, Any]] = {}


def prune_expired_captchas() -> None:
    """Remove CAPTCHA challenges that are past their five-minute expiry."""
    now = time.time()
    for cid in [k for k, v in captcha_challenges.items() if v["expiresAt"] <= now]:
        captcha_challenges.pop(cid, None)

WINDOW_SECONDS = 5 * 60
login_failures: Dict[str, List[float]] = {}


def get_client_ip(request: Request) -> str:
    """Get the caller IP from the request (or use a local fallback)."""
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd.strip():
        return fwd.split(",")[0].strip()
    host = request.client.host if request.client else "127.0.0.1"
    return host.replace("::ffff:", "")


def get_source_geo_id(raw: Optional[str]) -> str:
    """Use a known demo location ID; otherwise use the default Hyderabad location."""
    if isinstance(raw, str) and raw.strip() in SOURCE_NODE_MAP:
        return raw.strip()
    return "in-telangana"


def record_failure(key: str) -> int:
    """Add one failed login and return the recent count for this IP/account."""
    now = time.time()
    recent = [t for t in login_failures.get(key, []) if now - t < WINDOW_SECONDS]
    recent.append(now)
    login_failures[key] = recent
    return len(recent)


def get_failure_count(key: str) -> int:
    """Count failed logins for this IP/account within the five-minute window."""
    now = time.time()
    recent = [t for t in login_failures.get(key, []) if now - t < WINDOW_SECONDS]
    login_failures[key] = recent
    return len(recent)


# These classes describe the JSON body each API route expects.
class InjectRequest(BaseModel):
    scenario: str = "brute_force"


class IngestRequest(BaseModel):
    scenario: str = "normal"
    sourceIp: Optional[str] = None
    sourceGeoId: Optional[str] = None
    targetIp: str = "10.0.10.25"
    portalName: Optional[str] = None
    targetAccount: Optional[str] = None
    protocol: str = "HTTPS"
    port: int = 443
    failedLogins: int = 0
    dataTransferMB: float = 0.0
    isOffHours: bool = False
    isTrustedSubnet: bool = False
    isCriticalTarget: bool = False


class PortalLoginRequest(BaseModel):
    portalId: str = "net-banking"
    username: str = ""
    password: str = ""
    sourceGeoId: Optional[str] = None


class PortalExportRequest(BaseModel):
    portalId: str = "net-banking"
    username: Optional[str] = None
    exportType: str = "statement"
    isOffHours: bool = False
    sourceGeoId: Optional[str] = None


class PortalRegisterRequest(BaseModel):
    username: str = ""
    email: str = ""
    password: str = ""


class PortalForgotPasswordRequest(BaseModel):
    username: str = ""
    email: str = ""
    newPassword: str = ""
    captchaId: str = ""
    captchaAnswer: str = ""


class PortalAccessRequest(BaseModel):
    portalId: str = "net-banking"
    username: Optional[str] = None
    targetResource: str = "/admin/settings"
    sourceGeoId: Optional[str] = None


@app.get("/api/status")
def get_status() -> Dict[str, Any]:
    """Return the data used to draw the live dashboard."""
    return agent_engine.get_snapshot()


@app.post("/api/agent/start")
def start_agent() -> Dict[str, Any]:
    return agent_engine.start()


@app.post("/api/agent/stop")
def stop_agent() -> Dict[str, Any]:
    return agent_engine.stop()


@app.post("/api/agent/reset")
def reset_agent() -> Dict[str, Any]:
    login_failures.clear()
    return agent_engine.reset()


@app.post("/api/agent/inject")
def inject_scenario(body: InjectRequest) -> Dict[str, Any]:
    """Create one demo event, optionally choosing its scenario."""
    scenario = body.scenario if body.scenario in ("brute_force", "data_transfer", "normal") else "brute_force"
    event = agent_engine.run_autonomous_cycle(scenario)
    return {"event": event, "snapshot": agent_engine.get_snapshot()}


@app.post("/api/ingest")
def ingest_event(body: IngestRequest, request: Request) -> Dict[str, Any]:
    """Accept a security event from an external application."""
    allowed = ("brute_force", "data_transfer", "unusual_location", "unauthorized_access", "normal")
    scenario = body.scenario if body.scenario in allowed else "normal"
    source_ip = body.sourceIp.strip() if body.sourceIp and body.sourceIp.strip() else get_client_ip(request)
    return agent_engine.ingest_external_event(
        scenario=scenario,
        source_ip=source_ip,
        source_geo_id=get_source_geo_id(body.sourceGeoId),
        target_ip=body.targetIp,
        portal_name=body.portalName,
        target_account=body.targetAccount,
        protocol=body.protocol,
        port=body.port,
        failed_logins=body.failedLogins,
        data_transfer_mb=body.dataTransferMB,
        is_off_hours=body.isOffHours,
        is_trusted_subnet=body.isTrustedSubnet,
        is_critical_target=body.isCriticalTarget,
    )


@app.get("/api/portal/captcha")
def get_portal_captcha() -> Dict[str, str]:
    prune_expired_captchas()
    a = secrets.randbelow(9) + 1
    b = secrets.randbelow(9) + 1
    captcha_id = secrets.token_hex(12)
    captcha_challenges[captcha_id] = {
        "answer": a + b,
        "expiresAt": time.time() + CAPTCHA_TTL_SECONDS,
    }
    return {"captchaId": captcha_id, "question": f"{a} + {b} = ?"}


@app.post("/api/portal/register")
def portal_register(body: PortalRegisterRequest) -> JSONResponse:
    if body.username.strip().lower() in USER_ASSIGNED_PORTAL:
        return JSONResponse(
            status_code=409,
            content={"registered": False, "message": "That username is reserved for authorized bank staff."},
        )
    result = agent_engine.register_user(body.username, body.email, body.password)
    if not result["ok"]:
        return JSONResponse(
            status_code=result["status"],
            content={"registered": False, "message": result["message"]},
        )
    return JSONResponse(
        status_code=201,
        content={
            "registered": True,
            "user": result["user"],
            "message": "Account created successfully. You can now sign in to Customer Banking.",
        },
    )


@app.post("/api/portal/forgot-password")
def portal_forgot_password(body: PortalForgotPasswordRequest) -> JSONResponse:
    prune_expired_captchas()
    captcha_id = body.captchaId.strip()
    raw_answer = str(body.captchaAnswer).strip()
    if not captcha_id or not raw_answer:
        return JSONResponse(
            status_code=400,
            content={"reset": False, "message": 'Please complete the "I\'m not a robot" verification.'},
        )
    challenge = captcha_challenges.pop(captcha_id, None)
    if not challenge or challenge["expiresAt"] <= time.time():
        return JSONResponse(
            status_code=400,
            content={"reset": False, "message": 'Verification expired. Please complete the "I\'m not a robot" check again.'},
        )
    try:
        numeric_answer = int(raw_answer)
    except ValueError:
        numeric_answer = -1
    if numeric_answer != challenge["answer"]:
        return JSONResponse(
            status_code=400,
            content={"reset": False, "message": "Incorrect verification answer. Please try again."},
        )

    result = agent_engine.reset_user_password(body.username, body.email, body.newPassword)
    if not result["ok"]:
        return JSONResponse(
            status_code=result["status"],
            content={"reset": False, "message": result["message"]},
        )

    norm_username = body.username.strip().lower()
    for key in list(login_failures.keys()):
        if key.endswith(f"::{norm_username}"):
            login_failures.pop(key, None)

    return JSONResponse(
        status_code=200,
        content={
            "reset": True,
            "message": "Password updated successfully. Please sign in with your new password.",
        },
    )


@app.post("/api/portal/login")
def portal_login(body: PortalLoginRequest, request: Request) -> JSONResponse:
    """Check a demo banking login, then send the result through the security engine."""
    portal = BANK_PORTALS.get(body.portalId, BANK_PORTALS["net-banking"])
    raw_username = body.username.strip()
    norm_username = raw_username.lower()
    source_ip = get_client_ip(request)
    source_geo_id = get_source_geo_id(body.sourceGeoId)
    hour = datetime.now().hour
    is_off_hours = hour < 8 or hour >= 20

    if not raw_username or not body.password:
        return JSONResponse(
            status_code=400,
            content={
                "authenticated": False,
                "blocked": False,
                "failedLogins": 0,
                "message": "Please enter your username and password.",
            },
        )

    key = f"{source_ip}::{norm_username}"

    # 1. Reject already blocked client even with valid password
    if agent_engine.is_blocked(source_ip, norm_username):
        result = agent_engine.ingest_external_event(
            scenario="brute_force",
            source_ip=source_ip,
            source_geo_id=source_geo_id,
            portal_name=f"Apex Bank · {portal['name']}",
            target_account=norm_username,
            protocol="HTTPS",
            port=443,
            failed_logins=max(5, get_failure_count(key)),
            data_transfer_mb=0.4,
            is_off_hours=is_off_hours,
            is_trusted_subnet=False,
            is_critical_target=portal["critical"],
        )
        geo = result["event"]["sourceGeo"]
        return JSONResponse(
            status_code=403,
            content={
                "authenticated": False,
                "decision": result["decision"],
                "blocked": True,
                "failedLogins": get_failure_count(key),
                "sourceIp": source_ip,
                "sourceGeoId": source_geo_id,
                "locationLabel": f"{geo['city']}, {geo['country']}",
                "message": "Access blocked by ShieldX. Open NetShield AI → Blocked IPs to unblock.",
            },
        )

    # 2. Enforce strict portal isolation: each username accesses only its respective portal
    assigned_portal = (
        "net-banking"
        if agent_engine.is_registered_username(norm_username)
        else USER_ASSIGNED_PORTAL.get(norm_username)
    )
    if assigned_portal is not None and assigned_portal != body.portalId:
        resource_path = (
            "/admin/settings"
            if body.portalId == "bank-admin"
            else "/wire/approve"
            if body.portalId == "wire-approval"
            else "/teller/console"
            if body.portalId == "staff-teller"
            else "/customer/portal"
        )
        result = agent_engine.ingest_external_event(
            scenario="unauthorized_access",
            source_ip=source_ip,
            source_geo_id=source_geo_id,
            portal_name=f"Apex Bank · {portal['name']}",
            target_account=norm_username,
            protocol="HTTPS",
            port=443,
            failed_logins=0,
            data_transfer_mb=0.2,
            is_off_hours=is_off_hours,
            is_trusted_subnet=False,
            is_critical_target=True,
            target_resource=resource_path,
            is_critical_policy_violation=True,
        )
        geo = result["event"]["sourceGeo"]
        return JSONResponse(
            status_code=403,
            content={
                "authenticated": False,
                "decision": result["decision"],
                "blocked": result["blocked"],
                "failedLogins": 0,
                "sourceIp": source_ip,
                "sourceGeoId": source_geo_id,
                "locationLabel": f"{geo['city']}, {geo['country']}",
                "message": f"Unauthorized access: {raw_username} does not have permission for {resource_path}. Blocked by ShieldX.",
            },
        )

    # 3. Check credentials server-side (password is never logged)
    is_valid = False
    display_username = raw_username
    if body.portalId == "net-banking":
        auth = agent_engine.verify_user_login(norm_username, body.password)
        is_valid = auth["ok"]
        if is_valid:
            display_username = auth["user"]["displayUsername"]
    else:
        is_valid = (
            bool(portal.get("username"))
            and norm_username == str(portal["username"]).lower()
            and body.password == portal.get("password")
        )

    if is_valid:
        login_failures.pop(key, None)

        travel = agent_engine.check_impossible_travel(norm_username, source_geo_id)
        if travel["detected"]:
            result = agent_engine.ingest_external_event(
                scenario="unusual_location",
                source_ip=source_ip,
                source_geo_id=source_geo_id,
                portal_name=f"Apex Bank · {portal['name']}",
                target_account=norm_username,
                protocol="HTTPS",
                port=443,
                failed_logins=0,
                data_transfer_mb=0.4,
                is_off_hours=is_off_hours,
                is_trusted_subnet=False,
                is_critical_target=portal["critical"] or travel["critical"],
                previous_location=travel["prevLocation"],
                travel_distance_km=travel["distanceKm"],
                is_critical_policy_violation=travel["critical"],
            )
            geo = result["event"]["sourceGeo"]
            new_city = f"{geo['city']}, {geo['country']}"
            status = 403 if result["blocked"] else 429
            return JSONResponse(
                status_code=status,
                content={
                    "authenticated": False,
                    "decision": result["decision"],
                    "blocked": result["blocked"],
                    "retryAfterSeconds": result["retryAfterSeconds"],
                    "failedLogins": 0,
                    "sourceIp": source_ip,
                    "sourceGeoId": source_geo_id,
                    "locationLabel": new_city,
                    "previousLocation": travel["prevLocation"],
                    "travelDistanceKm": travel["distanceKm"],
                    "message": (
                        f"Impossible travel detected: {travel['prevLocation']} → {new_city} ({travel['distanceKm']} km). Blocked by ShieldX."
                        if travel["critical"]
                        else f"Unusual login location: {travel['prevLocation']} → {new_city} ({travel['distanceKm']} km). Cooldown applied."
                    ),
                },
            )

        agent_engine.record_user_location(norm_username, source_geo_id)
        result = agent_engine.ingest_external_event(
            scenario="normal",
            source_ip=source_ip,
            source_geo_id=source_geo_id,
            portal_name=f"Apex Bank · {portal['name']}",
            target_account=norm_username,
            protocol="HTTPS",
            port=443,
            failed_logins=0,
            data_transfer_mb=1.2,
            is_off_hours=False,
            is_trusted_subnet=True,
            is_critical_target=portal["critical"],
        )
        geo = result["event"]["sourceGeo"]
        return JSONResponse(
            status_code=200,
            content={
                "authenticated": True,
                "username": display_username,
                "decision": result["decision"],
                "blocked": False,
                "failedLogins": 0,
                "sourceIp": source_ip,
                "sourceGeoId": source_geo_id,
                "locationLabel": f"{geo['city']}, {geo['country']}",
            },
        )

    # 4. Record failure and evaluate via NetShield AI
    failed_logins = record_failure(key)
    result = agent_engine.ingest_external_event(
        scenario="brute_force" if failed_logins >= 3 else "normal",
        source_ip=source_ip,
        source_geo_id=source_geo_id,
        portal_name=f"Apex Bank · {portal['name']}",
        target_account=norm_username,
        protocol="HTTPS",
        port=443,
        failed_logins=failed_logins,
        data_transfer_mb=0.3,
        is_off_hours=is_off_hours,
        is_trusted_subnet=failed_logins < 3,
        is_critical_target=portal["critical"],
    )
    geo = result["event"]["sourceGeo"]
    status = 403 if result["blocked"] else (429 if result["decision"] == "RATE_LIMIT" else 401)
    return JSONResponse(
        status_code=status,
        content={
            "authenticated": False,
            "decision": result["decision"],
            "blocked": result["blocked"],
            "retryAfterSeconds": result["retryAfterSeconds"],
            "failedLogins": failed_logins,
            "sourceIp": source_ip,
            "sourceGeoId": source_geo_id,
            "locationLabel": f"{geo['city']}, {geo['country']}",
            "message": (
                "Repeated failed logins detected. Account/IP blocked by ShieldX."
                if result["blocked"]
                else (
                    f"Unregistered or invalid credentials (attempt {failed_logins}). Please register first."
                    if body.portalId == "net-banking" and not agent_engine.is_registered_username(norm_username)
                    else None
                )
            ),
        },
    )


@app.post("/api/portal/export")
def portal_export(body: PortalExportRequest, request: Request) -> JSONResponse:
    """Create a small statement or large ledger event for the banking demo."""
    portal = BANK_PORTALS.get(body.portalId, BANK_PORTALS["net-banking"])
    username = (body.username or "").strip().lower() or "customer"
    export_type = "bulk_ledger" if body.exportType == "bulk_ledger" else "statement"
    source_ip = get_client_ip(request)
    source_geo_id = get_source_geo_id(body.sourceGeoId)
    data_transfer_mb = 850.0 if export_type == "bulk_ledger" else 12.0

    result = agent_engine.ingest_external_event(
        scenario="data_transfer" if export_type == "bulk_ledger" else "normal",
        source_ip=source_ip,
        source_geo_id=source_geo_id,
        portal_name=f"Apex Bank · {portal['name']}",
        target_account=username,
        protocol="TLS/EXPORT",
        port=443,
        failed_logins=0,
        data_transfer_mb=data_transfer_mb,
        is_off_hours=body.isOffHours if export_type == "bulk_ledger" else False,
        is_trusted_subnet=export_type != "bulk_ledger",
        is_critical_target=True,
    )
    geo = result["event"]["sourceGeo"]
    return JSONResponse(
        status_code=403 if result["blocked"] else 200,
        content={
            "decision": result["decision"],
            "blocked": result["blocked"],
            "dataTransferMB": data_transfer_mb,
            "sourceIp": source_ip,
            "sourceGeoId": source_geo_id,
            "locationLabel": f"{geo['city']}, {geo['country']}",
        },
    )


@app.post("/api/portal/access")
def portal_access(body: PortalAccessRequest, request: Request) -> JSONResponse:
    """Check whether the selected demo portal may open a restricted resource."""
    portal = BANK_PORTALS.get(body.portalId, BANK_PORTALS["net-banking"])
    username = (body.username or "").strip().lower() or "customer"
    source_ip = get_client_ip(request)
    source_geo_id = get_source_geo_id(body.sourceGeoId)
    hour = datetime.now().hour
    is_off_hours = hour < 8 or hour >= 20

    allowed_roles = {
        "/teller/console": ["staff-teller", "bank-admin"],
        "/wire/approve": ["wire-approval", "bank-admin"],
        "/admin/settings": ["bank-admin"],
    }
    authorized = body.portalId in allowed_roles.get(body.targetResource, ["bank-admin"])

    result = agent_engine.ingest_external_event(
        scenario="normal" if authorized else "unauthorized_access",
        source_ip=source_ip,
        source_geo_id=source_geo_id,
        portal_name=f"Apex Bank · {portal['name']}",
        target_account=username,
        protocol="HTTPS",
        port=443,
        failed_logins=0,
        data_transfer_mb=0.2,
        is_off_hours=False if authorized else is_off_hours,
        is_trusted_subnet=authorized,
        is_critical_target=True,
        target_resource=body.targetResource,
        is_critical_policy_violation=not authorized,
    )
    geo = result["event"]["sourceGeo"]
    return JSONResponse(
        status_code=200 if authorized else 403,
        content={
            "authorized": authorized,
            "decision": result["decision"],
            "blocked": result["blocked"],
            "targetResource": body.targetResource,
            "sourceIp": source_ip,
            "sourceGeoId": source_geo_id,
            "locationLabel": f"{geo['city']}, {geo['country']}",
            "message": (
                f"Access granted to {body.targetResource} ({portal['name']})."
                if authorized
                else f"Unauthorized access: {username} ({portal['name']}) cannot open {body.targetResource}. Blocked by NetShield AI."
            ),
        },
    )


@app.delete("/api/blocked/{ip_or_key:path}")
def unblock_ip(ip_or_key: str) -> Dict[str, Any]:
    """Remove a demo block and clear the matching recent login failures."""
    decoded = unquote(ip_or_key)
    for key in list(login_failures.keys()):
        if key == decoded or key.startswith(f"{decoded}::"):
            login_failures.pop(key, None)
    return agent_engine.unblock_ip(decoded)


@app.get("/api/export")
def export_logs(format: str = Query(default="json")) -> Response:
    """Download recorded security events as CSV or JSON."""
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H-%M-%S")
    if format.lower() == "csv":
        return PlainTextResponse(
            content=agent_engine.export_csv(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="netshield-events-{stamp}.csv"'},
        )
    import json
    return PlainTextResponse(
        content=json.dumps(agent_engine.export_json(), indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="netshield-logs-{stamp}.json"'},
    )
