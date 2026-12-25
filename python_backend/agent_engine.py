"""
NetShield's security decision engine.

Beginner overview:
1. The API gives this engine facts about an event (for example, failed logins).
2. The engine checks those facts against the rules below.
3. It chooses an action such as ALLOW, RATE_LIMIT, or BLOCK_IP.
4. It stores the event in SQLite and updates a readable JSON copy.

This file contains decision logic and storage. The web API is in main.py.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import math
import os
import random
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")


def _hash_password(password: str, salt_hex: Optional[str] = None) -> Tuple[str, str]:
    """Create a salted password hash. Return (salt, hash), never the original password."""
    salt = salt_hex or secrets.token_hex(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
    return salt, derived.hex()


def _verify_password_hash(password: str, salt_hex: str, expected_hex: str) -> bool:
    """Check a password without storing or returning the plain-text password."""
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt_hex.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
    return hmac.compare_digest(derived.hex(), expected_hex)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "netshield.db"
JSON_MIRROR_PATH = BASE_DIR / "events_log.json"

SOURCE_NODES: List[Dict[str, Any]] = [
    {"id": "us-east", "city": "Ashburn", "country": "United States", "lon": -77.5, "lat": 39.0},
    {"id": "us-mid", "city": "Chicago", "country": "United States", "lon": -87.6, "lat": 41.8},
    {"id": "us-west", "city": "Los Angeles", "country": "United States", "lon": -118.2, "lat": 34.0},
    {"id": "mx-cen", "city": "Mexico City", "country": "Mexico", "lon": -99.1, "lat": 19.4},
    {"id": "br-se", "city": "São Paulo", "country": "Brazil", "lon": -46.6, "lat": -23.5},
    {"id": "uk-lon", "city": "London", "country": "United Kingdom", "lon": -0.1, "lat": 51.5},
    {"id": "de-fra", "city": "Frankfurt", "country": "Germany", "lon": 8.7, "lat": 50.1},
    {"id": "es-mad", "city": "Madrid", "country": "Spain", "lon": -3.7, "lat": 40.4},
    {"id": "ua-kyv", "city": "Kyiv", "country": "Ukraine", "lon": 30.5, "lat": 50.4},
    {"id": "tr-ist", "city": "Istanbul", "country": "Turkey", "lon": 28.9, "lat": 41.0},
    {"id": "ae-dxb", "city": "Dubai", "country": "UAE", "lon": 55.3, "lat": 25.2},
    {"id": "ao-lad", "city": "Luanda", "country": "Angola", "lon": 13.2, "lat": -8.8},
    {"id": "in-telangana", "city": "Hyderabad, Telangana", "country": "India", "lon": 78.4867, "lat": 17.385},
    {"id": "in-del", "city": "New Delhi", "country": "India", "lon": 77.2, "lat": 28.6},
    {"id": "in-blr", "city": "Bengaluru", "country": "India", "lon": 77.6, "lat": 12.9},
    {"id": "cn-bj", "city": "Beijing", "country": "China", "lon": 116.4, "lat": 39.9},
    {"id": "cn-sz", "city": "Shenzhen", "country": "China", "lon": 114.0, "lat": 22.5},
    {"id": "jp-tyo", "city": "Tokyo", "country": "Japan", "lon": 139.7, "lat": 35.7},
    {"id": "au-syd", "city": "Sydney", "country": "Australia", "lon": 151.2, "lat": -33.9},
]

SOURCE_NODE_MAP: Dict[str, Dict[str, Any]] = {n["id"]: n for n in SOURCE_NODES}
DEFAULT_PORTAL_GEO: Dict[str, Any] = SOURCE_NODE_MAP["in-telangana"]

TARGET_NODES: List[Dict[str, Any]] = [
    {"id": "tgt-in", "city": "Hyderabad Core", "country": "India", "lon": 78.4867, "lat": 17.385},
    {"id": "tgt-mu", "city": "Mumbai Gateway", "country": "India", "lon": 72.8, "lat": 19.1},
    {"id": "tgt-sg", "city": "APAC Vault", "country": "Singapore", "lon": 103.8, "lat": 1.3},
    {"id": "tgt-eu", "city": "Central EU Hub", "country": "Germany", "lon": 11.5, "lat": 48.1},
]

SIM_THREAT_IPS = [
    "203.0.113.42", "198.51.100.77", "192.0.2.118", "203.0.113.19",
    "198.51.100.204", "192.0.2.63", "203.0.113.88", "198.51.100.151",
]
SIM_SUSPICIOUS_IPS = ["198.51.100.14", "192.0.2.91", "203.0.113.135", "198.51.100.62"]
SIM_NORMAL_IPS = ["10.0.12.24", "10.0.14.88", "10.0.20.11", "10.0.8.105", "10.0.19.47"]

TRUSTED_ADMIN_ALLOWLIST: Set[str] = {"10.0.0.1", "10.0.1.1"}

# Knowledge Base: 5 Formal Propositional Logic Rules (R1–R5)
KNOWLEDGE_BASE_RULES: List[Dict[str, Any]] = [
    {
        "id": "R1",
        "name": "Suspicious Activity (Rate Limit)",
        "antecedents": ["suspicious_activity"],
        "negatedAntecedents": ["ip_already_blocked"],
        "conclusion": "goal_rate_limit",
        "category": "detection",
        "explanation": "3–4 failed logins, large business-hours transfers, or rapid domestic location jumps trigger rate limiting.",
    },
    {
        "id": "R2",
        "name": "Brute-Force Threat (Block)",
        "antecedents": ["repeated_source_ip", "failed_logins_high"],
        "negatedAntecedents": ["ip_already_blocked"],
        "conclusion": "goal_block_ip",
        "category": "severity",
        "explanation": "5 or more repeated failed logins from one source trigger an immediate block.",
    },
    {
        "id": "R3",
        "name": "Exfiltration / Policy Breach (Block)",
        "antecedents": ["critical_policy_violation"],
        "negatedAntecedents": ["ip_already_blocked"],
        "conclusion": "goal_block_ip",
        "category": "severity",
        "explanation": "Off-hours bulk exports (500 MB+), impossible international travel, or unauthorized admin access trigger a block.",
    },
    {
        "id": "R4",
        "name": "Blocked Source Policy (Drop)",
        "antecedents": ["ip_already_blocked"],
        "conclusion": "goal_drop_blocked",
        "category": "goal",
        "explanation": "Repeat requests from an already blocked IP or account are dropped immediately.",
    },
    {
        "id": "R5",
        "name": "Normal Activity (Allow)",
        "antecedents": ["legitimate_auth_pattern"],
        "negatedAntecedents": [
            "failed_logins_high",
            "data_volume_extreme",
            "suspicious_activity",
            "critical_policy_violation",
            "ip_already_blocked",
        ],
        "conclusion": "goal_allow",
        "category": "normal",
        "explanation": "Verified low-risk activity with normal volume and expected location is allowed and logged.",
    },
]

# State-Space Transition Graph (Modules II, III & VII)
STATE_SPACE_TRANSITIONS: List[Dict[str, Any]] = [
    {"from": "EVENT_RECEIVED", "to": "PERCEIVED", "operator": "PARSE_TELEMETRY", "cost": 1},
    {"from": "PERCEIVED", "to": "FACTS_EXTRACTED", "operator": "QUERY_KNOWLEDGE_BASE", "cost": 1},
    {"from": "FACTS_EXTRACTED", "to": "SEVERITY_EVALUATED", "operator": "FORWARD_CHAIN_INFER", "cost": 2},
    {"from": "SEVERITY_EVALUATED", "to": "ACTION_BLOCK_SELECTED", "operator": "SELECT_CONTAINMENT", "cost": 2},
    {"from": "SEVERITY_EVALUATED", "to": "ACTION_LIMIT_SELECTED", "operator": "SELECT_THROTTLE", "cost": 1},
    {"from": "SEVERITY_EVALUATED", "to": "ACTION_ALLOW_SELECTED", "operator": "SELECT_ALLOW", "cost": 1},
    {"from": "SEVERITY_EVALUATED", "to": "ACTION_DROP_SELECTED", "operator": "SELECT_DROP_RULE", "cost": 1},
    {"from": "ACTION_BLOCK_SELECTED", "to": "IP_BLOCKED_SIMULATED", "operator": "ACTUATOR_BLOCK_IP", "cost": 3},
    {"from": "IP_BLOCKED_SIMULATED", "to": "CONTAINMENT_VERIFIED", "operator": "VERIFY_PACKET_DROP", "cost": 2},
    {"from": "ACTION_LIMIT_SELECTED", "to": "RATE_LIMITED_SIMULATED", "operator": "ACTUATOR_RATE_LIMIT", "cost": 2},
    {"from": "RATE_LIMITED_SIMULATED", "to": "FLOW_MONITORED", "operator": "VERIFY_THROUGHPUT_CAP", "cost": 1},
    {"from": "ACTION_ALLOW_SELECTED", "to": "TRAFFIC_PERMITTED", "operator": "LOG_NORMAL_FLOW", "cost": 1},
    {"from": "ACTION_DROP_SELECTED", "to": "CONTAINMENT_VERIFIED", "operator": "CONFIRM_BLOCKLIST_HIT", "cost": 1},
]

HEURISTIC_DIST: Dict[str, int] = {
    "EVENT_RECEIVED": 5,
    "PERCEIVED": 4,
    "FACTS_EXTRACTED": 3,
    "SEVERITY_EVALUATED": 2,
    "ACTION_BLOCK_SELECTED": 5,
    "IP_BLOCKED_SIMULATED": 2,
    "ACTION_DROP_SELECTED": 1,
    "ACTION_LIMIT_SELECTED": 3,
    "RATE_LIMITED_SIMULATED": 1,
    "ACTION_ALLOW_SELECTED": 1,
}


def utc_iso_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def format_hhmm(dt: datetime) -> str:
    return dt.strftime("%H:%M")


def run_forward_chaining(initial_facts: List[str]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Start with observed facts and repeatedly fire rules whose conditions match."""
    known: Set[str] = set(initial_facts)
    fired_rules: List[Dict[str, Any]] = []
    fired_ids: Set[str] = set()
    changed = True

    while changed:
        changed = False
        for rule in KNOWLEDGE_BASE_RULES:
            if rule["id"] in fired_ids:
                continue
            positives_match = all(fact in known for fact in rule["antecedents"])
            negatives_match = all(fact not in known for fact in rule.get("negatedAntecedents", []))
            if positives_match and negatives_match and rule["conclusion"] not in known:
                known.add(rule["conclusion"])
                fired_ids.add(rule["id"])
                fired_rules.append({
                    "ruleId": rule["id"],
                    "name": rule["name"],
                    "antecedents": list(rule["antecedents"]),
                    "conclusion": rule["conclusion"],
                    "explanation": rule["explanation"],
                })
                changed = True

    return list(known), fired_rules


def prove_goal_backward_chaining(
    goal_fact: str,
    initial_facts: List[str],
    visited: Optional[Set[str]] = None,
) -> List[str]:
    """Start with a desired result and look for rules/facts that can prove it."""
    seen = set(visited) if visited else set()
    if goal_fact in seen:
        return []
    seen.add(goal_fact)

    if goal_fact in initial_facts:
        return [f"Fact verified: {goal_fact}"]

    base_set = set(initial_facts)
    candidate_rules = [
        r for r in KNOWLEDGE_BASE_RULES
        if r["conclusion"] == goal_fact
        and all(neg not in base_set for neg in r.get("negatedAntecedents", []))
    ]

    for rule in candidate_rules:
        sub_proofs: List[str] = []
        all_proved = True
        for ant in rule["antecedents"]:
            sub = prove_goal_backward_chaining(ant, initial_facts, set(seen))
            if not sub:
                all_proved = False
                break
            sub_proofs.extend(sub)
        if all_proved:
            joined = " ∧ ".join(rule["antecedents"])
            return [f"{rule['id']} proves {goal_fact} IF ({joined})", *sub_proofs]

    return []


def heuristic_cost(state: str, goal_state: str) -> int:
    """Estimate how far a planning state is from the goal (used by A*)."""
    if state == goal_state:
        return 0
    return HEURISTIC_DIST.get(state, 1)


def plan_with_ucs(goal_state: str, allow_drop_rule: bool) -> Dict[str, Any]:
    """Find a lowest-cost route to the goal by trying cheaper paths first."""
    start = "EVENT_RECEIVED"
    frontier: List[Dict[str, Any]] = [
        {
            "state": start,
            "g": 0,
            "path": [{"state": start, "operator": "SENSOR_INGEST", "cost": 0, "g": 0}],
        }
    ]
    best_cost: Dict[str, int] = {start: 0}

    while frontier:
        frontier.sort(key=lambda item: item["g"])
        current = frontier.pop(0)
        if current["state"] == goal_state:
            return {"path": current["path"], "totalCost": current["g"]}

        for edge in STATE_SPACE_TRANSITIONS:
            if edge["from"] != current["state"]:
                continue
            if edge["to"] == "ACTION_DROP_SELECTED" and not allow_drop_rule:
                continue
            if edge["to"] == "ACTION_BLOCK_SELECTED" and allow_drop_rule:
                continue
            next_g = current["g"] + edge["cost"]
            if next_g < best_cost.get(edge["to"], float("inf")):
                best_cost[edge["to"]] = next_g
                frontier.append({
                    "state": edge["to"],
                    "g": next_g,
                    "path": [
                        *current["path"],
                        {"state": edge["to"], "operator": edge["operator"], "cost": edge["cost"], "g": next_g},
                    ],
                })

    return {"path": [{"state": start, "operator": "SENSOR_INGEST", "cost": 0, "g": 0}], "totalCost": 0}


def plan_with_astar(goal_state: str, allow_drop_rule: bool) -> Dict[str, Any]:
    """Find a low-cost route using both cost so far (g) and estimated cost (h)."""
    start = "EVENT_RECEIVED"
    h0 = heuristic_cost(start, goal_state)
    frontier: List[Dict[str, Any]] = [
        {
            "state": start,
            "g": 0,
            "f": h0,
            "path": [{"state": start, "operator": "SENSOR_INGEST", "cost": 0, "g": 0, "h": h0, "f": h0}],
        }
    ]
    best_cost: Dict[str, int] = {start: 0}

    while frontier:
        frontier.sort(key=lambda item: (item["f"], item["g"]))
        current = frontier.pop(0)
        if current["state"] == goal_state:
            return {"path": current["path"], "totalCost": current["g"]}

        for edge in STATE_SPACE_TRANSITIONS:
            if edge["from"] != current["state"]:
                continue
            if edge["to"] == "ACTION_DROP_SELECTED" and not allow_drop_rule:
                continue
            if edge["to"] == "ACTION_BLOCK_SELECTED" and allow_drop_rule:
                continue
            next_g = current["g"] + edge["cost"]
            if next_g < best_cost.get(edge["to"], float("inf")):
                best_cost[edge["to"]] = next_g
                h = heuristic_cost(edge["to"], goal_state)
                f = next_g + h
                frontier.append({
                    "state": edge["to"],
                    "g": next_g,
                    "f": f,
                    "path": [
                        *current["path"],
                        {
                            "state": edge["to"],
                            "operator": edge["operator"],
                            "cost": edge["cost"],
                            "g": next_g,
                            "h": h,
                            "f": f,
                        },
                    ],
                })

    return {"path": [{"state": start, "operator": "SENSOR_INGEST", "cost": 0, "g": 0, "h": 0, "f": 0}], "totalCost": 0}


def check_policy_constraints(
    source_ip: str,
    target_account: Optional[str],
    severity: str,
    action_taken: str,
    portal_name: Optional[str],
) -> List[Dict[str, Any]]:
    """Return C1-C3 policy checks as data for the event trace and dashboard."""
    is_allowlisted = source_ip in TRUSTED_ADMIN_ALLOWLIST
    blocks_allowlisted = is_allowlisted and action_taken == "BLOCK_IP"
    severity_matches_action = (
        (action_taken == "BLOCK_IP" and severity in ("critical", "high"))
        or action_taken == "DROP_BLOCKED"
        or (action_taken == "RATE_LIMIT" and severity == "medium")
        or (action_taken == "ALLOW" and severity == "none")
    )
    shared_wifi_safe = (not portal_name) or bool(target_account)

    return [
        {
            "id": "C1",
            "label": "Admin allowlist protected",
            "satisfied": not blocks_allowlisted,
            "detail": "Conflict: allowlisted IP" if blocks_allowlisted else f"{source_ip} not allowlisted",
        },
        {
            "id": "C2",
            "label": "Action matches severity",
            "satisfied": severity_matches_action,
            "detail": f"{severity} → {action_taken}",
        },
        {
            "id": "C3",
            "label": "Shared Wi-Fi isolation",
            "satisfied": shared_wifi_safe,
            "detail": f"Scoped to {source_ip}::{target_account}" if target_account else "Direct IP rule",
        },
    ]


def compute_bayesian_threat_probability(
    failed_logins: int,
    data_transfer_mb: float,
    is_off_hours: bool,
    is_critical_target: bool,
    is_trusted_subnet: bool,
    already_blocked: bool,
    impossible_travel: bool = False,
    travel_distance_km: Optional[int] = None,
    unauthorized_access: bool = False,
) -> int:
    """Estimate threat probability by adjusting prior odds with event evidence."""
    if already_blocked:
        return 99

    odds = 0.12 / 0.88

    if failed_logins >= 5:
        odds *= 0.92 / 0.02
    elif failed_logins >= 3:
        odds *= 0.65 / 0.12
    elif failed_logins > 0:
        odds *= 0.25 / 0.22
    elif not impossible_travel and not unauthorized_access:
        odds *= 0.08 / 0.64

    if data_transfer_mb >= 500:
        odds *= 0.88 / 0.04
    elif not impossible_travel and not unauthorized_access:
        odds *= 0.12 / 0.96

    if impossible_travel:
        odds *= (0.93 / 0.03) if (travel_distance_km or 0) >= 2500 else (0.70 / 0.14)
    if unauthorized_access:
        odds *= 0.94 / 0.02

    if not impossible_travel and not unauthorized_access:
        odds *= (0.72 / 0.22) if is_off_hours else (0.28 / 0.78)
    elif is_off_hours:
        odds *= 0.72 / 0.22

    odds *= (0.78 / 0.35) if is_critical_target else (0.22 / 0.65)
    odds *= (0.15 / 0.80) if is_trusted_subnet else (0.85 / 0.20)

    prob = odds / (1.0 + odds)
    return max(1, min(99, round(prob * 100)))


def haversine_distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> int:
    """Calculate the approximate distance between two latitude/longitude points."""
    r = 6371.0
    d_lat = math.radians(lat2 - lat1)
    d_lon = math.radians(lon2 - lon1)
    a = (
        math.sin(d_lat / 2) ** 2
        + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(d_lon / 2) ** 2
    )
    return round(r * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a)))


class NetShieldAgentEngine:
    """Owns security decisions, user records, and SQLite/JSON persistence."""

    def __init__(self, db_path: Path = DB_PATH, json_mirror_path: Path = JSON_MIRROR_PATH) -> None:
        self.db_path = db_path
        self.json_mirror_path = json_mirror_path
        self.lock = threading.RLock()
        self.cycle_stage = "Monitor"
        self.cycle_progress = 0
        self._init_db()
        self.state = self._load_state()
        self._write_json_mirror()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        """Create the database tables if this is the first run."""
        os.makedirs(self.db_path.parent, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    portal_name TEXT,
                    target_account TEXT,
                    source_ip TEXT NOT NULL,
                    location TEXT NOT NULL,
                    scenario TEXT NOT NULL,
                    failed_logins INTEGER NOT NULL,
                    data_transfer_mb REAL NOT NULL,
                    classification TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    action_taken TEXT NOT NULL,
                    bayesian_risk_pct INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS blocked_ips (
                    block_key TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    portal_name TEXT,
                    target_account TEXT,
                    reason TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    geo_label TEXT NOT NULL,
                    blocked_at TEXT NOT NULL,
                    hits_after_block INTEGER NOT NULL DEFAULT 0,
                    verified INTEGER NOT NULL DEFAULT 1,
                    event_id TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS console_logs (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    time_short TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    message TEXT NOT NULL,
                    tone TEXT NOT NULL,
                    event_id TEXT
                );

                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    display_username TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.commit()

    def _default_meta(self) -> Dict[str, Any]:
        return {
            "running": True,
            "totalEvents": 0,
            "baselineEvents": 0,
            "totalThreats": 0,
            "baselineThreats": 0,
            "totalBlocked": 0,
            "baselineBlocked": 0,
            "totalSuspicious": 0,
            "totalNormal": 0,
            "totalCyclesCompleted": 0,
            "activeArcs": [],
            "hotspots": [],
            "lastUserLocations": {},
        }

    def _load_state(self) -> Dict[str, Any]:
        """Rebuild the in-memory dashboard state from saved database rows."""
        state = self._default_meta()
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", ("agent_state",)).fetchone()
            if row:
                loaded = json.loads(row["value"])
                state.update(loaded)

            event_rows = conn.execute(
                "SELECT payload_json FROM events ORDER BY timestamp DESC LIMIT 60"
            ).fetchall()
            state["recentEvents"] = [json.loads(r["payload_json"]) for r in event_rows]

            blocked_rows = conn.execute(
                "SELECT * FROM blocked_ips ORDER BY blocked_at DESC LIMIT 40"
            ).fetchall()
            state["blockedIps"] = [
                {
                    "ip": r["ip"],
                    "blockKey": r["block_key"],
                    "portalName": r["portal_name"],
                    "targetAccount": r["target_account"],
                    "reason": r["reason"],
                    "severity": r["severity"],
                    "geoLabel": r["geo_label"],
                    "blockedAt": r["blocked_at"],
                    "hitsAfterBlock": r["hits_after_block"],
                    "verified": bool(r["verified"]),
                    "eventId": r["event_id"],
                }
                for r in blocked_rows
            ]

            log_rows = conn.execute(
                "SELECT * FROM console_logs ORDER BY timestamp DESC LIMIT 50"
            ).fetchall()
            state["consoleLogs"] = [
                {
                    "id": r["id"],
                    "timestamp": r["timestamp"],
                    "timeShort": r["time_short"],
                    "stage": r["stage"],
                    "message": r["message"],
                    "tone": r["tone"],
                    "eventId": r["event_id"],
                }
                for r in reversed(log_rows)
            ]

        state["totalBlocked"] = len(state["blockedIps"])
        return state

    def _save_meta_and_mirror(self) -> None:
        """Save summary state in SQLite, then refresh the human-readable JSON file."""
        meta_payload = {
            "running": self.state["running"],
            "totalEvents": self.state["totalEvents"],
            "baselineEvents": self.state["baselineEvents"],
            "totalThreats": self.state["totalThreats"],
            "baselineThreats": self.state["baselineThreats"],
            "totalBlocked": len(self.state["blockedIps"]),
            "baselineBlocked": self.state["baselineBlocked"],
            "totalSuspicious": self.state["totalSuspicious"],
            "totalNormal": self.state["totalNormal"],
            "totalCyclesCompleted": self.state["totalCyclesCompleted"],
            "activeArcs": self.state["activeArcs"],
            "hotspots": self.state["hotspots"],
            "lastUserLocations": self.state.get("lastUserLocations", {}),
        }
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                ("agent_state", json.dumps(meta_payload)),
            )
            conn.commit()
        self._write_json_mirror()

    def _write_json_mirror(self) -> None:
        snapshot = self.export_json()
        with open(self.json_mirror_path, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, indent=2)

    def _persist_event(self, event: Dict[str, Any]) -> None:
        location = f"{event['sourceGeo']['city']}, {event['sourceGeo']['country']}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO events (
                    id, timestamp, portal_name, target_account, source_ip, location,
                    scenario, failed_logins, data_transfer_mb, classification,
                    severity, action_taken, bayesian_risk_pct, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["id"],
                    event["timestamp"],
                    event.get("portalName"),
                    event.get("targetAccount"),
                    event["sourceIp"],
                    location,
                    event["scenario"],
                    event["failedLogins"],
                    event["dataTransferMB"],
                    event["classification"],
                    event["severity"],
                    event["actionTaken"],
                    event.get("bayesianRiskPct", 0),
                    json.dumps(event),
                ),
            )
            conn.commit()

    def _persist_blocked_record(self, rec: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO blocked_ips (
                    block_key, ip, portal_name, target_account, reason, severity,
                    geo_label, blocked_at, hits_after_block, verified, event_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(block_key) DO UPDATE SET
                    hits_after_block = excluded.hits_after_block,
                    reason = excluded.reason,
                    severity = excluded.severity,
                    geo_label = excluded.geo_label,
                    event_id = excluded.event_id
                """,
                (
                    rec["blockKey"],
                    rec["ip"],
                    rec.get("portalName"),
                    rec.get("targetAccount"),
                    rec["reason"],
                    rec["severity"],
                    rec["geoLabel"],
                    rec["blockedAt"],
                    rec["hitsAfterBlock"],
                    1 if rec.get("verified", True) else 0,
                    rec["eventId"],
                ),
            )
            conn.commit()

    def _push_log(
        self,
        stage: str,
        message: str,
        tone: str,
        event_id: Optional[str] = None,
    ) -> None:
        now = datetime.now()
        entry = {
            "id": f"log-{int(time.time() * 1000)}-{random.randint(100, 999)}",
            "timestamp": utc_iso_now(),
            "timeShort": format_hhmm(now),
            "stage": stage,
            "message": message,
            "tone": tone,
            "eventId": event_id,
        }
        self.state["consoleLogs"].append(entry)
        self.state["consoleLogs"] = self.state["consoleLogs"][-50:]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO console_logs (id, timestamp, time_short, stage, message, tone, event_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["id"],
                    entry["timestamp"],
                    entry["timeShort"],
                    entry["stage"],
                    entry["message"],
                    entry["tone"],
                    entry["eventId"],
                ),
            )
            conn.commit()

    def start(self) -> Dict[str, Any]:
        with self.lock:
            self.state["running"] = True
            self._push_log("Monitor", "Monitoring network...", "green")
            self._save_meta_and_mirror()
            return self.get_snapshot()

    def stop(self) -> Dict[str, Any]:
        with self.lock:
            self.state["running"] = False
            self.cycle_stage = "Monitor"
            self._push_log("Monitor", "Agent paused by operator.", "amber")
            self._save_meta_and_mirror()
            return self.get_snapshot()

    def reset(self) -> Dict[str, Any]:
        with self.lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM events")
                conn.execute("DELETE FROM blocked_ips")
                conn.execute("DELETE FROM console_logs")
                conn.execute("DELETE FROM meta")
                conn.commit()

            self.state = self._default_meta()
            self.state["recentEvents"] = []
            self.state["blockedIps"] = []
            self.state["consoleLogs"] = []
            self.cycle_stage = "Monitor"
            self.cycle_progress = 0
            self._save_meta_and_mirror()
            return self.get_snapshot()

    def is_registered_username(self, username: str) -> bool:
        norm = username.strip().lower()
        if not norm:
            return False
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM users WHERE username = ?", (norm,)).fetchone()
            return row is not None

    def register_user(self, username: str, email: str, password: str) -> Dict[str, Any]:
        raw_username = username.strip()
        norm_username = raw_username.lower()
        norm_email = email.strip().lower()

        if not USERNAME_RE.match(raw_username):
            return {
                "ok": False,
                "status": 400,
                "message": "Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.",
            }
        if not EMAIL_RE.match(norm_email):
            return {"ok": False, "status": 400, "message": "Please enter a valid email address."}
        if not isinstance(password, str) or len(password) < 6 or len(password) > 128:
            return {"ok": False, "status": 400, "message": "Password must be between 6 and 128 characters."}

        with self.lock:
            with self._connect() as conn:
                if conn.execute("SELECT 1 FROM users WHERE username = ?", (norm_username,)).fetchone():
                    return {
                        "ok": False,
                        "status": 409,
                        "message": "That username is already registered. Please sign in or choose another.",
                    }
                if conn.execute("SELECT 1 FROM users WHERE email = ?", (norm_email,)).fetchone():
                    return {
                        "ok": False,
                        "status": 409,
                        "message": "An account with that email is already registered.",
                    }
                salt, pw_hash = _hash_password(password)
                now = utc_iso_now()
                user_id = f"usr-{int(time.time() * 1000)}-{secrets.token_hex(4)}"
                conn.execute(
                    """
                    INSERT INTO users (id, username, display_username, email, password_salt, password_hash, role, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, norm_username, raw_username, norm_email, salt, pw_hash, "Customer Banking", now, now),
                )
                conn.commit()
                return {
                    "ok": True,
                    "user": {
                        "id": user_id,
                        "username": norm_username,
                        "displayUsername": raw_username,
                        "email": norm_email,
                        "role": "Customer Banking",
                        "createdAt": now,
                        "updatedAt": now,
                    },
                }

    def verify_user_login(self, username: str, password: str) -> Dict[str, Any]:
        norm = username.strip().lower()
        if not norm or not isinstance(password, str):
            return {"ok": False}
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, display_username, email, password_salt, password_hash, role, created_at, updated_at FROM users WHERE username = ?",
                (norm,),
            ).fetchone()
        if not row:
            return {"ok": False}
        if not _verify_password_hash(password, row["password_salt"], row["password_hash"]):
            return {"ok": False}
        return {
            "ok": True,
            "user": {
                "id": row["id"],
                "username": row["username"],
                "displayUsername": row["display_username"],
                "email": row["email"],
                "role": row["role"],
                "createdAt": row["created_at"],
                "updatedAt": row["updated_at"],
            },
        }

    def reset_user_password(self, username: str, email: str, new_password: str) -> Dict[str, Any]:
        norm_username = username.strip().lower()
        norm_email = email.strip().lower()
        if not norm_username or not EMAIL_RE.match(norm_email):
            return {"ok": False, "status": 400, "message": "Please enter a valid username and email address."}
        if not isinstance(new_password, str) or len(new_password) < 6 or len(new_password) > 128:
            return {"ok": False, "status": 400, "message": "New password must be between 6 and 128 characters."}

        with self.lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT id FROM users WHERE username = ? AND email = ?",
                    (norm_username, norm_email),
                ).fetchone()
                if not row:
                    return {"ok": False, "status": 404, "message": "No registered user matches that username and email."}
                salt, pw_hash = _hash_password(new_password)
                now = utc_iso_now()
                conn.execute(
                    "UPDATE users SET password_salt = ?, password_hash = ?, updated_at = ? WHERE id = ?",
                    (salt, pw_hash, now, row["id"]),
                )
                conn.commit()
                return {"ok": True}

    def is_blocked(self, source_ip: str, target_account: Optional[str] = None) -> Optional[Dict[str, Any]]:
        key = f"{source_ip}::{target_account}" if target_account else source_ip
        with self.lock:
            for rec in self.state["blockedIps"]:
                if rec.get("blockKey") == key or (not rec.get("blockKey") and rec["ip"] == source_ip):
                    return rec
        return None

    def unblock_ip(self, ip_or_key: str) -> Dict[str, Any]:
        with self.lock:
            removed = [
                b for b in self.state["blockedIps"]
                if b.get("blockKey") == ip_or_key or b["ip"] == ip_or_key
            ]
            self.state["blockedIps"] = [
                b for b in self.state["blockedIps"]
                if b.get("blockKey") != ip_or_key and b["ip"] != ip_or_key
            ]
            self.state["totalBlocked"] = len(self.state["blockedIps"])

            removed_ips = {b["ip"] for b in removed}
            removed_ips.add(ip_or_key.split("::")[0])
            still_blocked_ips = {b["ip"] for b in self.state["blockedIps"]}

            for hs in self.state["hotspots"]:
                if hs["ip"] in removed_ips and hs["ip"] not in still_blocked_ips:
                    hs["level"] = "normal"

            with self._connect() as conn:
                conn.execute(
                    "DELETE FROM blocked_ips WHERE block_key = ? OR ip = ?",
                    (ip_or_key, ip_or_key),
                )
                conn.commit()

            self._push_log("Act", f"Block removed for {ip_or_key}.", "cyan")
            self._save_meta_and_mirror()
            return self.get_snapshot()

    def check_impossible_travel(self, username: str, new_geo_id: str) -> Dict[str, Any]:
        with self.lock:
            prev = self.state.get("lastUserLocations", {}).get(username)
            if not prev or prev["geoId"] == new_geo_id:
                return {"detected": False, "distanceKm": 0, "critical": False}
            next_geo = SOURCE_NODE_MAP.get(new_geo_id, DEFAULT_PORTAL_GEO)
            distance_km = haversine_distance_km(prev["lat"], prev["lon"], next_geo["lat"], next_geo["lon"])
            elapsed_hours = max(0.01, (time.time() * 1000 - prev["timestampMs"]) / 3_600_000.0)
            speed_kmh = distance_km / elapsed_hours
            if distance_km >= 400 and speed_kmh > 900:
                return {
                    "detected": True,
                    "distanceKm": distance_km,
                    "prevLocation": f"{prev['city']}, {prev['country']}",
                    "critical": distance_km >= 2500,
                }
            return {"detected": False, "distanceKm": distance_km, "critical": False}

    def record_user_location(self, username: str, source_geo_id: str) -> None:
        with self.lock:
            geo = SOURCE_NODE_MAP.get(source_geo_id, DEFAULT_PORTAL_GEO)
            self.state.setdefault("lastUserLocations", {})[username] = {
                "geoId": geo["id"],
                "city": geo["city"],
                "country": geo["country"],
                "lat": geo["lat"],
                "lon": geo["lon"],
                "timestampMs": int(time.time() * 1000),
            }
            self._save_meta_and_mirror()

    def ingest_external_event(
        self,
        scenario: str,
        source_ip: str,
        source_geo_id: Optional[str] = None,
        target_ip: str = "10.0.10.25",
        portal_name: Optional[str] = None,
        target_account: Optional[str] = None,
        protocol: str = "HTTPS",
        port: int = 443,
        failed_logins: int = 0,
        data_transfer_mb: float = 0.0,
        is_off_hours: bool = False,
        is_trusted_subnet: bool = False,
        is_critical_target: bool = False,
        previous_location: Optional[str] = None,
        travel_distance_km: Optional[int] = None,
        target_resource: Optional[str] = None,
        is_critical_policy_violation: bool = False,
    ) -> Dict[str, Any]:
        """Accept an event from an app/API and return the engine's decision."""
        geo = SOURCE_NODE_MAP.get(source_geo_id or "", DEFAULT_PORTAL_GEO)
        target_geo = TARGET_NODES[0]
        block_key = f"{source_ip}::{target_account}" if target_account else source_ip

        event = self._process_event(
            scenario=scenario,
            source_ip=source_ip,
            target_ip=target_ip,
            source_geo=geo,
            target_geo=target_geo,
            protocol=protocol,
            port=port,
            failed_logins=max(0, int(failed_logins)),
            data_transfer_mb=max(0.0, round(float(data_transfer_mb), 1)),
            is_off_hours=bool(is_off_hours),
            is_trusted_subnet=bool(is_trusted_subnet),
            is_critical_target=bool(is_critical_target),
            portal_name=portal_name,
            target_account=target_account,
            block_key=block_key,
            previous_location=previous_location,
            travel_distance_km=travel_distance_km,
            target_resource=target_resource,
            is_critical_policy_violation=is_critical_policy_violation,
            force_arc=True,
        )

        blocked = event["actionTaken"] in ("BLOCK_IP", "DROP_BLOCKED")
        retry_after = 10 if event["actionTaken"] == "RATE_LIMIT" else 0
        return {
            "decision": event["actionTaken"],
            "classification": event["classification"],
            "severity": event["severity"],
            "blocked": blocked,
            "retryAfterSeconds": retry_after,
            "event": event,
        }

    def run_autonomous_cycle(self, forced_scenario: Optional[str] = None) -> Dict[str, Any]:
        roll = random.random()
        scenario = forced_scenario or (
            "brute_force" if roll < 0.34 else ("data_transfer" if roll < 0.60 else "normal")
        )
        target_geo = random.choice(TARGET_NODES)
        source_geo = random.choice(SOURCE_NODES)

        source_ip = random.choice(SIM_NORMAL_IPS)
        protocol = "HTTPS"
        port = 443
        failed_logins = 0
        data_transfer_mb = round(random.random() * 45 + 5, 1)
        is_off_hours = False
        is_trusted_subnet = True
        is_critical_target = False

        if scenario == "brute_force":
            source_ip = random.choice(SIM_THREAT_IPS)
            protocol = "SSH" if random.random() > 0.5 else "HTTPS"
            port = 22 if protocol == "SSH" else 443
            failed_logins = random.randint(5, 19)
            data_transfer_mb = round(random.random() * 6 + 1, 1)
            is_off_hours = random.random() > 0.35
            is_trusted_subnet = False
            is_critical_target = random.random() > 0.25
        elif scenario == "data_transfer":
            is_off_hours = random.random() > 0.4
            source_ip = random.choice(SIM_THREAT_IPS if is_off_hours else SIM_SUSPICIOUS_IPS)
            protocol = "TLS/EXFIL"
            port = 8443
            failed_logins = random.randint(0, 1)
            data_transfer_mb = float(round(random.random() * 1800 + 620))
            is_trusted_subnet = False
            is_critical_target = True

        return self._process_event(
            scenario=scenario,
            source_ip=source_ip,
            target_ip=f"10.0.0.{random.randint(2, 21)}",
            source_geo=source_geo,
            target_geo=target_geo,
            protocol=protocol,
            port=port,
            failed_logins=failed_logins,
            data_transfer_mb=data_transfer_mb,
            is_off_hours=is_off_hours,
            is_trusted_subnet=is_trusted_subnet,
            is_critical_target=is_critical_target,
            portal_name=None,
            target_account=None,
            block_key=source_ip,
            force_arc=bool(forced_scenario),
        )

    def _process_event(
        self,
        scenario: str,
        source_ip: str,
        target_ip: str,
        source_geo: Dict[str, Any],
        target_geo: Dict[str, Any],
        protocol: str,
        port: int,
        failed_logins: int,
        data_transfer_mb: float,
        is_off_hours: bool,
        is_trusted_subnet: bool,
        is_critical_target: bool,
        portal_name: Optional[str],
        target_account: Optional[str],
        block_key: str,
        previous_location: Optional[str] = None,
        travel_distance_km: Optional[int] = None,
        target_resource: Optional[str] = None,
        is_critical_policy_violation: bool = False,
        force_arc: bool = False,
    ) -> Dict[str, Any]:
        """Run the full pipeline: facts -> rules -> action -> trace -> persistence."""
        with self.lock:
            now = datetime.now()
            now_iso = utc_iso_now()
            time_short = format_hhmm(now)
            event_id = f"evt-{int(time.time() * 1000)}-{random.randint(100, 999)}"
            target_label = (
                f"{portal_name} ({target_account})" if portal_name and target_account
                else (portal_name or target_ip)
            )

            blocked_match = self.is_blocked(source_ip, target_account)
            already_blocked = blocked_match is not None
            is_impossible_travel = scenario == "unusual_location"
            is_unauthorized = scenario == "unauthorized_access"

            # 1. PERCEPTION: Extract symbolic propositional facts
            initial_facts: List[str] = []
            if failed_logins >= 5:
                initial_facts.extend(["repeated_source_ip", "failed_logins_high"])
            elif failed_logins >= 3:
                initial_facts.extend(["repeated_source_ip", "suspicious_activity"])

            if data_transfer_mb >= 500:
                initial_facts.append("data_volume_extreme")
                if is_off_hours:
                    initial_facts.extend(["off_hours_transfer", "critical_policy_violation"])
                else:
                    initial_facts.append("suspicious_activity")
            elif is_off_hours:
                initial_facts.append("off_hours_transfer")

            if is_impossible_travel:
                initial_facts.extend(["impossible_travel", "location_changed"])
                if is_critical_policy_violation or (travel_distance_km or 0) >= 2500:
                    initial_facts.append("critical_policy_violation")
                else:
                    initial_facts.append("suspicious_activity")

            if is_unauthorized:
                initial_facts.extend(["unauthorized_access", "restricted_resource", "critical_policy_violation"])

            if is_trusted_subnet:
                initial_facts.append("trusted_subnet")
            if is_critical_target:
                initial_facts.append("critical_target")
            if (
                scenario == "normal"
                and failed_logins < 3
                and data_transfer_mb < 500
                and not is_impossible_travel
                and not is_unauthorized
            ):
                initial_facts.append("legitimate_auth_pattern")
            if already_blocked:
                initial_facts.append("ip_already_blocked")

            # 2. REASONING: Forward Chaining over R1–R5
            derived_facts, fired_rules = run_forward_chaining(initial_facts)

            # 3. DECISION: Map derived conclusions to action
            classification = "normal"
            severity = "none"
            action_taken = "ALLOW"
            goal_state = "TRAFFIC_PERMITTED"
            verification_note = f"Access to {target_label} matched normal policy; allowed."
            if portal_name:
                summary = (
                    f"Failed login ({failed_logins}) on {target_label} from {source_ip} allowed."
                    if failed_logins > 0
                    else f"Normal access to {target_label} from {source_ip} permitted."
                )
            else:
                summary = f"Normal login from {source_ip} ({data_transfer_mb} MB) permitted."

            if "goal_drop_blocked" in derived_facts:
                classification = "threat"
                severity = "critical" if (is_critical_target or (data_transfer_mb >= 500 and is_off_hours) or is_unauthorized) else "high"
                action_taken = "DROP_BLOCKED"
                goal_state = "CONTAINMENT_VERIFIED"
                acct_part = f" ({target_account})" if target_account else ""
                verification_note = f"Blocked client {source_ip}{acct_part} rejected at {target_label}."
                summary = f"Blocked source {source_ip} denied on {target_label}."
            elif "goal_block_ip" in derived_facts:
                classification = "threat"
                severity = "critical" if (is_critical_target or (data_transfer_mb >= 500 and is_off_hours) or is_unauthorized or is_impossible_travel) else "high"
                action_taken = "BLOCK_IP"
                goal_state = "CONTAINMENT_VERIFIED"
                acct_part = f" ({target_account})" if target_account else ""
                verification_note = f"Access blocked for {source_ip}{acct_part} on {target_label} and verified."
                if scenario == "brute_force":
                    summary = f"Brute-force attack on {target_label} from {source_ip} ({failed_logins} failed logins) blocked."
                elif scenario == "unusual_location":
                    summary = f"Impossible travel on {target_label}: {previous_location or 'previous city'} → {source_geo['city']} ({travel_distance_km or 0} km) blocked."
                elif scenario == "unauthorized_access":
                    summary = f"Unauthorized access attempt by {target_account or source_ip} to {target_resource or target_label} blocked."
                else:
                    summary = f"Unusual off-hours transfer on {target_label} from {source_ip} ({data_transfer_mb} MB) blocked."
            elif "goal_rate_limit" in derived_facts:
                classification = "suspicious"
                severity = "medium"
                action_taken = "RATE_LIMIT"
                goal_state = "FLOW_MONITORED"
                if scenario == "data_transfer":
                    verification_note = f"Bandwidth cap applied for {source_ip} on {target_label}."
                    summary = f"Large transfer on {target_label} from {source_ip} ({data_transfer_mb} MB) rate-limited."
                elif scenario == "unusual_location":
                    verification_note = f"Location jump cooldown applied for {target_account or source_ip}: {previous_location or 'previous city'} → {source_geo['city']} ({travel_distance_km or 0} km)."
                    summary = f"Unusual login location on {target_label}: {previous_location or 'previous city'} → {source_geo['city']} ({travel_distance_km or 0} km) rate-limited."
                else:
                    verification_note = f"Login cooldown applied for {source_ip} on {target_label} ({failed_logins} failed tries)."
                    summary = f"Suspicious logins on {target_label} from {source_ip} ({failed_logins} fails) rate-limited."

            # 4. PLANNING: UCS + A*
            ucs_result = plan_with_ucs(goal_state, action_taken == "DROP_BLOCKED")
            astar_result = plan_with_astar(goal_state, action_taken == "DROP_BLOCKED")

            # 5. CSP, Backward Chaining, Bayesian Risk, Frame
            csp_checks = check_policy_constraints(source_ip, target_account, severity, action_taken, portal_name)
            goal_fact = (
                "goal_drop_blocked" if action_taken == "DROP_BLOCKED"
                else "goal_block_ip" if action_taken == "BLOCK_IP"
                else "goal_rate_limit" if action_taken == "RATE_LIMIT"
                else "goal_allow"
            )
            backward_proof = prove_goal_backward_chaining(goal_fact, initial_facts)
            bayesian_risk = compute_bayesian_threat_probability(
                failed_logins, data_transfer_mb, is_off_hours,
                is_critical_target, is_trusted_subnet, already_blocked,
                impossible_travel=is_impossible_travel,
                travel_distance_km=travel_distance_km,
                unauthorized_access=is_unauthorized,
            )
            loc_slot = (
                f"{previous_location} → {source_geo['city']}, {source_geo['country']}"
                if previous_location
                else f"{source_geo['city']}, {source_geo['country']}"
            )
            target_slot = (
                f"{portal_name or target_ip} ({target_resource})"
                if target_resource
                else (portal_name or target_ip)
            )
            event_frame = {
                "frameType": "SecurityIncidentFrame",
                "slots": {
                    "actorIp": source_ip,
                    "targetSystem": target_slot,
                    "account": target_account or "—",
                    "location": loc_slot,
                    "protocol": f"{protocol}:{port}",
                    "failedLogins": failed_logins,
                    "dataTransferMB": data_transfer_mb,
                    "severity": severity,
                    "action": action_taken,
                    "verified": True,
                },
            }

            # 6. ACTUATORS & PERSISTENCE
            self.state["totalEvents"] += 1
            self.state["totalCyclesCompleted"] += 1

            if classification == "threat":
                self.state["totalThreats"] += 1
                if action_taken == "BLOCK_IP" and not already_blocked:
                    block_reason = (
                        f"Brute-force on {target_label} ({failed_logins} failed {protocol} logins)"
                        if scenario == "brute_force"
                        else f"Impossible travel on {target_label}: {previous_location or 'prior city'} → {source_geo['city']} ({travel_distance_km or 0} km)"
                        if scenario == "unusual_location"
                        else f"Unauthorized access to {target_resource or target_label}"
                        if scenario == "unauthorized_access"
                        else f"Off-hours exfiltration on {target_label} ({data_transfer_mb} MB)"
                    )
                    rec = {
                        "ip": source_ip,
                        "blockKey": block_key,
                        "portalName": portal_name,
                        "targetAccount": target_account,
                        "reason": block_reason,
                        "severity": "critical" if severity == "critical" else "high",
                        "geoLabel": f"{source_geo['city']}, {source_geo['country']}",
                        "blockedAt": now_iso,
                        "hitsAfterBlock": 0,
                        "verified": True,
                        "eventId": event_id,
                    }
                    self.state["blockedIps"].insert(0, rec)
                    self.state["blockedIps"] = self.state["blockedIps"][:40]
                    self.state["totalBlocked"] = len(self.state["blockedIps"])
                    self._persist_blocked_record(rec)
                elif already_blocked and blocked_match is not None:
                    blocked_match["hitsAfterBlock"] += 1
                    self._persist_blocked_record(blocked_match)
            elif classification == "suspicious":
                self.state["totalSuspicious"] += 1
            else:
                self.state["totalNormal"] += 1

            network_event = {
                "id": event_id,
                "timestamp": now_iso,
                "timeShort": time_short,
                "scenario": scenario,
                "sourceIp": source_ip,
                "targetIp": target_ip,
                "sourceGeo": source_geo,
                "targetGeo": target_geo,
                "protocol": protocol,
                "port": port,
                "failedLogins": failed_logins,
                "dataTransferMB": data_transfer_mb,
                "isOffHours": is_off_hours,
                "isTrustedSubnet": is_trusted_subnet,
                "isCriticalTarget": is_critical_target,
                "classification": classification,
                "severity": severity,
                "actionTaken": action_taken,
                "verified": True,
                "verificationNote": verification_note,
                "initialFacts": initial_facts,
                "firedRules": fired_rules,
                "derivedFacts": derived_facts,
                "goalState": goal_state,
                "planPath": astar_result["path"],
                "summary": summary,
                "portalName": portal_name,
                "targetAccount": target_account,
                "blockKey": block_key,
                "previousLocation": previous_location,
                "travelDistanceKm": travel_distance_km,
                "targetResource": target_resource,
                "planAlgorithm": "A* + UCS",
                "ucsCost": ucs_result["totalCost"],
                "astarCost": astar_result["totalCost"],
                "cspChecks": csp_checks,
                "backwardChainProof": backward_proof,
                "eventFrame": event_frame,
                "bayesianRiskPct": bayesian_risk,
            }

            self.state["recentEvents"].insert(0, network_event)
            self.state["recentEvents"] = self.state["recentEvents"][:60]
            self._persist_event(network_event)

            if classification != "normal" or force_arc:
                self.state["activeArcs"].insert(0, {
                    "id": f"arc-{event_id}",
                    "eventId": event_id,
                    "source": source_geo,
                    "target": target_geo,
                    "level": classification,
                    "createdAt": int(time.time() * 1000),
                    "label": summary,
                })
                self.state["activeArcs"] = self.state["activeArcs"][:10]

            existing_hs = next(
                (h for h in self.state["hotspots"] if h["geo"]["id"] == source_geo["id"]),
                None,
            )
            if existing_hs:
                existing_hs["eventCount"] += 1
                existing_hs["ip"] = source_ip
                existing_hs["lastEventId"] = event_id
                if classification == "threat":
                    existing_hs["level"] = "threat"
                elif classification == "suspicious" and existing_hs["level"] != "threat":
                    existing_hs["level"] = "suspicious"
                existing_hs["intensity"] = min(1.0, existing_hs["intensity"] + 0.15)
            else:
                self.state["hotspots"].append({
                    "id": f"hs-{source_geo['id']}",
                    "geo": source_geo,
                    "level": classification,
                    "intensity": 0.9 if classification == "threat" else 0.6,
                    "ip": source_ip,
                    "eventCount": 1,
                    "lastEventId": event_id,
                })

            self.cycle_stage = "Verify"
            if classification == "threat" and action_taken == "BLOCK_IP":
                detect_msg = (
                    f"Impossible travel detected ({source_geo['city']})."
                    if scenario == "unusual_location"
                    else f"Unauthorized access to {target_resource or portal_name or 'admin'} detected."
                    if scenario == "unauthorized_access"
                    else f"Threat on {portal_name} detected."
                    if portal_name
                    else "Suspicious activity detected."
                )
                self._push_log("Perceive", detect_msg, "white", event_id)
                self._push_log("Reason", "Analyzing security risks...", "white", event_id)
                self._push_log("Verify", f"Blocked {target_account or source_ip} successfully." if portal_name else "IP blocked successfully.", "green", event_id)
            elif classification == "threat" and action_taken == "DROP_BLOCKED":
                label = f"{source_ip} ({target_account})" if target_account else source_ip
                self._push_log("Act", f"Blocked {label} dropped.", "cyan", event_id)
            elif classification == "suspicious":
                msg = (
                    "Unusual data transfer detected."
                    if scenario == "data_transfer"
                    else f"Unusual login location ({source_geo['city']}) detected."
                    if scenario == "unusual_location"
                    else f"Suspicious logins ({failed_logins}) detected."
                )
                self._push_log("Perceive", msg, "amber", event_id)
                self._push_log("Decide", f"Rate limiting {target_account or source_ip}...", "white", event_id)
            else:
                self._push_log("Monitor", "Monitoring network...", "green", event_id)

            self._save_meta_and_mirror()
            return network_event

    def export_csv(self) -> str:
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "id", "timestamp", "scenario", "portal", "target_account", "source_ip",
            "target_ip", "location", "protocol", "port", "failed_logins",
            "data_transfer_mb", "classification", "severity", "action_taken",
            "verified", "goal_state", "fired_rules", "bayesian_risk_pct", "summary",
        ])
        for ev in self.state["recentEvents"]:
            writer.writerow([
                ev["id"],
                ev["timestamp"],
                ev["scenario"],
                ev.get("portalName") or "Network Simulation",
                ev.get("targetAccount") or "",
                ev["sourceIp"],
                ev["targetIp"],
                f"{ev['sourceGeo']['city']}, {ev['sourceGeo']['country']}",
                ev["protocol"],
                ev["port"],
                ev["failedLogins"],
                ev["dataTransferMB"],
                ev["classification"],
                ev["severity"],
                ev["actionTaken"],
                ev["verified"],
                ev["goalState"],
                "|".join(r["ruleId"] for r in ev["firedRules"]),
                ev.get("bayesianRiskPct", 0),
                ev["summary"],
            ])
        return output.getvalue()

    def export_json(self) -> Dict[str, Any]:
        return {
            "exportedAt": utc_iso_now(),
            "databaseFile": str(self.db_path.name),
            "metrics": self.get_snapshot()["metrics"],
            "blockedIps": self.state["blockedIps"],
            "events": self.state["recentEvents"],
            "consoleLogs": self.state["consoleLogs"],
        }

    def get_snapshot(self) -> Dict[str, Any]:
        total_events = self.state["totalEvents"]
        total_threats = self.state["totalThreats"]
        total_normal = self.state["totalNormal"]
        active_blocked = len(self.state["blockedIps"])

        events_trend = 0 if total_events == 0 else round((total_normal / total_events) * 100)
        threats_trend = 0 if total_events == 0 else round((total_threats / total_events) * 100)
        blocked_trend = 0 if total_threats == 0 else min(100, round((active_blocked / total_threats) * 100))

        return {
            "running": self.state["running"],
            "cycleStage": self.cycle_stage,
            "cycleProgress": self.cycle_progress,
            "lastUpdated": utc_iso_now(),
            "metrics": {
                "totalEvents": total_events,
                "baselineEvents": self.state["baselineEvents"],
                "totalThreats": total_threats,
                "baselineThreats": self.state["baselineThreats"],
                "totalBlocked": active_blocked,
                "baselineBlocked": self.state["baselineBlocked"],
                "totalSuspicious": self.state["totalSuspicious"],
                "totalNormal": total_normal,
                "eventsTrendPct": events_trend,
                "threatsTrendPct": threats_trend,
                "blockedTrendPct": blocked_trend,
            },
            "consoleLogs": self.state["consoleLogs"],
            "recentEvents": self.state["recentEvents"],
            "blockedIps": self.state["blockedIps"],
            "activeArcs": self.state["activeArcs"],
            "hotspots": self.state["hotspots"],
            "rules": KNOWLEDGE_BASE_RULES,
            "totalCyclesCompleted": self.state["totalCyclesCompleted"],
        }


agent_engine = NetShieldAgentEngine()
