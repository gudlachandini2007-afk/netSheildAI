# NetShield AI Python Backend - Beginner Guide

This folder contains an optional Python version of the backend. It is separate from the React screen and from the default Node.js backend.

## Start here

- `main.py` is the web API. It receives HTTP requests and sends JSON responses.
- `agent_engine.py` makes security decisions and saves the event history.
- `netshield.db` is the SQLite database created/updated by the Python engine.
- `events_log.json` is a readable copy of recent events and dashboard state.
- `requirements.txt` lists the Python packages needed to run the API.

The app UI is not changed by running this Python server. The normal `npm run dev` command starts the Node.js backend; use the steps below only when you want to run the Python backend.

## Run it

Open a terminal in the project, then run:

```powershell
cd python_backend
python -m pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000
```

Open `http://localhost:8000/docs` to explore and try the API in FastAPI's interactive docs.

## What happens when an event arrives?

1. An app sends event details to an endpoint in `main.py`.
2. FastAPI checks the request fields using a Pydantic request class, such as `IngestRequest`.
3. `main.py` calls `agent_engine.ingest_external_event(...)`.
4. `agent_engine.py` turns the input into facts, such as `failed_logins_high`.
5. The rule engine checks rules `R1` to `R5` and chooses an action.
6. The engine adds an explanation to the event, saves it in SQLite, and refreshes `events_log.json`.
7. The API returns the decision and event as JSON.

For example, `BLOCK_IP` is a decision returned by the engine. An external application must read that response and enforce the block itself; this API does not install a firewall rule in another app.

## Try sending an event

With Uvicorn running, open a second PowerShell terminal and send a sample event:

```powershell
$body = @{
  scenario = 'brute_force'
  sourceIp = '203.0.113.42'
  portalName = 'Sample App'
  targetAccount = 'user-123'
  failedLogins = 5
  dataTransferMB = 0
  isOffHours = $false
  isTrustedSubnet = $false
  isCriticalTarget = $true
} | ConvertTo-Json

Invoke-RestMethod `
  -Method Post `
  -Uri 'http://localhost:8000/api/ingest' `
  -ContentType 'application/json' `
  -Body $body
```

The response includes a `decision` such as `BLOCK_IP`, `RATE_LIMIT`, or `ALLOW`, along with the event's reasoning trace. The sample IP is reserved for documentation and does not identify a real host.

## Useful functions

### In `main.py`

- `get_status()` returns the dashboard data.
- `inject_scenario()` creates a sample event.
- `ingest_event()` accepts an event from another application.
- `portal_login()` demonstrates banking login checks.
- `portal_export()` demonstrates statement and bulk-export checks.
- `portal_access()` demonstrates restricted-resource checks.
- `export_logs()` downloads CSV or JSON event history.

### In `agent_engine.py`

- `run_forward_chaining()` starts with observed facts and applies matching rules.
- `prove_goal_backward_chaining()` starts with a proposed outcome and looks for facts/rules that support it.
- `plan_with_ucs()` and `plan_with_astar()` calculate example action paths and costs.
- `check_policy_constraints()` returns policy checks `C1` to `C3`.
- `compute_bayesian_threat_probability()` calculates an evidence-based demo risk score.
- `NetShieldAgentEngine.ingest_external_event()` is the entry point for an incoming event.
- `NetShieldAgentEngine._process_event()` runs the full decision and persistence pipeline.

## Small glossary

- **API route / endpoint:** A URL that accepts a request, such as `POST /api/ingest`.
- **Request model:** A Pydantic class that describes the JSON fields an endpoint accepts.
- **Event:** A record of an action or activity the engine evaluated.
- **Fact:** A short statement derived from event details, such as `critical_policy_violation`.
- **Rule:** An `if`-conditions-then-conclusion statement, for example R2.
- **Decision:** The action selected by the engine: allow, rate-limit, block, or drop.
- **Persistence:** Saving data so it remains available after the request finishes.

## Relationship to the main app

The TypeScript server started by `npm run dev` is the default backend for the UI. The Python API is an alternate backend on port `8000`; it does not automatically replace the Node.js server. The Python version currently focuses on core monitoring and the banking demo and does not have every notification and unblock-request feature of the TypeScript backend.

Use test data only. Before connecting real applications, add authentication for API callers, stricter production validation, and access controls for administrative actions.
