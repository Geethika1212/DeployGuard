<p align="left">
  <img src="frontend/assets/deployguard-logo.svg" alt="DeployGuard Logo" width="64" height="64" />
</p>

# DeployGuard

**Detect Defects. Protect Deployment.**

*Pre-Deploy API Contract & Health Tester*

An automated API Quality Assurance platform that helps Developers, QA Engineers, DevOps Engineers, and Team Leads identify API defects, breaking contract changes, authentication enforcement failures, and latency regressions **before deploying to production**.

Supports **both** OpenAPI-documented APIs (**Mode A: Contract-Based**) and undocumented APIs (**Mode B: Contract-Free**).

---

## Features

- **Mode A — Contract-Based Testing**: Upload OpenAPI V1/V2 JSON or YAML, validate contracts, auto-generate positive/boundary/negative test cases, execute against live staging APIs, and validate responses via JSON Schema.
- **Mode B — Contract-Free Testing**: Test any HTTP API without OpenAPI documentation using custom methods (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`), headers, query parameters, JSON bodies, auth (`none`, `bearer`, `basic`, `api_key`), expected status codes, optional expected response fields & data types, and latency thresholds. Missing contracts are honestly marked `NOT CONFIGURED` and never treated as security defects.
- **Strict SSRF & URL Security**: Validates URL schemes, DNS resolution, loopback/localhost (`127.0.0.1`, `::1`, `localhost`, decimal/mapped IP forms), private RFC1918 & CGNAT ranges, link-local & cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), redirect targets, timeouts, and response byte limits.
- **Secret Protection**: Auth credentials are encrypted at rest with Fernet (`cryptography`) and automatically redacted from logs, UI summaries, JSON, CSV, and PDF reports.
- **OpenAPI V1 vs V2 Comparison**: Semantic diff classifying breaking vs non-breaking changes with severity labels.
- **Authentication Enforcement Checks**: Verifies valid, missing, and invalid credentials on endpoints explicitly configured as protected.
- **Latency & Performance Analysis**: Bounded repeated-request sampling (1–10 samples; never DDoS/load testing) reporting avg, min, max, and observed p95 latency.
- **Transparent Rule-Based Risk Gate**:
  - Formula: `Health Score = (Passed mandatory checks / Executed mandatory checks) × 100` (displays `Not Available` when 0 mandatory checks ran).
  - **Critical failures ALWAYS block release even if the health score is high (e.g., 90%).**
- **Business Impact Mapping & Fix Suggestions**: Optionally map endpoint paths (e.g., `/order → Checkout`) to show impact alongside evidence-based remediation hints.
- **Defect Simulation Lab**: Controlled in-process sample Food Delivery API (clean reference + 10 configurable defect variants) using ASGI transport so zero SSRF rules are weakened.
- **Persistent SQLite History & Reports**: Save projects, contracts, manual test cases, and audit runs; compare two runs for regressions/fixes; download redacted **JSON**, **CSV**, and **PDF** (`fpdf2`) reports.
- **CLI & GitHub Actions**: Run audits in CI/CD with exit codes `0` (PASS), `1` (BLOCK), and `2` (ERROR).

---

## Project Structure

```text
api-health-tester/
├── app/
│   ├── main.py                      # FastAPI entrypoint
│   ├── config.py                    # Environment & runtime settings
│   ├── database.py                  # SQLite SQLAlchemy setup
│   ├── models.py                    # ORM models
│   ├── schemas.py                   # Pydantic request/response schemas
│   ├── api/routes/                  # REST routes (projects, contracts, audits, reports, settings, lab)
│   ├── engine/                      # Core QA engine (url_security, contract_validator, contract_diff,
│   │                                #   edge_case_generator, auth_tester, latency_analyzer,
│   │                                #   risk_gate, fix_hints, tester)
│   ├── services/                    # Project, audit, and JSON/CSV/PDF report services
│   └── utils/                       # Encryption/redaction & safe JSON/YAML parsing
├── frontend/
│   ├── dashboard.py                 # Streamlit entrypoint (7 sidebar sections)
│   ├── api_client.py                # FastAPI HTTP client
│   ├── components/                  # Styling, KPI cards, badges, Plotly charts
│   └── pages/                       # Dashboard, Projects, New Audit, Contract Compare,
│                                    #   Test Results, Reports & History, Settings
├── contracts/                       # Sample OpenAPI V1, V2-breaking, V2-compatible YAML files
├── config/                          # Sample CLI audit configuration JSON
├── mock_api/server.py               # Controlled clean + 10-defect simulation API
├── reports/                         # Exported report directory
├── tests/                           # Automated pytest suite (Scenarios A–L)
├── .github/workflows/               # Sample GitHub Actions pre-deploy workflow
├── cli.py                           # CI/CD command-line runner
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## Installation

```bash
cd api-health-tester
python -m pip install -r requirements.txt
```

Optional: copy `.env.example` to `.env` to customize ports, paths, or `SECRET_KEY`.

---

## Running the Application

Start the **FastAPI backend** in terminal 1:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Start the **Streamlit frontend** in terminal 2:

```bash
python -m streamlit run frontend/dashboard.py --server.port 8501
```

Open:
- Dashboard UI: `http://localhost:8501`
- FastAPI Interactive Docs: `http://127.0.0.1:8000/docs`

---

## CLI Usage (CI/CD)

```bash
# Run clean Defect Simulation Lab check (exit 0)
python cli.py --lab-variant clean --no-save --output reports/lab_clean.json --pdf-output reports/lab_clean.pdf

# Run defective lab check with all 10 defects (exit 1)
python cli.py --lab-variant all_defects --no-save

# Run a real staging API audit from JSON config
python cli.py --config config/sample_audit_config.json --output reports/audit.json --pdf-output reports/audit.pdf

# Run a saved project workspace by ID
python cli.py --project-id 1 --output reports/project_1.json
```

Exit codes: `0` = PASS, `1` = BLOCK or WARN (strict 100% policy — WARN does not approve deployment), `2` = ERROR / configuration / policy violation.

---

## Running Automated Tests

```bash
pytest -v
```
