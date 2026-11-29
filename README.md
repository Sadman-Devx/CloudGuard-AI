<div align="center">

# 🛡️ CloudGuard AI

**A cloud network security copilot with a digital twin.**
Find risky AWS network exposure, understand *why* it is reachable, and prove a fix works before anyone touches production.

[![CI](https://github.com/Sadman-Devx/CloudGuard-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/Sadman-Devx/CloudGuard-AI/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Django](https://img.shields.io/badge/Django-DRF-092E20?logo=django&logoColor=white)
![React](https://img.shields.io/badge/React-Vite-61DAFB?logo=react&logoColor=black)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Live demo](http://cloudguardssi.duckdns.org:5173) · [API docs](docs/api.md) · [Architecture](docs/architecture.md) · [Security model](docs/security-model.md)

</div>

---

## Why CloudGuard AI?

One forgotten security-group rule (`tcp/5432` from `0.0.0.0/0`) can expose an entire database to the internet.
Small teams rarely have the time to read route tables, network ACLs and security groups together, and
"just fix it in the console" is risky when you cannot tell what the change will break.

CloudGuard AI answers three questions, in order:

1. **What is exposed?** Deterministic rules and a reachability engine, not an LLM guess.
2. **Why is it reachable?** A step-by-step trace from the internet to the resource.
3. **Is the fix safe?** Apply it to a **digital twin** first and see exactly which paths are blocked and which are preserved.

> **Read-only by design.** CloudGuard describes, analyses and simulates. It never creates, changes or
> deletes anything in your cloud, and the "fix as code" output is text for a person to review.

## Features

| | Capability | Details |
|---|---|---|
| 📥 | **Flexible import** | Live AWS (read-only `Describe*`/`List*`/`Get*`), Terraform (`terraform show -json`), CloudFormation (JSON/YAML) or a JSON snapshot |
| ✅ | **Strict validation** | CIDRs, IPs, ports, protocols, identifiers and every cross-reference are checked. **All** problems are reported at once with a JSON path; a rejected upload writes nothing |
| 🗺️ | **Interactive topology** | Internet → gateway → route table → subnet → instance → security group, with a **risk overlay** that highlights internet paths |
| 🔍 | **Rule engine** | Port-based security-group rules (SSH, RDP, databases and more) with severity, evidence and a score |
| 🧭 | **Reachability engine** | `allowed` / `blocked` / `unknown` verdicts with a full reason trace (public IP, routes, NACLs, security groups) |
| 🤖 | **AI copilot** | Explains a finding in plain English and proposes a **schema-validated** structured fix. The model is an advisor, never the source of truth |
| 🧪 | **Digital twin simulation** | Applies a fix to a clone and reports resolved findings, lost/preserved paths, score before/after and a `recommended` flag |
| 📤 | **Fix as code** | Export a simulated fix as AWS CLI, a Terraform patch or a pull-request description |
| 📊 | **Risk dashboard** | Latest score, trend across snapshots, severity mix, top rules and recommended fixes |
| 🕸️ | **Attack-path explorer** | Ranked attack paths, choke points and blast radius on a bundled synthetic demo graph |

## How it works

```mermaid
flowchart LR
    A[AWS / Terraform /<br/>CloudFormation / JSON] --> B[Strict validator]
    B --> C[(Immutable snapshot<br/>+ normalized inventory)]
    C --> D[Topology + risk overlay]
    C --> E[Rule engine]
    C --> F[Reachability engine]
    E --> G[AI copilot<br/>explain + propose fix]
    F --> G
    G --> H[Digital twin<br/>simulation]
    H --> I[Fix as code<br/>AWS CLI · Terraform · PR]
    H --> J[Risk dashboard]
```

**Design principles**

- **Deterministic truth.** Findings and reachability come from tested, pure-Python logic (`backend/domain/`).
- **AI as advisor.** The model explains and proposes; every proposal is schema-validated and re-checked server-side before it can be simulated.
- **Simulate first.** No change is recommended without before/after evidence from the twin.
- **Read-only.** Cloud credentials never travel through the API, and nothing is applied automatically.

### Worked example

Using the bundled `public_database` sample:

| Step | Result |
|---|---|
| Rule engine | `SG-003` **HIGH**: PostgreSQL (5432) open to the internet on `sg-db` |
| Reachability | `internet → i-db-1 · tcp/5432` is **ALLOWED** (public IP, internet-gateway route, NACL and security group all permit it) |
| Proposed fix | `replace_ingress_source`: restrict `tcp/5432` on `sg-db` to `sg-app` |
| Simulation | Finding resolved · `internet → db` **BLOCKED** · `app → db` **preserved** · score **85 → 100** · `recommended` |

## Quick start

### Option A: Docker Compose

```bash
cp .env.example .env
docker compose up --build
```

Frontend <http://localhost:5173> · API <http://localhost:8000/api/health/> · Swagger UI <http://localhost:8000/api/docs/>

### Option B: Local development

**Requirements:** Python 3.12+, Node 22+, PostgreSQL 16 (optional; SQLite is the dev fallback).

```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements/development.txt
export DATABASE_URL=postgresql://cloudguard:change-me@localhost:5432/cloudguard   # omit to use SQLite
python manage.py migrate
python manage.py runserver            # http://localhost:8000

# Frontend (second terminal)
cd frontend
npm install
npm run dev                           # http://localhost:5173 (proxies /api to :8000)
```

### Try the API without the UI

```bash
# Create a project and import a bundled sample
curl -s -X POST localhost:8000/api/projects/ -H 'Content-Type: application/json' -d '{"name":"Demo"}'
curl -s -X POST localhost:8000/api/projects/1/snapshots/from-fixture/ \
     -H 'Content-Type: application/json' -d '{"fixture":"public_database"}'

# Ask a reachability question
curl -s -X POST localhost:8000/api/snapshots/1/reachability/ \
     -H 'Content-Type: application/json' \
     -d '{"source":"internet","destination":"i-db-1","protocol":"tcp","port":5432}'
```

The full endpoint list is in [docs/api.md](docs/api.md) and the live OpenAPI docs at `/api/docs/`.

## Configuration

Copy `.env.example` to `.env`. The most relevant settings:

| Variable | Purpose | Default |
|---|---|---|
| `DATABASE_URL` | PostgreSQL connection (falls back to SQLite in development) | unset |
| `MAX_UPLOAD_BYTES` / `MAX_JSON_DEPTH` | Limits for untrusted configuration JSON | `1000000` / `12` |
| `WRITE_RATE` / `AI_EXPLAIN_RATE` / `SIMULATE_RATE` | Per-client rate limits | `60/min` / `30/min` / `60/min` |
| `AI_PROVIDER` | `meta` for the Meta Model API, or `mock` for an offline, always-labelled demo provider | see settings |
| `META_API_KEY`, `META_MODEL_ID`, `META_API_BASE_URL` | Model API credentials (verify with `python manage.py check_meta_provider`) | unset |
| `AWS_IMPORT_ENABLED` | Enables live AWS import | `false` |
| `AWS_IMPORT_ALLOWED_ROLE_ARNS` / `AWS_IMPORT_ALLOWED_REGIONS` | Allow-lists for live import | unset |

> **Live AWS import is off by default** because the API has no sign-in yet. Enable it only on a private
> deployment, and deploy [`infra/aws-readonly-role.yaml`](infra/aws-readonly-role.yaml) in the target account
> (its policy grants read-only network access and nothing else).

## Project structure

```
backend/        Django + DRF
  apps/         Django apps: projects, cloud_resources, security_engine, ai_copilot, simulations, attack_paths
  domain/       Pure-Python network logic: schema, importers, rules, reachability, simulation, scoring
  common/       Shared API plumbing (error envelope, throttling, limits)
frontend/       React + Vite + Tailwind (Import, Topology, Findings, Dashboard, Attack paths)
sample_data/    Synthetic AWS fixtures (safe, exposed database, broken app→DB connectivity, public database)
infra/          Read-only AWS role template
docs/           Architecture, API, supported semantics, security model, new capabilities, onboarding
```

## Testing and quality

```bash
cd backend  && pytest && ruff check . && ruff format --check .
cd frontend && npm run lint && npm test && npm run build

# Run the backend suite on PostgreSQL instead of in-memory SQLite
TEST_DATABASE_URL=postgresql://cloudguard:change-me@localhost:5432/cloudguard pytest
```

GitHub Actions ([`ci.yml`](.github/workflows/ci.yml)) runs the same checks plus a migrations check against PostgreSQL.

## Security

- Configuration is **parsed, never executed**, with upload-size and JSON-depth limits.
- Credentials are never accepted through the API; live import uses the server's own identity and can assume a read-only role for 15 minutes.
- Every identifier, CIDR and port that reaches exported fix text is validated against a strict pattern. Unsafe values are refused, not escaped.
- Secrets are redacted from logs on a best-effort basis; per-client rate limits protect write, explain and simulate endpoints.

**Known gaps (MVP):** no authentication or per-project authorization yet, and rate-limit counters are per-process.
Do not store sensitive data in a shared deployment. See [docs/security-model.md](docs/security-model.md).

## Limitations

CloudGuard models a documented **subset** of AWS networking: VPCs, subnets, route tables (local and
internet-gateway routes), security groups and basic network ACLs. Anything outside that subset (NAT,
peering, transit gateways, prefix lists, IPv6, IAM) is reported as `unknown`/unsupported rather than guessed.
It is not a penetration test or a compliance tool and does not prove real-world exploitability.
All bundled data is synthetic. Details: [docs/supported-network-semantics.md](docs/supported-network-semantics.md).

## Documentation

| Doc | Contents |
|---|---|
| [Architecture](docs/architecture.md) | Components, data flow, design decisions |
| [API reference](docs/api.md) | Endpoints, error envelope, examples |
| [Supported network semantics](docs/supported-network-semantics.md) | Exactly what is modeled |
| [New capabilities](docs/new-capabilities.md) | Live import, IaC import, fix as code, risk overlay, dashboard |
| [Rule registry](docs/rule-registry-and-new-changes.md) | Rule catalog and recent changes |
| [Security model](docs/security-model.md) | Threat posture and known gaps |
| [Onboarding](docs/onboarding.md) | Contributor guide |

## Roadmap

- Authentication and per-project authorization
- Redis-backed rate limiting for multi-instance deployments
- More AWS constructs: NAT, peering, transit gateway, prefix lists, IPv6
- Additional importers and rule families

## Author

**Shadman** · Software Engineering, Daffodil International University
GitHub: [@Sadman-Devx](https://github.com/Sadman-Devx)


## License

Released under the [MIT License](LICENSE).
