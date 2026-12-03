# Integrated Automated Vulnerability Assessment and Prioritization Platform for SME Web Applications

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React 18](https://img.shields.io/badge/React-18-61DAFB.svg?logo=react&logoColor=black)](https://react.dev/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED.svg?logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![OWASP ZAP](https://img.shields.io/badge/DAST-OWASP%20ZAP-00549E.svg)](https://www.zaproxy.org/)

> **MSIT Capstone Project**  
> **Repository:** [https://github.com/bmory09/sme-vuln-prioritization-platform](https://github.com/bmory09/sme-vuln-prioritization-platform/)

---

## Overview

Small-to-medium enterprises (SMEs) increasingly rely on customer-facing web applications, e-commerce portals, and cloud-hosted APIs while operating without dedicated Application Security (AppSec) teams or commercial vulnerability management budgets. When lean SME IT teams run standalone open-source Dynamic Application Security Testing (DAST) scanners such as **Zed Attack Proxy (ZAP)**, raw outputs sorted solely by static **Common Vulnerability Scoring System (CVSS)** base scores generate severe alert fatigue and misallocate scarce remediation hours toward low-likelihood vulnerabilities.

This platform provides a **zero-licensing-cost, containerized vulnerability assessment and risk-prioritization solution** designed specifically for SME web estates. It orchestrates automated ZAP scans, sanitizes sensitive HTTP artifacts, enriches findings with daily **Exploit Prediction Scoring System (EPSS)** probabilities and **CISA Known Exploited Vulnerabilities (KEV)** intelligence, and computes a business-contextualized **Composite Risk Score (CRS)** to produce a focused, actionable remediation queue.

---

## Key Features & Architecture

The system is structured as a **three-tier, security-by-design microservice stack** orchestrated via Docker Compose:

1. **Presentation & Access Control Tier (`Tier 1`)**
   * **Web Dashboard UI (`/src/frontend`):** Built with React 18, TypeScript, and Tailwind CSS for asset registration, criticality tagging, scan scheduling, and remediation queue triage.
   * **Auth & RBAC Gateway:** Enforces multi-factor authentication (MFA), short-lived JWT tokens, and Role-Based Access Control separating **Scan Administrators** from **Read-Only Auditors**.
   * **Compliance & Executive Reporting:** Exports formatted PDF executive summaries and machine-readable CSV remediation tickets.

2. **Core Orchestration, Enrichment & Prioritization Tier (`Tier 2`)**
   * **API Gateway & Pre-Scan Gatekeeper (`/src/backend`):** FastAPI control plane enforcing cryptographic domain-ownership verification (`DNS TXT` record or `/.well-known/sme-vuln-verify.txt`), explicit operator consent attestation, and SSRF protection (blocking loopback, RFC 1918 private subnets, and cloud metadata endpoints `169.254.169.254`).
   * **Isolated OWASP ZAP Worker:** Headless ZAP container executing baseline and authenticated active scans inside a restricted Docker bridge network with strict egress allowlists and JVM heap caps (`-Xmx2048m`).
   * **Log Sanitizer & Normalizer:** Redacts `Authorization` headers, session cookies, API keys, and PII patterns via deterministic regex filters before mapping findings to `CWE` and `CVE` identifiers.
   * **Threat-Intelligence Enrichment Service:** Queries the [FIRST.org EPSS API](https://api.first.org/data/v1/epss), NVD CVE 2.0 API, and CISA KEV catalog with 24-hour local caching.
   * **Composite Risk-Prioritization Engine:** Combines CVSS base severity, EPSS exploitation probability, and SME asset criticality alongside deterministic policy overrides for KEV entries and critical authentication/injection flaws.

3. **Persistence, Secrets & Audit Tier (`Tier 3`)**
   * **PostgreSQL 16 Database:** Stores normalized asset inventories, verified domains, scan histories, and prioritized vulnerability records.
   * **Encrypted Secrets Vault:** Isolates target authentication credentials at rest using AES-256 encryption, injecting secrets ephemerally only at scan runtime.
   * **Immutable Audit Log:** Append-only event trail recording scan authorizations, configuration updates, and report exports aligned with ISO/IEC 27001 logging controls.

---

## Composite Risk Score (CRS) Methodology

Each normalized vulnerability is scored on a `0–100` scale using a weighted hybrid formula combining technical impact, real-world exploitation likelihood, and organizational asset criticality:

$$\text{CRS}_{\text{base}} = \min\Big(100,\; 100 \times W_{\text{asset}} \times \big(0.35 \cdot \text{CVSS}_{\text{norm}} + 0.65 \cdot \text{EPSS}_{\text{prob}}\big)\Big)$$

Where:
* $\text{CVSS}_{\text{norm}} = \frac{\text{CVSS Base Score}}{10.0} \in [0, 1]$
* $\text{EPSS}_{\text{prob}} \in [0, 1]$ represents the 30-day exploitation probability retrieved from FIRST.org
* $W_{\text{asset}} \in \{0.60, 0.80, 1.00, 1.25\}$ corresponds to SME-assigned asset criticality tiers (`Low`, `Medium`, `High`, `Critical`)

### Deterministic Ethical & Safety Guardrails
To prevent statistical blind spots on zero-day flaws or proprietary business-logic vulnerabilities lacking CVE history, the engine applies deterministic policy overrides:
* **CISA KEV Override:** Any CVE listed in the CISA Known Exploited Vulnerabilities catalog is elevated to a minimum score of **95 (Tier 1: Immediate)**.
* **Critical Asset Auth/Injection Override:** High-confidence authentication bypass, SQL injection, or remote code execution flaws on `High` or `Critical` assets are elevated to a minimum score of **85 (Tier 1: Immediate)**.

| Priority Tier | CRS Range | Recommended SME Remediation SLA |
| :--- | :---: | :--- |
| **Tier 1: Immediate** | `85 – 100` | Within 48–72 hours (Emergency patch or WAF rule) |
| **Tier 2: High** | `65 – 84` | Within 7–14 days (Next scheduled sprint/maintenance window) |
| **Tier 3: Medium** | `35 – 64` | Within 30 days (Standard monthly maintenance cycle) |
| **Tier 4: Low / Info** | `0 – 34` | Within 90 days or documented risk acceptance |

---

## Repository Structure

```text
sme-vuln-prioritization-platform/
├── src/
│   ├── backend/                 # Python 3.12 FastAPI control plane & services
│   │   ├── api/                 # REST endpoints, RBAC middleware & Gatekeeper
│   │   ├── orchestrator/        # ZAP headless client & async scan scheduler
│   │   ├── sanitizer/           # Regex PII/token redaction & CWE/CVE normalizer
│   │   ├── enrichment/          # FIRST.org EPSS, NVD & CISA KEV async clients
│   │   └── scoring/             # Composite Risk Score (CRS) engine & overrides
│   └── frontend/                # React 18 + TypeScript + Tailwind CSS dashboard
├── infra/
│   ├── docker-compose.yml       # Full-stack multi-container orchestration
│   ├── postgres/                # Relational schema migrations & audit triggers
│   └── network/                 # Isolated ZAP bridge network & egress policies
├── tests/
│   ├── unit/                    # Pytest suites for CRS math, redaction & SSRF guards
│   └── benchmark/               # OWASP Juice Shop validation & alert-reduction scripts
├── docs/
│   ├── architecture/            # System blueprints, ERDs & module specifications
│   └── reports/                 # MSIT Capstone proposal & technical reports
├── .gitignore
└── README.md
```

---

## Quick Start (Local Sandbox & Benchmark)

### Prerequisites
* **Docker Engine 24.0+** and **Docker Compose v2+**
* Minimum **8 GB RAM** (16 GB recommended) and **4 vCPUs**

### 1. Clone the Repository
```bash
git clone https://github.com/bmory09/sme-vuln-prioritization-platform.git
cd sme-vuln-prioritization-platform
```

### 2. Configure Environment Variables
```bash
cp infra/.env.example infra/.env
# Edit infra/.env to set POSTGRES_PASSWORD, JWT_SECRET_KEY, and VAULT_MASTER_KEY
```

### 3. Launch the Platform Stack
```bash
docker compose -f infra/docker-compose.yml up -d --build
```
* **Web Dashboard UI:** `http://localhost:3000`
* **FastAPI Interactive Docs (Swagger):** `http://localhost:8000/docs`

### 4. Run Automated Tests & OWASP Juice Shop Benchmark
```bash
# Execute backend unit & security guardrail tests
docker compose -f infra/docker-compose.yml exec backend pytest -v

# Start local OWASP Juice Shop target in isolated lab profile
docker compose -f infra/docker-compose.yml --profile benchmark up -d juice-shop
```

---

## Version Control & Branching Workflow

This repository follows a protected two-tier branching model to guarantee traceability between architectural documentation, test suites, and source code:

* **`main` (Protected):** Contains stable, peer-reviewed capstone milestone releases tagged sequentially (`v0.1-proposal`, `v0.2-architecture`, `v0.3-scoring-engine`, `v1.0-capstone`). Direct pushes are disabled.
* **`development`:** Primary integration branch where completed features are merged via Pull Requests after passing automated `pytest` checks and linting.
* **Feature & Docs Branches (`feature/*`, `docs/*`):** Short-lived task branches (e.g., `feature/zap-orchestrator`, `feature/epss-enrichment`, `docs/system-architecture`) using [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `sec:`, `docs:`, `test:`).

---

## Ethical Use & Security Notice

This software orchestrates active Dynamic Application Security Testing (DAST) payloads. **Use this platform strictly against web applications you own or have explicit written authorization to test.** Built-in cryptographic domain verification (`DNS TXT` / `/.well-known/`) and private-IP blocklists are enabled by default and must not be bypassed in production deployments.

---

## License

This project is developed as part of the Master of Science in Information Technology (MSIT) Capstone Program and is licensed under the MIT License.
