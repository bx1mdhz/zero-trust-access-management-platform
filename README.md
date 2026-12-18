# Zero-Trust Access Management Platform

An offline planning and audit platform for zero-trust access in your own
organisation: identities, devices, resources, access policies, a policy
evaluation engine, access-request approvals, sessions, risk scoring,
dashboard, history and reports — in one local SQLite database.

> **Safety:** this is a planning/audit register only. It does **not**
> connect to any real identity provider (no Entra ID / Okta / LDAP), never
> grants or revokes real access, and stores no passwords or secrets.
> Evaluations record what your policies *would* decide. Use it to design
> and review your zero-trust rules before enforcing them in a real IdP.

## Features

- **Identities** — users/service accounts with department, role, status,
  MFA enrolment and risk level; per-identity risk score.
- **Devices** — trust level (untrusted/managed/trusted) and compliance
  derived from disk encryption + antivirus + OS patching.
- **Resources** — apps/databases/servers with sensitivity
  (public → restricted).
- **Policies** — per-resource or global, per department/role group:
  require MFA, require compliant device, minimum device trust, allowed
  networks (office/VPN/home/public), maximum risk score.
- **Evaluation engine** — simulate an access attempt and get
  **allow / deny / step-up MFA** with human-readable reasons and a
  contextual 0–100 risk score. Every evaluation is recorded.
- **Access requests** — justification required, approval workflow
  (requester cannot self-approve), expiry dates, revocation.
- **Sessions** — recorded on allowed evaluations, individually or
  per-identity revocable.
- **Dashboard, findings, history/audit log, Markdown + CSV reports.**
- **DEMO data** — a fictional organisation, clearly labelled DEMO.

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:3131  →  "Load DEMO data" to explore
```

## CLI

```bash
python cli.py init-demo
python cli.py stats
python cli.py list-policies
python cli.py list-identities
python cli.py list-requests
python cli.py evaluate sara.admin "DEMO Customer Database" --device 1 --network office --mfa --session
python cli.py report                 # Markdown
python cli.py report --format policies-csv
```

The database defaults to `zero_trust.db` next to the code; override with
`--db PATH` (CLI) or the `ZERO_TRUST_DB` environment variable.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q
```

## Structure

| File | Purpose |
|---|---|
| `db.py` | SQLite schema, audit log |
| `identities.py` | Identities, devices, resources, risk scoring, metrics |
| `policies.py` | Policy CRUD + evaluation engine |
| `requests_workflow.py` | Access requests, approvals, sessions |
| `reports.py` | Findings, Markdown + CSV reports |
| `demo_data.py` | Labelled DEMO dataset |
| `app.py` / `cli.py` | Flask UI on port 3131 / command line |

## License

MIT — Copyright (c) 2026 KADIM Mohamed
