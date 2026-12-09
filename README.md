# Talmorix: Automated Invoice Auditing and Micro Dollar Ledger Reconciliation over MCP

Author: **NAHIAN AKHTAR** · Systems Design, Protocol, ML and Applied AI Engineer (New York, USA) · [subvenyx.com](https://subvenyx.com/)

Zero dependency Python 3.12 REST API, Model Context Protocol (`MCP 2025-11-25`) Streamable HTTP server, and CI batch CLI for exact micro dollar invoice auditing, double entry debit and credit leg verification, sub threshold split invoice structuring detection, SHA 256 Merkle root generation, duplicate detection, and Benford first digit conformity scoring.

## Architectural Guarantees

* Eliminates IEEE 754 floating point penny drift by scaling currency values to integer micro dollars (`1 USD = 1,000,000` units) using exact `Decimal` `ROUND_HALF_EVEN` arithmetic.
* Enforces balanced double entry debit and credit voucher legs, flags unverified vendor tax identifiers (`tin_verified`), and detects sub threshold split invoice structuring clusters across shared vendor names.
* Ships embedded SQLite WAL HTTP 402 metering (`20` free audited invoices per key) with fail closed, constant time Stripe `Stripe-Signature` (`t=...,v1=...`) HMAC SHA 256 webhook upgrades.
* Runs purely on the Python 3.12 standard library (`http.server`, `sqlite3`, `decimal`, `hashlib`, `hmac`).
* Exposes REST JSON (`POST /v1/verify`), MCP Streamable HTTP (`POST /mcp`), and CI batch CLI (`--audit-file`) from `app.py`.

## Endpoints and Interfaces

| Interface | Path or Flag | Purpose |
| :--- | :--- | :--- |
| Health Probe | `GET /health` | Confirms live service, MCP protocol version, and quota policy |
| REST Batch Audit | `POST /v1/verify` | Audits invoice batches and enforces HTTP 402 quota thresholds |
| MCP HTTP Server | `POST /mcp` | Handles `initialize`, `tools/list`, and metered `verify_invoice_batch` |
| Stripe Webhook | `POST /v1/webhooks/stripe` | Verifies `Stripe-Signature` or `X-Stripe-Signature` HMAC SHA 256 and upgrades key tier |
| Batch CLI | `python3 app.py --audit-file` | Audits JSON or CSV batches in CI and exits `2` on drift, imbalance, structuring, or duplicates |

## Quickstart

```bash
ruff check .
pytest -q
python3 app.py
```

## Container Build

```bash
docker build -t talmorix:1.0.0 .
docker run --rm -p 8080:8080 talmorix:1.0.0
```

## License

Apache License, Version 2.0. Copyright (c) 2026 Nahian Akhtar, Subvenyx Systems International.
