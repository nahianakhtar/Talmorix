# Talmorix: Automated Invoice Auditing and Micro Dollar Ledger Reconciliation over MCP

Author: **NAHIAN AKHTAR** · Systems Design, Protocol, ML and Applied AI Engineer (New York, USA) · [subvenyx.com](https://subvenyx.com/)

Zero dependency Python 3.12 REST API, Model Context Protocol (`MCP 2025-11-25`) Streamable HTTP server, and CI batch CLI for exact micro dollar invoice auditing, SHA 256 Merkle root generation, duplicate detection, and Benford first digit conformity scoring.

## Architectural Guarantees

* Eliminates IEEE 754 floating point penny drift by scaling currency values to integer micro dollars (`1 USD = 1,000,000` units) using exact `Decimal` rounding.
* Ships embedded SQLite WAL HTTP 402 metering (`20` free audited invoices per key) with constant time Stripe HMAC SHA 256 webhook upgrades.
* Runs purely on the Python 3.12 standard library (`http.server`, `sqlite3`, `decimal`, `hashlib`, `hmac`).
* Exposes REST JSON (`POST /v1/verify`), MCP Streamable HTTP (`POST /mcp`), and CI batch CLI (`--audit-file`) from `app.py`.

## Endpoints and Interfaces

| Interface | Path or Flag | Purpose |
| :--- | :--- | :--- |
| Health Probe | `GET /health` | Confirms live service, MCP protocol version, and quota policy |
| REST Batch Audit | `POST /v1/verify` | Audits invoice batches and enforces HTTP 402 quota thresholds |
| MCP HTTP Server | `POST /mcp` | Handles `initialize`, `tools/list`, and metered `verify_invoice_batch` |
| Stripe Webhook | `POST /v1/webhooks/stripe` | Verifies `X-Stripe-Signature` HMAC SHA 256 and upgrades key tier |
| Batch CLI | `python3 app.py --audit-file` | Audits JSON or CSV batches in CI and exits `2` on drift or duplicates |

## Quickstart

```bash
ruff check .
PYTHONPATH=. pytest -q
python3 app.py
```

## Container Build

```bash
docker build -t talmorix:1.0.0 .
docker run --rm -p 8080:8080 talmorix:1.0.0
```

## License

MIT License. Copyright (c) 2026 Nahian Akhtar, Subvenyx Systems International.
