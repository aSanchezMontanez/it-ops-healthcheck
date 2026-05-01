# it-ops-healthcheck

Small Python CLI for validating IT asset and service health from anonymized inventory data.

In this updated portfolio it supports Information Systems operation: service status, asset reliability, ownership, documentation and reporting.

## What it demonstrates

- Inventory-driven health checks.
- Simple rules for operational quality and risk.
- Clear reports for technical and service follow-up.
- Tests, documentation and GitHub Actions.

## Quick start

```bash
python -m pip install -e .
it-ops-healthcheck samples/inventory_secure.json
it-ops-healthcheck samples/inventory_with_findings.json --fail-on never
```

## Testing

```bash
PYTHONPATH=src python -m unittest discover -s tests
python -m compileall .
```

If `python` is not available on the host, use `python3` for local checks.

## Safe usage

Use only anonymized data. Do not publish real hostnames, IPs, customers, credentials or internal service names.
