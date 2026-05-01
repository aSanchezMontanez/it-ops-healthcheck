from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable


VALID_ENVIRONMENTS = {"dev", "test", "staging", "pre", "prod"}
VALID_CRITICALITIES = {"low", "medium", "high", "critical"}
SENSITIVE_PROTOCOLS = {"ssh", "rdp", "postgres", "postgresql", "mysql", "mariadb", "oracle", "database"}


@dataclass(frozen=True)
class Finding:
    severity: str
    asset: str
    check: str
    message: str


def _finding(severity: str, asset: str, check: str, message: str) -> Finding:
    return Finding(severity=severity, asset=asset, check=check, message=message)


def validate_inventory(inventory: dict[str, Any]) -> list[Finding]:
    """Validate an IT inventory.

    The function returns findings instead of raising exceptions so it can be
    used by a CLI, tests or a future API.
    """
    findings: list[Finding] = []

    assets = inventory.get("assets")
    if not isinstance(assets, list):
        return [_finding("FAIL", "inventory", "schema", "Inventory must contain an 'assets' list.")]

    if not assets:
        return [_finding("WARN", "inventory", "schema", "Inventory has no assets.")]

    for asset in assets:
        findings.extend(_validate_asset(asset))

    if not any(f.severity in {"FAIL", "WARN"} for f in findings):
        findings.append(_finding("OK", "inventory", "baseline", "No operational or security findings detected."))

    return findings


def _validate_asset(asset: Any) -> list[Finding]:
    findings: list[Finding] = []

    if not isinstance(asset, dict):
        return [_finding("FAIL", "asset", "schema", "Each asset must be an object.")]

    name = str(asset.get("name") or "unnamed-asset")

    for field in ("name", "environment", "segment", "criticality", "services"):
        if field not in asset:
            findings.append(_finding("FAIL", name, "required-field", f"Asset is missing required field '{field}'."))

    environment = str(asset.get("environment", "")).lower()
    if environment and environment not in VALID_ENVIRONMENTS:
        findings.append(_finding("WARN", name, "environment", f"Unexpected environment '{environment}'."))

    criticality = str(asset.get("criticality", "")).lower()
    if criticality and criticality not in VALID_CRITICALITIES:
        findings.append(_finding("WARN", name, "criticality", f"Unexpected criticality '{criticality}'."))

    segment = str(asset.get("segment", "")).strip().lower()
    if not segment or segment in {"unknown", "none", "tbd"}:
        findings.append(_finding("FAIL", name, "network-segment", "Asset must have a meaningful network segment."))

    services = asset.get("services", [])
    if not isinstance(services, list):
        findings.append(_finding("FAIL", name, "services-schema", "Asset services must be a list."))
        return findings

    if not services:
        findings.append(_finding("WARN", name, "services", "Asset has no declared services."))

    for service in services:
        findings.extend(_validate_service(name, service, criticality))

    return findings


def _validate_service(asset_name: str, service: Any, asset_criticality: str) -> list[Finding]:
    findings: list[Finding] = []

    if not isinstance(service, dict):
        return [_finding("FAIL", asset_name, "service-schema", "Each service must be an object.")]

    service_name = str(service.get("name") or "unnamed-service")
    label = f"{asset_name}/{service_name}"

    for field in ("name", "port", "protocol", "public", "auth_required", "tls_required"):
        if field not in service:
            findings.append(_finding("FAIL", label, "required-field", f"Service is missing required field '{field}'."))

    port = service.get("port")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        findings.append(_finding("FAIL", label, "port", f"Invalid port '{port}'."))

    protocol = str(service.get("protocol", "")).lower()
    public = bool(service.get("public", False))
    auth_required = bool(service.get("auth_required", False))
    tls_required = bool(service.get("tls_required", False))
    stores_data = bool(service.get("stores_data", False))
    backup_required = bool(service.get("backup_required", False))

    if public:
        if not tls_required:
            findings.append(_finding("FAIL", label, "public-service-tls", f"Public service '{service_name}' must require TLS."))
        if not auth_required:
            findings.append(_finding("FAIL", label, "public-service-auth", f"Public service '{service_name}' must require authentication."))
        if isinstance(port, int) and port != 443:
            findings.append(_finding("WARN", label, "public-port", f"Public service '{service_name}' normally should use port 443."))
        if protocol in SENSITIVE_PROTOCOLS:
            findings.append(_finding("FAIL", label, "sensitive-public-service", f"Sensitive service '{service_name}' must not be public."))

    if stores_data and asset_criticality in {"high", "critical"} and not backup_required:
        findings.append(_finding("FAIL", label, "backup", f"Data service '{service_name}' on a high-criticality asset needs a backup requirement."))

    if not findings:
        findings.append(_finding("OK", label, "service-baseline", f"Service '{service_name}' has no baseline findings."))

    return findings


def summarize(findings: Iterable[Finding]) -> dict[str, int]:
    summary = {"OK": 0, "WARN": 0, "FAIL": 0}
    for finding in findings:
        summary[finding.severity] = summary.get(finding.severity, 0) + 1
    return summary


def format_report(findings: list[Finding]) -> str:
    summary = summarize(findings)
    lines = [
        "IT Ops Healthcheck report",
        f"OK: {summary.get('OK', 0)} | WARN: {summary.get('WARN', 0)} | FAIL: {summary.get('FAIL', 0)}",
        "",
    ]

    for finding in findings:
        lines.append(f"[{finding.severity}] {finding.asset} / {finding.check}: {finding.message}")

    return "\n".join(lines)
