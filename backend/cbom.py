"""Build a CycloneDX 1.6 Cryptographic Bill of Materials from scan findings."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Sequence


def _component(finding: Dict[str, Any], index: int) -> Dict[str, Any]:
    algorithm = str(finding.get("algorithm") or "unknown")
    asset_type = finding.get("asset_type") or "algorithm"
    if asset_type not in {"algorithm", "certificate", "protocol", "related-crypto-material"}:
        asset_type = "algorithm"

    location = finding.get("file_name") or finding.get("asset") or "unspecified"
    line = finding.get("line_number")
    mosca = finding.get("mosca") or {}
    name = algorithm if line is None else f"{algorithm} @ {location}:{line}"

    algorithm_properties: Dict[str, Any] = {
        "primitive": finding.get("primitive") or "other",
        "cryptoFunctions": ["other"],
        "executionEnvironment": "software-plain-ram",
        "implementationPlatform": "generic",
        "certificationLevel": ["none"],
    }
    if finding.get("parameter_set"):
        algorithm_properties["parameterSetIdentifier"] = str(finding["parameter_set"])
    if finding.get("mode"):
        algorithm_properties["mode"] = str(finding["mode"])
    if finding.get("classical_security_level") is not None:
        algorithm_properties["classicalSecurityLevel"] = finding["classical_security_level"]
    if finding.get("nist_quantum_security_level") is not None:
        algorithm_properties["nistQuantumSecurityLevel"] = finding["nist_quantum_security_level"]

    properties = [
        {"name": "ecdat:severity", "value": str(finding.get("severity", ""))},
        {"name": "ecdat:quantum_status", "value": str(finding.get("quantum_status", ""))},
        {"name": "ecdat:location", "value": str(location)},
        {"name": "ecdat:business_criticality", "value": str(finding.get("business_criticality", ""))},
        {"name": "ecdat:data_lifetime", "value": str(finding.get("data_lifetime", ""))},
        {"name": "ecdat:compliance", "value": str(finding.get("compliance", ""))},
        {"name": "ecdat:pqc_alternative", "value": str(finding.get("pqc_alternative", ""))},
        {"name": "ecdat:latency", "value": str(finding.get("latency_note", ""))},
        {"name": "ecdat:cost", "value": str(finding.get("cost_note", ""))},
        {
            "name": "ecdat:mosca",
            "value": (
                f"x={mosca.get('x_shelf_life_years')} "
                f"y={mosca.get('y_migration_years')} "
                f"z={mosca.get('z_crqc_years')} "
                f"category={mosca.get('mosca_category')}"
            ),
        },
    ]
    if line is not None:
        properties.append({"name": "ecdat:line", "value": str(line)})

    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto-{index}",
        "name": name,
        "cryptoProperties": {
            "assetType": asset_type,
            "algorithmProperties": algorithm_properties,
        },
        "properties": properties,
    }


def build_cyclonedx_cbom(scan_data: Dict[str, Any], findings: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Return a CycloneDX JSON document listing every classified cryptographic asset."""
    components = [_component(item, index) for index, item in enumerate(findings, start=1)]
    analyzed_at = str(scan_data.get("analyzed_at") or datetime.now(timezone.utc).isoformat())
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": analyzed_at,
            "tools": [{"vendor": "ECDAT", "name": "Enterprise Cryptographic Discovery & Analysis Tool", "version": "1.0"}],
            "component": {
                "type": "application",
                "name": "ecdat-scan",
                "version": "1",
            },
        },
        "components": components,
    }
