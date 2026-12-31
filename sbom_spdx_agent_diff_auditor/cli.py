"""CLI entrypoint for sbom-spdx-agent-diff-auditor."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import SbomAuditError, audit_sbom_diff


def _demo_pair() -> Dict[str, Any]:
    before = {
        "spdxVersion": "SPDX-2.3",
        "documentDescribes": ["SPDXRef-app"],
        "packages": [
            {"SPDXID": "SPDXRef-app", "name": "agent-service", "versionInfo": "1.0.0", "licenseConcluded": "MIT"},
            {"SPDXID": "SPDXRef-httpx", "name": "httpx", "versionInfo": "0.27.0", "licenseConcluded": "BSD-3-Clause"},
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-httpx"}
        ],
    }
    after = {
        "spdxVersion": "SPDX-2.3",
        "documentDescribes": ["SPDXRef-app"],
        "packages": [
            {"SPDXID": "SPDXRef-app", "name": "agent-service", "versionInfo": "1.0.0", "licenseConcluded": "MIT"},
            {"SPDXID": "SPDXRef-httpx", "name": "httpx", "versionInfo": "0.27.2", "licenseConcluded": "BSD-3-Clause"},
            {"SPDXID": "SPDXRef-helper", "name": "fast-xml", "versionInfo": "1.2.0", "licenseConcluded": "GPL-3.0-only"},
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-httpx"},
            {"spdxElementId": "SPDXRef-httpx", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-helper"},
        ],
    }
    return {"before": before, "after": after}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sbom-spdx-agent-diff-auditor",
        description="Diff SPDX/CycloneDX SBOMs before and after agent edits for license regressions.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in SPDX transitive copyleft demo")
    parser.add_argument("--input", type=str, help="Path to JSON payload containing 'before' and 'after' SBOMs")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        pair = _demo_pair()
        report = audit_sbom_diff(pair["before"], pair["after"])
        if args.json:
            print(json.dumps({"demo": True, "report": report.to_dict()}, indent=2))
        else:
            print(
                f"demo compliant={report.compliant} added={list(report.added_components)} "
                f"transitive={list(report.added_transitive_components)}"
            )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not {"before", "after"} <= set(payload):
            raise SbomAuditError("JSON input must contain 'before' and 'after' SBOM objects")
        report = audit_sbom_diff(
            payload["before"],
            payload["after"],
            require_hashes_on_new=bool(payload.get("require_hashes_on_new", False)),
        )
    except (OSError, json.JSONDecodeError, SbomAuditError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(
            f"compliant={report.compliant} format={report.sbom_format} "
            f"added={len(report.added_components)} findings={len(report.findings)}"
        )
    return 0 if report.compliant else 1


if __name__ == "__main__":
    raise SystemExit(main())
