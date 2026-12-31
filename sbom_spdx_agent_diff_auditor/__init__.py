"""SPDX and CycloneDX SBOM diff auditor for license regressions and transitive additions."""
from .core import (
    STRONG_COPYLEFT_LICENSES,
    SbomAuditError,
    SbomComponent,
    SbomDiffAuditReport,
    SbomFinding,
    audit_sbom_diff,
    parse_sbom,
)

__version__ = "0.1.0"
__all__ = [
    "STRONG_COPYLEFT_LICENSES",
    "SbomAuditError",
    "SbomComponent",
    "SbomDiffAuditReport",
    "SbomFinding",
    "audit_sbom_diff",
    "parse_sbom",
]
