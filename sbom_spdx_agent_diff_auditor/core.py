"""Core SPDX/CycloneDX SBOM parser, transitive graph resolver, and license-regression auditor."""
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


PERMISSIVE_LICENSES = frozenset({
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "0BSD",
    "Unlicense",
    "CC0-1.0",
    "Python-2.0",
})

WEAK_COPYLEFT_LICENSES = frozenset({
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "MPL-2.0",
    "EPL-2.0",
})

STRONG_COPYLEFT_LICENSES = frozenset({
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "SSPL-1.0",
})

LICENSE_TOKEN_RE = re.compile(r"[A-Za-z0-9.\-+]+")


class SbomAuditError(ValueError):
    """Raised when an SBOM document is malformed or unsupported."""


@dataclass(frozen=True)
class SbomComponent:
    """Normalized software component from SPDX or CycloneDX."""

    component_id: str
    name: str
    version: str
    license_expr: str
    purl: str = ""
    supplier: str = ""
    hashes: Tuple[str, ...] = ()
    dependency_depth: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "component_id": self.component_id,
            "name": self.name,
            "version": self.version,
            "license_expr": self.license_expr,
            "purl": self.purl,
            "supplier": self.supplier,
            "hashes": list(self.hashes),
            "dependency_depth": self.dependency_depth,
        }


@dataclass(frozen=True)
class SbomFinding:
    """Single compliance, license-regression, or provenance finding."""

    code: str
    severity: str
    component: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "component": self.component,
            "message": self.message,
        }


@dataclass(frozen=True)
class SbomDiffAuditReport:
    """Compliance diff report comparing pre-agent and post-agent SBOMs."""

    compliant: bool
    sbom_format: str
    added_components: Tuple[str, ...]
    added_transitive_components: Tuple[str, ...]
    removed_components: Tuple[str, ...]
    changed_versions: Tuple[str, ...]
    findings: Tuple[SbomFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "compliant": self.compliant,
            "sbom_format": self.sbom_format,
            "added_components": list(self.added_components),
            "added_transitive_components": list(self.added_transitive_components),
            "removed_components": list(self.removed_components),
            "changed_versions": list(self.changed_versions),
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _compute_depths(roots: Sequence[str], edges: Dict[str, List[str]]) -> Dict[str, int]:
    depths: Dict[str, int] = {}
    queue: List[Tuple[str, int]] = [(r, 0) for r in roots]
    while queue:
        node, depth = queue.pop(0)
        if node in depths and depths[node] <= depth:
            continue
        depths[node] = depth
        for child in edges.get(node, []):
            queue.append((child, depth + 1))
    return depths


def _parse_spdx(doc: Dict[str, Any]) -> Tuple[str, Dict[str, SbomComponent]]:
    packages = doc.get("packages")
    if not isinstance(packages, list):
        raise SbomAuditError("SPDX document must contain a 'packages' list")

    edges: Dict[str, List[str]] = {}
    roots: List[str] = list(doc.get("documentDescribes", [])) if isinstance(doc.get("documentDescribes"), list) else []
    for rel in doc.get("relationships", []):
        if not isinstance(rel, dict):
            continue
        rtype = str(rel.get("relationshipType", "")).upper()
        src = str(rel.get("spdxElementId", ""))
        dst = str(rel.get("relatedSpdxElement", ""))
        if rtype == "DESCRIBES" and src == "SPDXRef-DOCUMENT" and dst:
            roots.append(dst)
        elif rtype in ("DEPENDS_ON", "RUNTIME_DEPENDENCY_OF", "CONTAINS") and src and dst:
            edges.setdefault(src, []).append(dst)

    if not roots and packages:
        first_id = str(packages[0].get("SPDXID", ""))
        if first_id:
            roots.append(first_id)

    depths = _compute_depths(roots, edges)
    root_set = set(roots)
    components: Dict[str, SbomComponent] = {}

    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        spdx_id = str(pkg.get("SPDXID", ""))
        name = str(pkg.get("name", "")).strip()
        if not name or spdx_id in root_set:
            continue
        version = str(pkg.get("versionInfo", "")).strip()
        lic = str(pkg.get("licenseConcluded") or pkg.get("licenseDeclared") or "NOASSERTION").strip()
        supplier = str(pkg.get("supplier", "")).strip()
        purl = ""
        for ext in pkg.get("externalRefs", []):
            if isinstance(ext, dict) and ext.get("referenceType") == "purl":
                purl = str(ext.get("referenceLocator", ""))
                break
        hashes = tuple(
            f"{c.get('algorithm', '').lower()}:{c.get('checksumValue', '')}"
            for c in pkg.get("checksums", [])
            if isinstance(c, dict) and c.get("checksumValue")
        )
        depth = depths.get(spdx_id, 1)
        components[name] = SbomComponent(
            component_id=spdx_id or name,
            name=name,
            version=version,
            license_expr=lic,
            purl=purl,
            supplier=supplier,
            hashes=hashes,
            dependency_depth=max(1, depth),
        )
    return "SPDX", components


def _parse_cyclonedx(doc: Dict[str, Any]) -> Tuple[str, Dict[str, SbomComponent]]:
    raw_comps = doc.get("components")
    if not isinstance(raw_comps, list):
        raise SbomAuditError("CycloneDX document must contain a 'components' list")

    edges: Dict[str, List[str]] = {}
    root_ref = ""
    meta = doc.get("metadata")
    if isinstance(meta, dict) and isinstance(meta.get("component"), dict):
        root_ref = str(meta["component"].get("bom-ref", ""))

    for dep in doc.get("dependencies", []):
        if not isinstance(dep, dict):
            continue
        ref = str(dep.get("ref", ""))
        depends_on = [str(d) for d in dep.get("dependsOn", [])]
        if ref:
            edges[ref] = depends_on

    depths = _compute_depths([root_ref] if root_ref else [], edges)
    components: Dict[str, SbomComponent] = {}

    for comp in raw_comps:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name", "")).strip()
        if not name:
            continue
        bom_ref = str(comp.get("bom-ref", name))
        version = str(comp.get("version", "")).strip()
        lic_tokens: List[str] = []
        for entry in comp.get("licenses", []):
            if not isinstance(entry, dict):
                continue
            if "expression" in entry:
                lic_tokens.append(str(entry["expression"]))
            elif isinstance(entry.get("license"), dict):
                lic_obj = entry["license"]
                lic_tokens.append(str(lic_obj.get("id") or lic_obj.get("name") or ""))
        lic_expr = " AND ".join(t for t in lic_tokens if t) or "NOASSERTION"
        supplier_obj = comp.get("supplier")
        supplier = str(supplier_obj.get("name", "")) if isinstance(supplier_obj, dict) else str(supplier_obj or "")
        hashes = tuple(
            f"{h.get('alg', '').lower()}:{h.get('content', '')}"
            for h in comp.get("hashes", [])
            if isinstance(h, dict) and h.get("content")
        )
        depth = depths.get(bom_ref, 1)
        components[name] = SbomComponent(
            component_id=bom_ref,
            name=name,
            version=version,
            license_expr=lic_expr,
            purl=str(comp.get("purl", "")),
            supplier=supplier.strip(),
            hashes=hashes,
            dependency_depth=max(1, depth),
        )
    return "CycloneDX", components


def parse_sbom(doc: Dict[str, Any]) -> Tuple[str, Dict[str, SbomComponent]]:
    """Parse an SPDX 2.x or CycloneDX 1.x JSON SBOM dictionary."""
    if not isinstance(doc, dict):
        raise SbomAuditError("SBOM document must be a JSON object")
    if "spdxVersion" in doc or "packages" in doc:
        return _parse_spdx(doc)
    if doc.get("bomFormat") == "CycloneDX" or "components" in doc:
        return _parse_cyclonedx(doc)
    raise SbomAuditError("Unrecognized SBOM format: expected SPDX or CycloneDX JSON")


def _license_tier(license_expr: str) -> str:
    upper = license_expr.strip().upper()
    if not upper or upper in ("NOASSERTION", "NONE", "UNKNOWN"):
        return "unknown"
    tokens = [t for t in LICENSE_TOKEN_RE.findall(license_expr) if t.upper() not in ("AND", "OR", "WITH")]
    if any(t in STRONG_COPYLEFT_LICENSES or t.upper().startswith(("GPL", "AGPL", "SSPL")) for t in tokens):
        return "strong_copyleft"
    if any(t in WEAK_COPYLEFT_LICENSES or t.upper().startswith(("LGPL", "MPL", "EPL")) for t in tokens):
        return "weak_copyleft"
    if tokens and all(t in PERMISSIVE_LICENSES for t in tokens):
        return "permissive"
    return "custom"


def audit_sbom_diff(
    before_sbom: Dict[str, Any],
    after_sbom: Dict[str, Any],
    denied_licenses: Sequence[str] = tuple(sorted(STRONG_COPYLEFT_LICENSES)),
    require_hashes_on_new: bool = False,
) -> SbomDiffAuditReport:
    """Diff before and after SBOMs for transitive additions and license regressions."""
    fmt_before, before_map = parse_sbom(before_sbom)
    fmt_after, after_map = parse_sbom(after_sbom)
    sbom_format = fmt_after if fmt_before == fmt_after else f"{fmt_before}->{fmt_after}"

    added = sorted(set(after_map) - set(before_map))
    removed = sorted(set(before_map) - set(after_map))
    common = sorted(set(before_map) & set(after_map))

    added_transitive: List[str] = []
    changed_versions: List[str] = []
    findings: List[SbomFinding] = []
    denied_set = set(denied_licenses)

    for name in added:
        comp = after_map[name]
        if comp.dependency_depth >= 2:
            added_transitive.append(name)
            findings.append(
                SbomFinding(
                    "NEW_TRANSITIVE_PACKAGE",
                    "info",
                    name,
                    f"Agent introduced transitive dependency '{name}@{comp.version}' (depth={comp.dependency_depth})",
                )
            )

        tier = _license_tier(comp.license_expr)
        tokens = set(LICENSE_TOKEN_RE.findall(comp.license_expr))
        if tier == "strong_copyleft" or (tokens & denied_set):
            findings.append(
                SbomFinding(
                    "DENIED_COPYLEFT_LICENSE",
                    "critical",
                    name,
                    f"New package '{name}@{comp.version}' carries restricted license '{comp.license_expr}'",
                )
            )
        elif tier == "unknown":
            findings.append(
                SbomFinding(
                    "UNKNOWN_OR_NOASSERTION_LICENSE",
                    "error",
                    name,
                    f"New package '{name}@{comp.version}' has unverified license '{comp.license_expr}'",
                )
            )

        if require_hashes_on_new and not comp.hashes:
            findings.append(
                SbomFinding(
                    "MISSING_SBOM_HASH",
                    "error",
                    name,
                    f"New package '{name}@{comp.version}' lacks cryptographic checksums",
                )
            )

    tier_rank = {"permissive": 0, "weak_copyleft": 1, "custom": 1, "unknown": 2, "strong_copyleft": 3}
    for name in common:
        old_c = before_map[name]
        new_c = after_map[name]
        if old_c.version != new_c.version:
            changed_versions.append(f"{name}:{old_c.version}->{new_c.version}")
        old_tier = _license_tier(old_c.license_expr)
        new_tier = _license_tier(new_c.license_expr)
        if tier_rank.get(new_tier, 1) > tier_rank.get(old_tier, 1):
            findings.append(
                SbomFinding(
                    "LICENSE_REGRESSION",
                    "critical" if new_tier == "strong_copyleft" else "error",
                    name,
                    f"License regressed for '{name}': '{old_c.license_expr}' -> '{new_c.license_expr}'",
                )
            )

    has_blocking = any(f.severity in ("critical", "error") for f in findings)
    return SbomDiffAuditReport(
        compliant=not has_blocking,
        sbom_format=sbom_format,
        added_components=tuple(added),
        added_transitive_components=tuple(added_transitive),
        removed_components=tuple(removed),
        changed_versions=tuple(changed_versions),
        findings=tuple(findings),
    )
