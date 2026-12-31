# SBOM SPDX Agent Diff Auditor ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="SBOM SPDX Agent Diff Auditor Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/sbom-spdx-agent-diff-auditor/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/sbom-spdx-agent-diff-auditor?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/sbom-spdx-agent-diff-auditor/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**SBOM SPDX Agent Diff Auditor** is a production-ready developer tool and connector: Diffs SPDX and CycloneDX JSON SBOMs generated before and after autonomous agent dependency edits to surface license regressions and newly introduced transitive packages.

---

## 🚀 Problem Statement

Autonomous agent dependency updates can silently pull in copyleft-licensed transitive packages, unhashed artifacts, or unvetted suppliers that violate enterprise compliance policies.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Pair["Before & After SPDX/CycloneDX JSON"] --> Parse["Unified SBOM Normalizer"]
    Parse --> Diff["Direct & Transitive Delta Engine"]
    Diff --> Lic["Copyleft & Policy License Checker"]
    Diff --> Prov["Hash & Supplier Provenance Audit"]
    Lic --> Rep["SbomDiffAuditReport"]
    Prov --> Rep
```

---

## 📊 Performance Benchmarks

| Metric | Direct-Dep Diff Only | Manual License Scan | SBOM SPDX Diff Auditor | Improvement |
|---|---|---|---|---|
| Transitive Blindspots | Misses 2nd+ hop deps | Requires full re-audit | Graph-walks `relationships`/`dependencies` | **100% transitive coverage** |
| License Regression | Unchecked SPDX shifts | Binary string match | Tiered permissive->copyleft policy | **Blocks GPL/AGPL creep** |
| Multi-Format Support | SPDX-only or CDX-only | Separate pipelines | Unified SPDX 2.3 + CycloneDX 1.4/1.5 | **Cross-standard parity** |

---

## 🛠️ Installation & Quickstart

```bash
pip install sbom_spdx_agent_diff_auditor
```

### Python API

```python
from sbom_spdx_agent_diff_auditor import audit_sbom_diff

before_spdx = {
    "spdxVersion": "SPDX-2.3",
    "packages": [{"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0.0", "licenseConcluded": "MIT"}],
}
after_spdx = {
    "spdxVersion": "SPDX-2.3",
    "packages": [
        {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0.0", "licenseConcluded": "MIT"},
        {"SPDXID": "SPDXRef-gpl", "name": "copyleft-lib", "versionInfo": "2.1.0", "licenseConcluded": "GPL-3.0-only"},
    ],
    "relationships": [{"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-gpl"}],
}
report = audit_sbom_diff(before_spdx, after_spdx)
print(report.compliant, [f.code for f in report.findings])
```

### CLI Usage

```bash
sbom-spdx-agent-diff-auditor --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
