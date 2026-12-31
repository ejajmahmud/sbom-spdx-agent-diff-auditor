import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sbom_spdx_agent_diff_auditor import SbomAuditError, audit_sbom_diff, parse_sbom
from sbom_spdx_agent_diff_auditor.cli import main


class TestSbomSpdxAgentDiffAuditor(unittest.TestCase):
    def test_clean_spdx_upgrade_remains_compliant(self):
        before = {
            "spdxVersion": "SPDX-2.3",
            "documentDescribes": ["SPDXRef-app"],
            "packages": [
                {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0.0", "licenseConcluded": "MIT"},
                {"SPDXID": "SPDXRef-req", "name": "requests", "versionInfo": "2.31.0", "licenseConcluded": "Apache-2.0"},
            ],
            "relationships": [
                {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-req"}
            ],
        }
        after = {
            "spdxVersion": "SPDX-2.3",
            "documentDescribes": ["SPDXRef-app"],
            "packages": [
                {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0.0", "licenseConcluded": "MIT"},
                {"SPDXID": "SPDXRef-req", "name": "requests", "versionInfo": "2.32.0", "licenseConcluded": "Apache-2.0"},
                {"SPDXID": "SPDXRef-idna", "name": "idna", "versionInfo": "3.7", "licenseConcluded": "BSD-3-Clause"},
            ],
            "relationships": [
                {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-req"},
                {"spdxElementId": "SPDXRef-req", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-idna"},
            ],
        }
        rep = audit_sbom_diff(before, after)
        self.assertTrue(rep.compliant)
        self.assertEqual(rep.added_transitive_components, ("idna",))
        self.assertEqual(rep.changed_versions, ("requests:2.31.0->2.32.0",))

    def test_spdx_transitive_copyleft_and_noassertion_blocked(self):
        before = {
            "spdxVersion": "SPDX-2.3",
            "documentDescribes": ["SPDXRef-app"],
            "packages": [
                {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0.0", "licenseConcluded": "MIT"},
                {"SPDXID": "SPDXRef-a", "name": "pkg-a", "versionInfo": "1.0", "licenseConcluded": "MIT"},
            ],
            "relationships": [
                {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-a"}
            ],
        }
        after = {
            "spdxVersion": "SPDX-2.3",
            "documentDescribes": ["SPDXRef-app"],
            "packages": [
                {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0.0", "licenseConcluded": "MIT"},
                {"SPDXID": "SPDXRef-a", "name": "pkg-a", "versionInfo": "1.0", "licenseConcluded": "MIT"},
                {"SPDXID": "SPDXRef-gpl", "name": "gpl-trans", "versionInfo": "0.9", "licenseConcluded": "AGPL-3.0-only"},
                {"SPDXID": "SPDXRef-unk", "name": "mystery", "versionInfo": "0.1", "licenseConcluded": "NOASSERTION"},
            ],
            "relationships": [
                {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-a"},
                {"spdxElementId": "SPDXRef-a", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-gpl"},
                {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-unk"},
            ],
        }
        rep = audit_sbom_diff(before, after, require_hashes_on_new=True)
        self.assertFalse(rep.compliant)
        codes = {f.code for f in rep.findings}
        self.assertIn("DENIED_COPYLEFT_LICENSE", codes)
        self.assertIn("UNKNOWN_OR_NOASSERTION_LICENSE", codes)
        self.assertIn("MISSING_SBOM_HASH", codes)
        self.assertIn("gpl-trans", rep.added_transitive_components)

    def test_cyclonedx_license_regression_detected(self):
        before = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"bom-ref": "app", "name": "app"}},
            "components": [
                {"bom-ref": "libx", "name": "libx", "version": "1.0.0", "licenses": [{"license": {"id": "MIT"}}]}
            ],
        }
        after = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"bom-ref": "app", "name": "app"}},
            "components": [
                {"bom-ref": "libx", "name": "libx", "version": "2.0.0", "licenses": [{"expression": "GPL-3.0-only"}]}
            ],
        }
        rep = audit_sbom_diff(before, after)
        self.assertFalse(rep.compliant)
        self.assertEqual(rep.sbom_format, "CycloneDX")
        self.assertIn("LICENSE_REGRESSION", {f.code for f in rep.findings})

    def test_parse_sbom_errors_on_unrecognized_input(self):
        with self.assertRaises(SbomAuditError):
            parse_sbom({"foo": "bar"})
        with self.assertRaises(SbomAuditError):
            parse_sbom("not-a-dict")

    def test_removed_component_and_custom_denied_license_policy(self):
        before = {
            "bomFormat": "CycloneDX",
            "components": [
                {"bom-ref": "old", "name": "legacy-lib", "version": "1.0", "licenses": [{"license": {"id": "MIT"}}]}
            ],
        }
        after = {
            "bomFormat": "CycloneDX",
            "components": [
                {"bom-ref": "mpl", "name": "mpl-lib", "version": "1.1", "licenses": [{"license": {"id": "MPL-2.0"}}]}
            ],
        }
        rep = audit_sbom_diff(before, after, denied_licenses=("MPL-2.0",))
        self.assertFalse(rep.compliant)
        self.assertEqual(rep.removed_components, ("legacy-lib",))
        self.assertIn("DENIED_COPYLEFT_LICENSE", {f.code for f in rep.findings})

    def test_cli_demo_and_input_file(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertFalse(demo["report"]["compliant"])
        self.assertEqual(demo["report"]["added_transitive_components"], ["fast-xml"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sbom_diff.json"
            p.write_text(
                json.dumps({
                    "before": {"spdxVersion": "SPDX-2.3", "packages": []},
                    "after": {
                        "spdxVersion": "SPDX-2.3",
                        "packages": [{"SPDXID": "SPDXRef-mit", "name": "mitlib", "versionInfo": "1.0", "licenseConcluded": "MIT"}],
                    },
                }),
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["compliant"])


if __name__ == "__main__":
    unittest.main()
