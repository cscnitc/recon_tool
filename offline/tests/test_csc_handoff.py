"""Exercise the producer export contracts through the installed CLI entry."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples" / "three-host"
SYNTHETIC_VALUE = "synthetic-handoff-value-do-not-export"


class CscHandoffTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.project = self.root / "project"
        shutil.copytree(FIXTURE, self.project)

    def recon(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-c",
             "from recon_offline.dev1.cli import main; raise SystemExit(main())", *map(str, args)],
            cwd=self.root, env={**os.environ, "PYTHONPATH": str(ROOT)}, text=True,
            capture_output=True, timeout=15,
        )

    def test_processed_exports_preserve_host_findings_and_remove_values(self):
        source = self.project / "csc-exports"
        api_path = source / "dev4.json"
        api = json.loads(api_path.read_bytes())
        api[0].update({
            "urls": [f"https://portal.example.test/portal?user={SYNTHETIC_VALUE}"],
            "js_endpoints": [
                f"/portal.js?download={SYNTHETIC_VALUE} -> /api/portal?portalId={SYNTHETIC_VALUE}",
                f"/api/shared?user={SYNTHETIC_VALUE}",
            ],
            "params": [f"secret={SYNTHETIC_VALUE}"],
            "secrets_hint": [json.dumps({"type": "fixture", "value": SYNTHETIC_VALUE})],
            "secrets": [SYNTHETIC_VALUE],
            "notes": [SYNTHETIC_VALUE],
        })
        api_path.write_text(json.dumps(api))
        original = api_path.read_bytes()
        bundle = self.root / "report"
        result = self.recon("merge", "--in", source, "--out", bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(api_path.read_bytes(), original)
        self.assertNotIn(SYNTHETIC_VALUE, result.stdout + result.stderr)
        for path in bundle.iterdir():
            self.assertNotIn(SYNTHETIC_VALUE.encode(), path.read_bytes(), path.name)

        rows = json.loads((bundle / "report.json").read_bytes())
        hosts = {row["host"]: row for row in rows}
        self.assertEqual(set(hosts), {"portal.example.test", "shop.example.test", "shell.example.test"})
        portal = hosts["portal.example.test"]
        shop = hosts["shop.example.test"]
        self.assertEqual(portal["urls"], ["/portal"])
        self.assertEqual(shop["ips"], ["2001:db8::11"])
        self.assertEqual(shop["ports"], [{"port": 8443, "service": "https"}])
        [observation] = portal["source_records"]["api_analysis"]
        self.assertEqual(observation["js_endpoints"], ["/api/portal", "/api/shared"])
        self.assertEqual(observation["params"], ["portalId", "secret", "user"])
        self.assertEqual(len(observation["secrets_hint"]), 1)
        self.assertNotIn("secrets", observation)
        self.assertNotIn("api_analysis", hosts["shell.example.test"]["source_records"])
        entities = json.loads((bundle / "snapshot.json").read_bytes())["entities"]
        for host in ("portal.example.test", "shop.example.test"):
            self.assertIn(json.dumps(["js_endpoint", host, "/api/shared"], separators=(",", ":")), entities)

        result = self.recon("report", "--config", self.project / "recon.example.toml",
                            "--out-dir", source, "--quiet")
        self.assertEqual(result.returncode, 0, result.stderr)
        rebuilt = source / "report"
        self.assertEqual((rebuilt / "snapshot.json").read_bytes(), (bundle / "snapshot.json").read_bytes())
        for path in rebuilt.iterdir():
            self.assertNotIn(SYNTHETIC_VALUE.encode(), path.read_bytes(), path.name)

    def test_raw_run_rejects_a_processed_dev4_export_with_a_merge_hint(self):
        artifacts = self.project / "artifacts"
        (artifacts / "api-findings.json").unlink()
        shutil.copyfile(self.project / "csc-exports/dev4.json", artifacts / "dev4.json")
        output = self.root / "runs"
        result = self.recon("run", "--config", self.project / "recon.example.toml",
                            "--out-dir", output)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("contains processed findings; use recon merge", result.stderr)
        [attempt] = output.iterdir()
        self.assertFalse((attempt / "report").exists())
        failure = json.loads((attempt / "failure.json").read_bytes())
        self.assertEqual(failure["stages"]["api_analysis"], "failed")
