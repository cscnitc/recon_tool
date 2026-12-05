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

    def test_duplicate_ipv6_service_does_not_produce_snapshot_drift(self):
        source = self.project / "csc-exports"
        bundle = self.root / "duplicate"
        result = self.recon("merge", "--in", source, "--out", bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        duplicate_snapshot = bundle / "snapshot.json"
        services = self.service_ids(duplicate_snapshot)
        self.assertEqual({identity for identity in services if identity[1] == "shop.example.test"}, {
            ("service", "shop.example.test", "2001:db8::11", 8443),
        })

        stage = source / "dev3.json"
        rows = json.loads(stage.read_bytes())
        stage.write_text(json.dumps([row for row in rows if row["ip"]]))
        equivalent = self.root / "equivalent"
        result = self.recon("merge", "--in", source, "--out", equivalent)
        self.assertEqual(result.returncode, 0, result.stderr)
        equivalent_snapshot = equivalent / "snapshot.json"
        self.assertEqual(duplicate_snapshot.read_bytes(), equivalent_snapshot.read_bytes())
        result = self.recon("diff", "--baseline", duplicate_snapshot,
                            "--candidate", equivalent_snapshot, "--diff-format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        diff = json.loads(result.stdout)
        self.assertEqual((diff["added"], diff["removed"], diff["changed"]), ({}, {}, {}))

    def test_shared_address_keeps_ip_only_observation_independent(self):
        hostname = "one.example.test"
        address = "192.0.2.8"
        source = self.project / "csc-exports"
        (source / "dev2.json").write_text(json.dumps([
            {"host": host, "ips": [address]} for host in (hostname, "two.example.test")
        ]))
        (source / "dev3.json").write_text(json.dumps([
            {"host": host, "ip": "", "port": 443, "service": "https", "http": None, "dirs": []}
            for host in (hostname, address)
        ]))
        (source / "dev4.json").write_text("[]")
        bundle = self.root / "shared"
        result = self.recon("merge", "--in", source, "--out", bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ambiguous IP", result.stderr)
        self.assertEqual(self.service_ids(bundle / "snapshot.json"), {
            ("service", hostname, hostname, 443),
            ("service", address, address, 443),
        })

    def test_multiple_addresses_and_transports_remain_distinct(self):
        hostname = "shop.example.test"
        ipv4, ipv6 = "192.0.2.8", "2001:db8::11"
        source = self.project / "csc-exports"
        (source / "dev3.json").write_text(json.dumps([
            {"host": hostname, "ip": address, "port": port, "protocol": protocol,
             "service": "demo", "http": None, "dirs": []}
            for address, port, protocol in (
                (ipv4, 8443, "tcp"), (ipv6, 8443, "tcp"), ("", 8443, "tcp"),
                (ipv6, 8443, "udp"), ("", 8443, "udp"), ("", 9443, "tcp"),
            )
        ]))
        bundle = self.root / "distinct"
        result = self.recon("merge", "--in", source, "--out", bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.service_ids(bundle / "snapshot.json"), {
            ("service", hostname, ipv4, 8443),
            ("service", hostname, ipv6, 8443),
            ("service", hostname, hostname, 8443),
            ("service", hostname, ipv6, 8443, "udp"),
            ("service", hostname, hostname, 9443),
        })

    def service_ids(self, path):
        entities = json.loads(path.read_bytes())["entities"]
        return {tuple(json.loads(key)) for key in entities if key.startswith('["service",')}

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
