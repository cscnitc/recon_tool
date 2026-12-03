"""Verify host attribution across the offline CLI stages."""
from itertools import product
import json
import unittest

from test_pipeline import PipelineTest as Fixture


class MultiHostTest(unittest.TestCase):
    setUp = Fixture.setUp
    save = Fixture.save
    invoke = Fixture.invoke
    run_directory = Fixture.run_directory

    def project(self):
        addresses = {
            "portal.example.test": "192.0.2.10",
            "shop.example.test": "192.0.2.11",
            "shell.example.test": "192.0.2.12",
        }
        (self.root / "targets.txt").write_text("\n".join(addresses) + "\n")
        (self.root / "scope.txt").write_text("example.test\n")
        self.save("dev2.json", [{"host": host, "ips": [address]} for host, address in addresses.items()])

        def service(name, port, kind, status=None):
            host = f"{name}.example.test"
            return {"host": host, "ip": addresses[host], "port": port, "service": kind,
                    "http": {"status": status} if status else None, "dirs": []}

        self.save("dev3.json", [service("portal", 443, "https", 200),
                                service("shop", 8443, "https", 201), service("shell", 22, "ssh")])
        (self.artifacts / "httpx.jsonl").write_text(json.dumps({
            "url": "https://portal.example.test/portal", "host_ip": addresses["portal.example.test"],
            "status_code": 200,
        }) + "\n")
        endpoints = []
        for name in ("portal", "shop"):
            script = f"{name}.js"
            (self.artifacts / script).write_text(f'fetch("/api/shared"); fetch("/api/{name}?{name}Id=sample");')
            endpoints.append({"host": f"{name}.example.test", "urls": [f"/{name}"], "scripts": [script]})
        self.save("dev4.json", endpoints)
        return addresses, endpoints

    def test_multi_host_attribution_across_modes_and_workers(self):
        addresses, _ = self.project()
        reference = None
        expected_services = {
            "portal": (443, "https", [200]),
            "shop": (8443, "https", [201]),
            "shell": (22, "ssh", []),
        }
        for mode, workers in product(("audit", "ctf"), (1, 4)):
            with self.subTest(mode=mode, workers=workers):
                run = self.run_directory(self.invoke("--mode", mode, "--import-workers", str(workers)))
                bundle = run / "report"
                manifest = json.loads((bundle / "run-meta.json").read_bytes())
                self.assertEqual(manifest["mode"], mode)
                self.assertEqual(set(manifest["stage_import_workers"].values()), {workers})
                self.assertEqual(set(manifest["stages"].values()), {"ok"})
                self.assertEqual(manifest["counts"], {"hosts": 3, "ports": 3, "urls": 2})
                self.assertEqual(manifest["modules"]["active_recon"]["records"], 4)

                reports = json.loads((bundle / "report.json").read_bytes())
                self.assertCountEqual([host["host"] for host in reports], addresses.keys())
                records = {host["host"]: host for host in reports}
                snapshot = (bundle / "snapshot.json").read_bytes()
                entities = {tuple(json.loads(key)): value for key, value in json.loads(snapshot)["entities"].items()}
                for name, (port, kind, statuses) in expected_services.items():
                    host = f"{name}.example.test"
                    self.assertEqual(records[host]["ips"], [addresses[host]])
                    self.assertEqual(records[host]["ports"], [{"port": port, "service": kind}])
                    services = {key: value["http_status"] for key, value in entities.items()
                                if key[:2] == ("service", host)}
                    self.assertEqual(services, {
                        ("service", host, addresses[host], port): statuses,
                    })
                    api = records[host]["source_records"].get("api_analysis", [])
                    if name == "shell":
                        self.assertEqual(api, [])
                        self.assertEqual(records[host]["urls"], [])
                        continue
                    [record] = api
                    self.assertEqual(records[host]["urls"], [f"/{name}"])
                    self.assertEqual(record["js_endpoints"], sorted(["/api/shared", f"/api/{name}"]))
                    self.assertEqual(record["params"], [f"{name}Id"])
                self.assertEqual({key for key in entities if key[0] == "js_endpoint"}, {
                    ("js_endpoint", f"{name}.example.test", path)
                    for name in ("portal", "shop") for path in ("/api/shared", f"/api/{name}")
                })
                if reference is None:
                    reference = snapshot
                self.assertEqual(snapshot, reference)

    def test_out_of_scope_record_prevents_publication(self):
        _, endpoints = self.project()
        self.save("dev4.json", [*endpoints, {"host": "outside.invalid", "urls": ["/api/extra"]}])
        for mode in ("audit", "ctf"):
            with self.subTest(mode=mode):
                output = self.root / mode
                run = self.run_directory(self.invoke("--mode", mode, "--out-dir", str(output)), code=1)
                failure = json.loads((run / "failure.json").read_bytes())
                self.assertEqual(failure["code"], "INVALID_ARTIFACT")
                self.assertEqual(failure["stages"]["api_analysis"], "failed")
                self.assertIn("outside the approved inputs", failure["error"])
                self.assertFalse((run / "report").exists())


del Fixture
