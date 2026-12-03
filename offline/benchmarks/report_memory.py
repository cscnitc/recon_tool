"""Measure ordinary offline runs with GNU time and compare stable report hashes."""
import argparse
from collections import Counter
from hashlib import file_digest
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory


REPORT_FILES = ("report.txt", "report.json", "report.csv", "report.md", "snapshot.json")


def fixture(project, size, workload):
    artifacts = project / "artifacts"
    artifacts.mkdir(parents=True)
    names = [f"asset-{index:05d}.example.test" for index in range(size)]
    hosts = "\n".join(names) + "\n"
    (project / "targets.txt").write_text(hosts)
    (project / "scope.txt").write_text("example.test\n")
    for tool in ("subfinder", "amass"):
        (artifacts / f"{tool}.txt").write_text(hosts)
    with (artifacts / "dns.jsonl").open("w") as dns:
        for name in names:
            dns.write(json.dumps({"name": name, "type": "A", "value": "192.0.2.8"}) + "\n")
    if workload == "mixed":
        add_service_and_api_artifacts(artifacts, names)
    else:
        (artifacts / "active-results.json").write_text("[]")
    (project / "recon.toml").write_text('[defaults]\nartifacts = "artifacts"\nmode = "ctf"\n')


def add_service_and_api_artifacts(artifacts, names):
    (artifacts / "app.js").write_text('fetch("/api/shared?page=1");\n')
    with (artifacts / "active-results.jsonl").open("w") as services, (
        artifacts / "httpx.jsonl"
    ).open("w") as http, (artifacts / "api-findings.jsonl").open("w") as api:
        for index, host in enumerate(names):
            route = f"/landing/{index}"
            address = "192.0.2.8"
            if index % 2:
                http.write(json.dumps({"url": f"https://{host}{route}", "host_ip": address,
                                       "status_code": 200}) + "\n")
            else:
                services.write(json.dumps({
                    "host": host, "ip": address, "port": 443, "service": "https",
                    "http": {"status": 200}, "dirs": [],
                }) + "\n")
            api.write(json.dumps({"host": host, "urls": [route], "scripts": ["app.js"]}) + "\n")


def validate_reports(bundle, manifest, size, workload):
    mixed = workload == "mixed"
    observed = size if mixed else 0
    counts = {"hosts": size, "ports": observed, "urls": observed}
    if manifest["counts"] != counts:
        raise ValueError(f"unexpected report counts: {manifest['counts']}; expected {counts}")
    if mixed:
        stages = ("passive_recon", "active_recon", "api_analysis")
        processed = {name: manifest["modules"][name]["records"] for name in stages}
        if processed != dict.fromkeys(stages, size):
            raise ValueError(f"unexpected processed record counts: {processed}")
        with (bundle / "snapshot.json").open() as stream:
            snapshot = json.load(stream)
        expected = dict.fromkeys(("host", "ip", "dns", "service", "url", "js_endpoint", "parameter"), size)
        actual = Counter(json.loads(key)[0] for key in snapshot["entities"])
        if actual != expected:
            raise ValueError(f"unexpected snapshot finding counts: {dict(actual)}; expected {expected}")
    return counts


def sample(project, checkout, workers, size, workload):
    metrics = project / "time"
    subprocess.run(
        ["/usr/bin/time", "-f", "%e %M", "-o", str(metrics),
         sys.executable, "-B", "-c", "from recon_offline.dev1.cli import main; raise SystemExit(main())",
         "run", "--quiet", "--import-workers", str(workers), "--max-targets", str(size)],
        cwd=project, env={**os.environ, "PYTHONPATH": str(checkout)}, check=True,
    )
    elapsed, peak = metrics.read_text().split()
    [run] = (project / "out").iterdir()
    with (run / "report/run-meta.json").open() as stream:
        manifest = json.load(stream)
    counts = validate_reports(run / "report", manifest, size, workload)
    hashes = {}
    for name in REPORT_FILES:
        with (run / "report" / name).open("rb") as stream:
            hashes[name] = file_digest(stream, "sha256").hexdigest()
    output_bytes = sum(path.stat().st_size for path in run.rglob("*") if path.is_file())
    shutil.rmtree(run)
    return float(elapsed), int(peak), output_bytes, hashes, counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--baseline", type=Path, help="also measure this checkout on the same inputs")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--workload", choices=("passive", "mixed"), default="passive",
                        help="use passive inputs alone or add saved services and API/JS input for every host")
    parser.add_argument("--sizes", nargs="+", type=int)
    sizes_by_workload = {"passive": [1000, 10000, 30000], "mixed": [1000, 10000]}
    args = parser.parse_args()
    sizes = args.sizes or sizes_by_workload[args.workload]
    if args.repeat < 1 or min(sizes) < 1:
        parser.error("repeat and target counts must be positive")
    checkouts = {"current": args.checkout.resolve()}
    if args.baseline:
        checkouts["baseline"] = args.baseline.resolve()
    with TemporaryDirectory(prefix="recon-report-bench-") as folder:
        root = Path(folder)
        for size in sizes:
            project = root / str(size)
            fixture(project, size, args.workload)
            worker_counts = (1, 4)
            if args.workload == "passive":
                worker_counts = {1000: (1,), 30000: (4,)}.get(size, worker_counts)
            expected = None
            for workers in worker_counts:
                samples = {label: [] for label in checkouts}
                for _ in range(args.repeat):
                    for label, checkout in checkouts.items():
                        result = sample(project, checkout, workers, size, args.workload)
                        if expected is None:
                            expected = result[3]
                        if result[3] != expected:
                            raise ValueError(f"report bytes changed for {size} targets, {workers} workers, {label}")
                        samples[label].append(result)
                for label, results in samples.items():
                    print(json.dumps({
                        "build": label, "workload": args.workload, "targets": size,
                        "workers": workers, "repeat": args.repeat, "counts": results[0][4],
                        "median_seconds": median(result[0] for result in results),
                        "peak_rss_mib": round(max(result[1] for result in results) / 1024, 2),
                        "output_bytes": results[0][2], "sha256": expected,
                    }), flush=True)


if __name__ == "__main__":
    main()
