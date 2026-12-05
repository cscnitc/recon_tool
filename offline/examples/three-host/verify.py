"""Run the installed CSC offline CLI from an empty project directory."""
import argparse
from itertools import product
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


EXAMPLE = Path(__file__).resolve().parent
EXPECTED = {
    "portal.example.test": ("192.0.2.10", 443, ["/portal"], ["/api/portal", "/api/shared"], ["portalId"]),
    "shell.example.test": ("192.0.2.12", 22, [], [], []),
    "shop.example.test": ("2001:db8::11", 8443, ["/shop"], ["/api/shared", "/api/shop"], ["shopId"]),
}


def check_bundle(bundle):
    expected_files = {"report.txt", "report.json", "report.csv", "report.md", "run-meta.json", "snapshot.json"}
    missing = expected_files - {path.name for path in bundle.iterdir() if path.is_file()}
    if missing:
        raise ValueError(f"missing report outputs in {bundle}: {sorted(missing)}")
    counts = json.loads((bundle / "run-meta.json").read_bytes())["counts"]
    if counts != {"hosts": 3, "ports": 3, "urls": 2}:
        raise ValueError(f"unexpected counts in {bundle}: {counts}")
    actual = {}
    for row in json.loads((bundle / "report.json").read_bytes()):
        [address] = row["ips"]
        [service] = row["ports"]
        [api] = row["source_records"].get("api_analysis", [{}])
        actual[row["host"]] = (address, service["port"], row["urls"],
                               api.get("js_endpoints", []), api.get("params", []))
    if actual != EXPECTED:
        raise ValueError(f"unexpected host attribution in {bundle}: {actual}")
    snapshot = (bundle / "snapshot.json").read_bytes()
    findings = json.loads(snapshot)["entities"]
    if sum(key.startswith('["service",') for key in findings) != 3:
        raise ValueError(f"unexpected service IDs in {bundle}")
    return snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recon", default="recon", help="installed recon executable")
    args = parser.parse_args()
    executable = shutil.which(args.recon)
    if executable is None:
        parser.error("install the offline package before running the demo")
    executable = str(Path(executable).absolute())
    config = EXAMPLE / "recon.example.toml"
    with TemporaryDirectory(prefix="csc-recon-demo-") as directory:
        root = Path(directory)

        def run(*flags, code=0, diagnostic=None):
            result = subprocess.run([executable, *map(str, flags)], cwd=root, text=True,
                                    capture_output=True, timeout=15)
            if result.returncode != code or (diagnostic and diagnostic not in result.stderr):
                raise RuntimeError(f"recon {' '.join(map(str, flags))}: {result.stderr}")
            return result.stdout

        run("check", "--config", config)
        expected = None
        for mode, workers in product(("audit", "ctf"), (1, 4)):
            output = root / f"{mode}-{workers}"
            run("run", "--config", config, "--profile", mode, "--import-workers", workers,
                "--out-dir", output, "--quiet")
            [folder] = output.iterdir()
            stage_files = ("passive-results.json", "active-results.json", "api-findings.json", "checkpoint.json")
            if not all((folder / name).is_file() for name in stage_files) or not (folder / "tools").is_dir():
                raise ValueError(f"missing processed outputs in {folder}")
            snapshot = check_bundle(folder / "report")
            if expected is None:
                expected = snapshot
                run("report", "--config", config, "--out-dir", folder, "--overwrite", "--quiet")
                if check_bundle(folder / "report") != expected:
                    raise ValueError("rebuild changed the snapshot")
            if snapshot != expected:
                raise ValueError(f"snapshot differs for {mode} with {workers} workers")

        merged = root / "merged"
        terminal = run("merge", "--in", EXAMPLE / "csc-exports", "--out", merged)
        if check_bundle(merged) != expected:
            raise ValueError("processed CSC exports differ from the saved-input snapshot")
        supplied_values = ("synthetic-fixture-value", "portalId=fixture", "shopId=fixture")
        for value in supplied_values:
            if value in terminal or any(value.encode() in path.read_bytes()
                                        for path in merged.iterdir() if path.is_file()):
                raise ValueError("processed report includes a supplied fixture value")
        diff = json.loads(run("diff", "--baseline", folder / "report/snapshot.json",
                              "--candidate", merged / "snapshot.json", "--diff-format", "json"))
        if any(diff[key] for key in ("added", "removed", "changed")):
            raise ValueError("equivalent service exports produced snapshot drift")

        rejected = root / "rejected-artifacts"
        shutil.copytree(EXAMPLE / "artifacts", rejected)
        submitted = rejected / "api-findings.json"
        submitted.write_text(json.dumps([{"host": "outside.invalid", "urls": ["/check"]}]))
        for label, diagnostic in (
            ("scope", "outside the approved inputs"),
            ("processed", "contains processed findings; use recon merge"),
        ):
            if label == "processed":
                shutil.copyfile(EXAMPLE / "csc-exports/dev4.json", submitted)
            output = root / label
            run("run", "--config", config, "--artifacts", rejected, "--out-dir", output,
                "--quiet", code=1, diagnostic=diagnostic)
            [failed] = output.iterdir()
            if (failed / "report").exists() or not (failed / "failure.json").is_file():
                raise ValueError(f"expected a failed run without a report in {failed}")
    print("Verified 3 hosts, 3 services, and 2 URLs across both modes and worker counts.")
    print("CSC merge preserved JavaScript findings and produced no drift against the saved-input run.")
    print("Verified sensitive-value removal, output paths, and both rejected-input diagnostics.")


if __name__ == "__main__":
    main()
