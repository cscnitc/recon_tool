"""Combine processed stage files into reports. Runs offline."""
import argparse
import csv
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import shutil
import sqlite3
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

if __name__ == "__main__" and not __package__:
    sys.path[0] = str(Path(__file__).resolve().parents[2])

from recon_offline.dev1.output_settings import REPORT_FILES
from recon_offline.dev1.stages import LEGACY_FILES, STAGE_FILES, STAGE_LABELS
from recon_offline.dev3.artifacts import invalid_record_host, invalid_service_field, ip_literal, strings
from recon_offline.dev3.scope import normalized_name

from recon_offline.dev5.finding_store import FindingStore
from recon_offline.dev5.report_transaction import WORK_PREFIX, publish_report, recover_report
from recon_offline.dev5.snapshot import VERSION as SNAPSHOT_VERSION, snapshot
from recon_offline.dev5.render import csv_row, TERMINAL_HOST_LIMIT, host_report_block, host_report_header, terminal_text

REPORT_FORMAT_VERSION = 2


def invalid_field(stage, record, *, mode=None):
    if field := invalid_record_host(record):
        return field
    if stage == "passive_recon":
        ips = record.get("ips")
        if not isinstance(ips, list) or not all(map(ip_literal, ips)) or (
            not ips and record.get("discovered") is not True and not record.get("dns")
        ):
            return "ips"
        observations = record.get("dns", [])
        if not isinstance(observations, list) or not all(
            isinstance(item, dict) and all(isinstance(item.get(key), str) for key in ("type", "value"))
            for item in observations
        ):
            return "dns"
        if "aliases" in record:
            if not strings(record["aliases"]):
                return "aliases"
            try:
                for alias in record["aliases"]:
                    if not normalized_name(alias):
                        return "aliases"
            except ValueError:
                return "aliases"
    elif stage == "active_recon":
        field = invalid_service_field(record, mode=mode)
        if field:
            return field
    else:
        for key in ("urls", "js_endpoints", "params", "secrets_hint", "secrets"):
            if (key in record or key == "urls") and not strings(record.get(key)):
                return key
    for key in ("source_tool", "banner"):
        if key in record and not isinstance(record[key], str):
            return key
    return None


def read_inputs(directory, store):
    hashes = {}
    diagnostics = []
    status = {}
    for stage, name in STAGE_FILES.items():
        path = directory / name
        legacy = directory / LEGACY_FILES[stage]
        if not path.exists() and not path.is_symlink() and legacy.is_file():
            path = legacy
        try:
            raw = path.read_bytes()
            rows = json.loads(raw)
            hashes[path.name] = hashlib.sha256(raw).hexdigest()
            del raw
        except (ValueError, OSError, RecursionError) as exc:
            raise ValueError(f"cannot read {path}: {exc}") from exc
        if not isinstance(rows, list):
            raise ValueError(f"{path} must contain a JSON array")
        records = []
        for index, row in enumerate(rows):
            field = invalid_field(stage, row)
            if field is not None:
                diagnostics.append(f"{name}[{index}]: invalid {field}")
            else:
                records.append(row)
        store.add(stage, records)
        status[stage] = {
            "records": len(records),
            "rejected": len(rows) - len(records),
            "empty": not rows,
            "execution": "degraded" if any(
                r.get("source_tool") == "none" or r.get("status") in ("degraded", "placeholder")
                for r in records
            ) else "unknown",
        }
        del rows, records
    return hashes, diagnostics, status


def host_record(host, observations):
    item = {"host": host, "ips": [], "ports": [], "tech": [], "urls": [],
            "notes": [], "source_records": {}}
    ports = set()
    for stage, row, joined in observations:
        item["source_records"].setdefault(stage, []).append(row)
        if joined:
            item["notes"].append("joined on ip")
        if stage == "passive_recon":
            item["ips"].extend(map(normalized_name, row["ips"]))
        elif stage == "active_recon":
            if row["ip"]:
                item["ips"].append(normalized_name(row["ip"]))
            ports.add((row["port"], row["service"], row.get("protocol", "tcp")))
            http = row["http"] or {}
            item["tech"].extend(http.get("tech", []))
            path = http.get("path")
            if isinstance(path, str) and path.startswith("/") and not path.startswith("//"):
                item["urls"].append(path)
        else:
            item["urls"].extend(row["urls"])
    for key in ("ips", "tech", "urls", "notes"):
        item[key] = sorted(set(item[key]))
    item["ports"] = [
        {"port": port, "service": service, **({"protocol": protocol} if protocol != "tcp" else {})}
        for port, service, protocol in sorted(ports)
    ]
    return item


def merge(inputs, diagnostics):
    with FindingStore(":memory:") as store:
        for stage in STAGE_FILES:
            store.add(stage, inputs[stage])
        store.resolve(diagnostics)
        return [host_record(host, rows) for host, rows in store.groups()]


def write_host_reports(stage, store, *, preview_limit):
    counts = dict.fromkeys(("hosts", "ports", "urls"), 0)
    service_count = 0
    preview = []
    report_json = stage / "report.json"
    text_body = stage / ".report-body"
    with report_json.open("w", encoding="utf-8") as structured, text_body.open("w", encoding="utf-8") as text:
        structured.write("[")
        for host, rows in store.groups():
            record = host_record(host, rows)
            structured.write(",\n" if counts["hosts"] else "\n")
            structured.write("  " + json.dumps(record, indent=2).replace("\n", "\n  "))
            counts["hosts"] += 1
            counts["ports"] += len(record["ports"])
            counts["urls"] += len(record["urls"])
            entities = snapshot([record])["entities"]
            store.save_entities(entities)
            service_count += sum(key.startswith('["service",') for key in entities)
            block = host_report_block(record, entities)
            text.write(block)
            if counts["hosts"] <= preview_limit:
                preview.append(block)
        structured.write("\n]\n" if counts["hosts"] else "]\n")
    header = host_report_header(counts["hosts"], service_count, counts["urls"])
    with (stage / "report.txt").open("w", encoding="utf-8") as text, text_body.open(encoding="utf-8") as body:
        text.write(header)
        shutil.copyfileobj(body, text)
    return counts, [header, *preview]


def write_entity_reports(stage, store):
    with (stage / "snapshot.json").open("w", encoding="utf-8") as snapshot_file, (
        stage / "report.csv"
    ).open("w", encoding="utf-8", newline="") as csv_file:
        snapshot_file.write('{\n  "entities": {')
        writer = csv.writer(csv_file, lineterminator="\n")
        writer.writerow(("kind", "host", "address", "port", "detail"))
        any_rows = False
        for identity, body in store.entities():
            snapshot_file.write(",\n" if any_rows else "\n")
            any_rows = True
            snapshot_file.write("    " + json.dumps(identity) + ": "
                                + body.replace("\n", "\n    "))
            kind, host, *parts = json.loads(identity)
            if kind == "service":
                address, port, *protocol = parts
                detail = " ".join([*protocol, *json.loads(body)["services"]])
                writer.writerow(csv_row(kind, host, address, port, detail))
            elif kind == "ip":
                writer.writerow(csv_row(kind, host, parts[0], "", ""))
            else:
                writer.writerow(csv_row(kind, host, "", "", " ".join(parts)))
        if any_rows:
            snapshot_file.write("\n  ")
        snapshot_file.write(f'}},\n  "version": {SNAPSHOT_VERSION}\n}}\n')


def saved_tool_provenance(destination, input_hashes):
    """Keep source links when rebuilding a report from the same processed files."""
    try:
        previous = json.loads((destination / "run-meta.json").read_bytes())
    except (OSError, ValueError, RecursionError):
        return {}, "unknown"
    if not isinstance(previous, dict):
        return {}, "unknown"
    if previous.get("inputs") != input_hashes:
        coverage = {"api_coverage": {"status": "unknown"}} if "api_coverage" in previous else {}
        return coverage, "unknown"
    provenance = {key: previous[key] for key in (
        "artifact_inputs", "tool_outputs", "format_warnings", "api_coverage", "import_attempts"
    ) if key in previous}
    modules = previous.get("modules")
    api = modules.get("api_analysis") if isinstance(modules, dict) else None
    execution = api.get("execution") if isinstance(api, dict) else None
    coverage = provenance.get("api_coverage")
    if isinstance(coverage, dict) and coverage.get("status") in ("not_applicable", "unavailable"):
        execution = coverage["status"]
    return provenance, execution if execution in ("not_applicable", "unavailable", "ok") else "unknown"


def report(source, destination, *, run_info=None, quiet=False, output_format="text",
           overwrite=False, format_warnings=()):
    if destination.is_symlink():
        raise ValueError("report output directory cannot be a symbolic link")
    destination.mkdir(parents=True, exist_ok=True)
    exports = (*REPORT_FILES.values(), "snapshot.json")
    bundle_names = (*exports, "run-meta.json")
    with (destination / ".report.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with TemporaryDirectory(dir=destination, prefix=WORK_PREFIX) as temporary:
            stage = Path(temporary)
            recover_report(destination, bundle_names, stage)
            try:
                counts, preview, diagnostics = build_report(
                    source, destination, stage, exports, bundle_names, run_info=run_info,
                    quiet=quiet, output_format=output_format, overwrite=overwrite,
                    format_warnings=format_warnings,
                )
            except sqlite3.Error as exc:
                raise ValueError(f"cannot build report index in {destination}: {exc}") from exc
        selected = None
        if not quiet and output_format != "text":
            selected = (destination / REPORT_FILES[output_format]).open(encoding="utf-8", newline="")
    print_report(destination, counts, preview, diagnostics, format_warnings, selected, quiet)



def build_report(source, destination, stage, exports, bundle_names, *, run_info, quiet,
                 output_format, overwrite, format_warnings):
    started = datetime.now(timezone.utc).isoformat()
    database = stage / "findings.sqlite3"
    with FindingStore(database) as store:
        try:
            hashes, diagnostics, status = read_inputs(source, store)
        except ValueError as exc:
            raise ValueError(f"report was not regenerated: {exc}") from exc
        store.resolve(diagnostics)
        preview_limit = TERMINAL_HOST_LIMIT if not quiet and output_format == "text" else 0
        counts, preview = write_host_reports(stage, store, preview_limit=preview_limit)
        write_entity_reports(stage, store)
    database.unlink()
    meta = {
        "report_format_version": REPORT_FORMAT_VERSION,
        "started": started,
        "finished": datetime.now(timezone.utc).isoformat(),
        "mode": None,
        "scope_sha256": None,
        "effective_rate": None,
        "effective_threads": None,
        "override": {"used": None, "reason": None},
        "inputs": hashes,
        "modules": status,
        "counts": counts,
        "diagnostics": diagnostics,
    }
    if run_info is not None:
        for name, result in status.items():
            if result["rejected"] or result["execution"] == "degraded":
                raise ValueError(f"{STAGE_LABELS[name]}: invalid or degraded stage output")
            result["execution"] = run_info.get("stages", {}).get(name, "ok")
        meta.update(run_info)
    else:
        provenance, execution = saved_tool_provenance(destination, hashes)
        meta.update(provenance)
        if status["api_analysis"]["execution"] != "degraded":
            status["api_analysis"]["execution"] = execution
    # Only aggregate fields are rendered into the shareable Markdown.
    markdown = (
        "# Recon report\n\n"
        f"- Hosts: {counts['hosts']}\n- Ports: {counts['ports']}\n"
        f"- URLs: {counts['urls']}\n\n"
        "| Source | Accepted records | Rejected records | Execution |\n"
        "| --- | ---: | ---: | --- |\n"
    )
    for name, result in status.items():
        execution = result["execution"].replace("_", " ")
        markdown += f"| {STAGE_LABELS[name]} | {result['records']} | {result['rejected']} | {execution} |\n"

    (stage / "report.md").write_text(markdown, encoding="utf-8")
    meta["reports"] = {}
    for name in exports:
        with (stage / name).open("rb") as stream:
            meta["reports"][name] = hashlib.file_digest(stream, "sha256").hexdigest()
    manifest = destination / "run-meta.json"
    incomplete_run = run_info is not None and not (manifest.exists() or manifest.is_symlink())
    for name in bundle_names:
        path = destination / name
        if not path.is_symlink() and path.is_dir():
            raise ValueError(f"expected a report file, found a directory at {path}")
    if not overwrite and not incomplete_run and any(
        (destination / name).exists() or (destination / name).is_symlink() for name in bundle_names
    ):
        raise ValueError(f"report files already exist in {destination}; use --overwrite to replace them")
    previous_warnings = meta.get("format_warnings", [])
    if not isinstance(previous_warnings, list):
        previous_warnings = []
    meta["format_warnings"] = list(dict.fromkeys(
        [message for message in previous_warnings if isinstance(message, str)] + list(format_warnings)
    ))
    (stage / "run-meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    publish_report(destination, bundle_names, stage)
    return counts, preview, diagnostics


def print_report(destination, counts, preview, diagnostics, format_warnings, selected, quiet):
    for warning in format_warnings:
        print(terminal_text(f"warning: {warning}"), file=sys.stderr)
    for diagnostic in diagnostics:
        print(terminal_text(f"note: {diagnostic}"), file=sys.stderr)
    if selected is not None:
        with selected:
            shutil.copyfileobj(selected, sys.stdout)
    if not quiet:
        message = terminal_text(f"wrote report bundle to {destination}")
        if selected is None:
            print(message)
            print()
            print("".join(preview), end="")
            if counts["hosts"] > TERMINAL_HOST_LIMIT:
                print(f"\nShowing {TERMINAL_HOST_LIMIT} of {counts['hosts']} hosts. Full report at "
                      f"{terminal_text(str(destination / 'report.txt'))}")
        else:
            print(message, file=sys.stderr)


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    parser.add_argument("--in", dest="source", type=Path, required=True, help="read the three processed JSON files here")
    parser.add_argument("--out", dest="destination", type=Path, required=True, help="write the report files here")
    parser.add_argument("--overwrite", action="store_true", help="replace existing report files")
    args = parser.parse_args(argv)
    try:
        report(args.source, args.destination, overwrite=args.overwrite)
    except (ValueError, OSError) as exc:
        parser.error(terminal_text(str(exc)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
