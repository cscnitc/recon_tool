# Dev1, Dev3, Dev5, and main · Integrate the offline workflow

Install the offline package and run the [three-host demo](README.md#install-and-run-the-demo).
Use the matching review patch for your branch. The package lives under
`offline/` in the separate `recon_offline` namespace.

## Dev1 · Runner and config

Copy the [project config](../recon.example.toml) into a project with
`targets.txt`, `scope.txt`, and `artifacts/`. Use these commands from that
project:

```sh
recon check --config recon.toml --profile local
recon run --config recon.toml --profile local --import-workers 1
```

TOML paths are relative to the config file. CLI paths are relative to your
shell. Built-in defaults are applied first, then project defaults, then the
selected profile, then explicit CLI settings. A stage may set its own
worker count. An explicit `--import-workers` overrides all stages for that
run. Worker counts range from 1 to 8, with defaults of 2 for audit and 4
for CTF.

Preflight checks the target list, scope, and exclusions. Then passive,
service, and API stages write their processed arrays in order. Workers
read independent exports within a stage and results merge in input order.
Use the manifest's `stage_import_workers` and `tool_outputs` to verify
the result. For saved tool summaries, format precedence is tool, stage,
then the project default. Unsupported formats warn and fall back.
Per-tool `read_retries` allows 0 to 2 retries for temporary read failures.

A run creates `out/run-…/` with processed stage files, `tools/`,
`checkpoint.json`, and `report/` when complete. To resume an incomplete
artifact run, fix its input and use the same config, profile, and output
root. Substitute its directory name below:

```sh
recon run --config recon.toml --profile local --resume run-EXAMPLE --verbose
```

Check the manifest's `reused_stages` after resume. Completed runs and
loopback runs require a fresh run.

## Dev3 · Service records

Use the [CSC service array](../examples/three-host/csc-exports/dev3.json),
[Nmap XML](../examples/three-host/artifacts/nmap.xml), and
[httpx JSONL](../examples/three-host/artifacts/httpx.jsonl) as references.

For `run`, write `active-results.json`, `active-results.jsonl`, or a legacy
`dev3.json` or `services.json` file. The legacy names also accept JSONL.
Use `host`, `ip`, `port`, `service`, `http`, and `dirs`. Use a literal
address or an empty string for `ip`. Use an HTTP object or `null` for
`http`. Keep `dirs` empty for audit and for rows without HTTP. Saved
Nmap and httpx exports are separate optional inputs. For `merge`, use the
processed `dev3.json` array.

In the demo, two sources report `8443/tcp` on `2001:db8::11`. Confirm that
the shop gets one service and its HTTP status stays 201. The IP-only
record joins the named host when the association is unique. The offline
validator sits beside the existing CSC Dev3 module, which keeps its entry
point.

## Dev5 · Reports and recovery

Use `report.txt` for a readable overview, `report.json` for details,
`report.md` for counts and stage status, and `report.csv` for rows.
Use `snapshot.json` for comparisons. The manifest is `run-meta.json`
and contains hashes, counts, and diagnostics. Reports use temporary
SQLite indexes for grouping and deduplication.

From the temporary directory created by the demo, rebuild a finished run
and then compare its snapshot to the processed CSC example:

```sh
set -- "$demo"/runs/run-*
run_dir="$1"
recon report --config "$fixture/recon.example.toml" --out-dir "$run_dir" --overwrite
recon diff --baseline "$run_dir/report/snapshot.json" --candidate "$demo/merged/snapshot.json"
```

A rebuild preserves unrelated files. A write failure restores the previous
bundle. After an abrupt kill, the next report operation restores the
journaled bundle. API coverage in the manifest carries forward when the
processed input hashes still match.

A hostname-only observation shares an address-based service ID when that
host has exactly one observed IP for the same port and protocol. With
multiple candidate addresses, the hostname-only observation keeps its own
ID. Rebuilding an older snapshot may remove a duplicate hostname-only ID
once. Rebuild both snapshots from their original inputs for a like-for-like
comparison.

## Main · Shared contract and checks

Keep the root quick start, [export guide](../HANDOFF.md), demo fixtures,
and CI aligned. Existing team module flags belong to the CSC contract.
The offline CLI flags and TOML settings belong to the
[offline manual](../man/recon-tool.1). Changes to the shared package
should be reviewed once and carried across the required branches.
