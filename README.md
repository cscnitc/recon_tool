# CSC Recon

`recon` turns saved DNS, service, URL, and JavaScript exports into a readable
asset report and a snapshot you can compare with a later run.

**Targets and scope → saved passive results → saved active results → saved JS/API inputs → reports and snapshots**

Use `recon run` to process saved inputs and `recon merge` to combine
already-processed CSC exports. The optional HTTP health check uses
`127.0.0.1`. The offline package imports results from producer tools.

## Install and try the demo

Use Linux and Python 3.11 or newer with SQLite support. From a CSC checkout:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./offline
fixture="$PWD/offline/examples/three-host"
demo=$(mktemp -d)
recon check --config "$fixture/recon.example.toml"
recon run --config "$fixture/recon.example.toml" --out-dir "$demo"
cat "$demo"/run-*/report/report.txt
```

Expect **3 hosts, 3 services, and 2 URLs**. The shop's IPv6 service appears
once across two exports. Both web hosts retain the shared JavaScript path.
The demo needs no scanner binaries or API keys.

For a release install, download the wheel, `SHA256SUMS`, and the demo ZIP from
[CSC releases](https://github.com/cscnitc/recon_tool/releases) once a release is
published. In that directory, create and activate a virtual environment as above:

```sh
sha256sum -c SHA256SUMS
python -m pip install ./csc_recon_offline-*.whl
unzip csc-recon-demo-*.zip
python three-host/verify.py
```

## Run your own project

Copy [the sample TOML](offline/recon.example.toml) to `recon.toml`. Add
`targets.txt`, an allowlist in `scope.txt`, and saved files under `artifacts/`.
Use [the input guide](offline/HANDOFF.md) for accepted names and fields.

| To do this | Use |
| --- | --- |
| Validate paths and scope | `recon check --config recon.toml` |
| Process saved inputs | `recon run --profile local` or `recon run --profile ctf` |
| Combine processed CSC files | `recon merge --in processed --out report` |
| Rebuild a report | `recon report --out-dir out/run-EXAMPLE --overwrite` |
| Compare two snapshots | `recon diff --baseline old/snapshot.json --candidate new/snapshot.json` |

| Common flags | What they control |
| --- | --- |
| `--config`, `--profile` | Select the TOML file and its settings. Explicit CLI values override TOML for that run. |
| `--in`, `--scope`, `--exclude` | Select the target list, allowlist, and optional exclusions. Exclusions win in audit and CTF. |
| `--import-workers` | Read independent files within a stage in parallel. Default is 2 in audit and 4 in CTF. |
| `--output-format`, `--quiet` | Choose or suppress terminal report output. The bundle is still saved. |
| `--resume`, `--overwrite` | Resume an incomplete artifact run, or replace a bundle with `report` or `merge`. |

Each run writes processed stage files, a checkpoint, per-export `tools/`
summaries, and a `report/` bundle. Start with `report.txt` for people,
`report.json` or `report.csv` for data, and `snapshot.json` for comparisons.
`report.md` summarizes the run and `run-meta.json` records hashes, coverage,
and diagnostics. See the [manual](offline/man/recon-tool.1) for every flag,
format, and exit code.

## Find the right owner

| Branch | Owns | Tools in branch code and the offline handoff |
| --- | --- | --- |
| `main` | Integrated CLI, docs, examples, and release checks | Installs `recon` from `offline/`. |
| `dev1` | Config, scope, stage order, and checkpoints | The installed runner imports saved files and groups them by stage. |
| `dev2` | Passive discovery and DNS | Branch code includes Subfinder, dnsx, crt.sh, Cert Spotter, Chaos, and Amass. `recon` reads passive JSON/JSONL, saved Subfinder and Amass lists, and DNS exports. |
| `dev3` | Active service observations | Branch code includes Naabu, Nmap, httpx, ffuf, and optional Masscan and Feroxbuster support. `recon` reads service JSON/JSONL, Nmap XML, and httpx JSONL. |
| `dev4` | JavaScript and API observations | Branch code includes gau, waybackurls, Katana, LinkFinder, and SecretFinder integrations. `recon` reads saved URL lists and local scripts, or merges processed JS/API fields. |
| `dev5` | Reporting and snapshots | The installed reporter uses temporary SQLite indexes, writes text/JSON/CSV/Markdown, and can recover a partially published bundle. |

The tool list describes the producer branch code reviewed for this release.
A combined producer runner and dashboard are roadmap work. The existing
module flags and native JSON contracts live in the [CSC contract](contracts.md).

Start contributing with the [team handoff](offline/handoff/README.md).
The installable code lives in `offline/recon_offline/`, the demo in
`offline/examples/`, and the tests and benchmarks in `offline/tests/`
and `offline/benchmarks/`.

```sh
python offline/examples/three-host/verify.py
(cd offline && python -m unittest discover -s tests -q)
python offline/benchmarks/report_memory.py --workload mixed
```
