# CSC Recon

CSC Recon is a team project for scoped reconnaissance and asset reporting.
The goal is to carry findings from target scope through passive discovery,
service observations, and JS/API analysis into one report.

**Dev1 scope and coordination → Dev2 passive discovery → Dev3 service observations → Dev4 JS/API analysis → Dev5 reporting**

| Owner | Role | Handoff |
| --- | --- | --- |
| Dev1 | Validate targets and scope. Coordinate stages. | Approved targets, run settings, and output paths. The saved-input runner handles this demo. |
| Dev2 | Discover hosts and resolve addresses in the producer branch. | `dev2.json` with host and IP records. |
| Dev3 | Produce service and HTTP observations in the producer branch. | `dev3.json` with host, address, port, service, and HTTP fields. |
| Dev4 | Produce URL and JavaScript observations in the producer branch. | `dev4.json` with host, URLs, and any precomputed JS/API findings. |
| Dev5 | Join and report findings under the correct host. | Text, JSON, CSV, Markdown, and a versioned snapshot. |

The producer modules live on their team branches. The installable command in
`offline/` covers the saved-export handoff and reporting. Its demo checks
how those inputs join. The full producer chain remains an integration goal.
See the [CSC contract](contracts.md) for the team interfaces and the
[contributor handoff](offline/handoff/README.md) for ownership and verification.

## Try the saved-export handoff

Use Linux and Python 3.11 or newer with SQLite support. Clone the repo and
run the example from the checkout root:

```sh
git clone https://github.com/cscnitc/recon_tool.git
cd recon_tool
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./offline
python offline/examples/three-host/verify.py
fixture="$PWD/offline/examples/three-host"
demo=$(mktemp -d)
recon merge --in "$fixture/csc-exports" --out "$demo/report"
cat "$demo/report/report.txt"
```

Expect **3 hosts, 3 services, and 2 URLs**. The demo also checks that both web
hosts retain the shared JavaScript path and that the shop's hostname-only and
IPv6 records produce one service ID. The saved-input and processed CSC paths
produce matching snapshots. The demo also verifies output paths, removal of
synthetic sensitive values, and errors for out-of-scope or wrongly routed
inputs. It needs no scanner binaries or API keys.

Use `recon run` for saved observations and local script inputs. Use
`recon merge` when Dev2–Dev4 have already produced their CSC JSON arrays.
The optional HTTP health check is on `127.0.0.1`.

## Use your own saved exports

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

## Find the code and contributor guides

- `offline/recon_offline/` holds the shared saved-export workflow.
- `offline/examples/` holds a raw-input demo and processed CSC fixtures.
- `offline/tests/` and `offline/benchmarks/` cover the reporting package.
- The [producer handoff](offline/handoff/producers.md) gives Dev2 and Dev4
  their fixtures and expected findings. The [maintainer guide](offline/handoff/maintainers.md)
  covers Dev1, Dev3, and Dev5.

```sh
(cd offline && python -m unittest discover -s tests -q)
```
