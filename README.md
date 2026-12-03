# CSC Recon

Use `recon` to turn saved DNS, service, URL, and JavaScript exports into reports.
Install the offline package from this checkout on Linux with Python 3.11 or newer
and its standard `sqlite3` module.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./offline
demo=$(mktemp -d)
fixture="$PWD/offline/examples/three-host"
recon check --config "$fixture/recon.example.toml"
recon run --config "$fixture/recon.example.toml" --out-dir "$demo"
cat "$demo"/run-*/report/report.txt
```

Expect **3 hosts, 3 services, and 2 URLs**. The shop’s IPv6 service appears once
despite being present in two exports. Both web hosts have `/api/shared` in their
JavaScript findings. The SSH-only host has no API findings.

To combine processed CSC exports directly:

```sh
recon merge --in "$fixture/csc-exports" --out "$demo/merged"
```

## Integrate with a CSC branch

Start with the [team handoff](offline/handoff/README.md). It has role guides,
a review checklist, and steps for reproducing both demo paths.

## How a run works

`recon check` validates the project files. `recon run` checks scope before
reading saved exports. It imports passive results, imports saved services,
analyzes URLs and scripts, and publishes reports in that order. Within a
stage, workers can read independent files in parallel.

Audit and CTF both enforce scope. CTF can import saved directory findings
that audit rejects. The offline runner reads files. Its optional HTTP check
uses `127.0.0.1`.

Each run writes stage files, checkpoints, `tools/` summaries, and a `report/`
bundle. Use `recon diff` for snapshot changes and `recon report --overwrite`
to rebuild a bundle from its processed inputs. Run `recon --help` for options
and see the [manual](offline/man/recon-tool.1) for formats and exit codes.

## Where to make changes

| Area | Owner and location |
| --- | --- |
| Shared docs, examples, and CI | **main** maintains this guide, the fixture, and the offline checks. |
| Config, scope preflight, scheduling, and resume | **dev1** owns the runner under `offline/recon_offline/dev1/`. |
| Passive exports | **dev2** owns discovery inputs. The offline package has its own saved-data normalizer. |
| Service exports | **dev3** owns service records and the isolated offline validator. |
| URL and JavaScript exports | **dev4** owns endpoint inputs. The offline package reads saved URLs and scripts. |
| Merge, reporting, and snapshots | **dev5** owns reporting under `offline/recon_offline/dev5/`. |

- `contracts.md` and `schemas/` describe the existing CSC module contract and examples.
- `offline/` contains the installable package, example config, manual, and tests.
- `offline/examples/three-host/` contains raw inputs and processed CSC exports.
- `offline/benchmarks/` measures the passive and mixed offline workloads.
- `.github/workflows/offline-ci.yml` tests the package and installed CLI.

Dev2 and Dev4 can use the [export handoff](offline/HANDOFF.md) to see which
fields to write and how to test them. The existing CSC module commands and
flags follow the [team contract](contracts.md).

## Run the checks

```sh
python offline/examples/three-host/verify.py
(cd offline && python -m unittest discover -s tests -q)
python offline/benchmarks/report_memory.py --workload mixed
```

The demo checks both modes and two worker counts from a temporary directory.
The benchmark checks exact finding counts and matching snapshot hashes at
1,000 and 10,000 hosts. It reports elapsed time and peak memory and uses GNU time.
