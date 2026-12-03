# Dev1 · Offline runner

Dev1 reads the project config, checks scope, and runs the saved-input stages.
Install from the CSC checkout root and try the three-host project:

```sh
python -m pip install ./offline
fixture="$PWD/offline/examples/three-host"
demo=$(mktemp -d)
recon check --config "$fixture/recon.example.toml"
recon run --config "$fixture/recon.example.toml" --profile audit --import-workers 4 --out-dir "$demo"
python offline/examples/three-host/verify.py
```

## Config and stage order

Start with [the sample TOML](../offline/recon.example.toml). Use profiles for
mode and project settings. Paths in TOML are relative to that file.
An explicit CLI flag overrides the profile for that run. Audit defaults to
two import workers and CTF to four. Use `--import-workers 1` to debug an
import, or set stage defaults under `[stages.<stage>]`.

1. Preflight checks the allowlist and exclusions before importing results.
2. Passive imports write `passive-results.json`.
3. Service imports write `active-results.json`.
4. URL and script analysis writes `api-findings.json`.
5. Reporting writes the `report/` bundle. Saved tool summaries live in `tools/`.

Workers read independent saved files within a stage. Results merge in input
order. The stage files and checkpoint sit inside the run directory.

## Resume a failed artifact run

Fix the input and reuse the same config and output root. Replace
`run-EXAMPLE` with the incomplete run directory name:

```sh
recon run --config "$fixture/recon.example.toml" --out-dir "$demo" --resume run-EXAMPLE
```

Checkpoint signatures check the stage contract and inputs before reuse.
Completed runs are immutable. See the [offline manual](../offline/man/recon-tool.1)
and [export handoff](../offline/HANDOFF.md). The existing team module flags
remain in the CSC main branch contract.
