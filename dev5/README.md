# Dev5 · Reports and snapshots

Run the installed CLI to combine processed team exports:

```sh
python -m pip install ./offline
fixture="$PWD/offline/examples/three-host"
demo=$(mktemp -d)
recon merge --in "$fixture/csc-exports" --out "$demo/merged"
cat "$demo/merged/report.txt"
python offline/examples/three-host/verify.py
```

The expected report has three hosts, three services, and two URLs.
Use `recon run` for saved raw inputs. `recon merge` takes three processed
arrays. Supply `[]` for an empty stage. See the [export handoff](../offline/HANDOFF.md).

| Report file | What it contains |
| --- | --- |
| `report.txt` | Readable host and service summaries |
| `report.json` | Structured findings and source records |
| `report.md` | Shareable counts and stage status |
| `report.csv` | Finding rows for spreadsheets |
| `snapshot.json` | Stable finding IDs for comparisons |
| `run-meta.json` | Counts, input and report hashes, and diagnostics |

Temporary SQLite indexes group records and deduplicate findings. Report
publishing stages the full bundle and writes the manifest last. A failed
publication restores the old bundle. After a kill, the next report operation
restores it. Check the bundle against the hashes in the manifest.

## Rebuild or compare

```sh
recon merge --in "$fixture/csc-exports" --out "$demo/merged" --overwrite
recon diff --baseline "$demo/merged/snapshot.json" --candidate "$demo/merged/snapshot.json"
```

The example compares a snapshot with itself, so there are no changes.
To rebuild the report inside a run folder, use
`recon report --out-dir out/run-EXAMPLE --overwrite`.
