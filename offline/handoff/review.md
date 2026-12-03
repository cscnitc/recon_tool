# Review and acceptance

Run the [installed demo](README.md#install-and-run-the-demo) first. The ZIP
has a `BRANCHES.md` manifest and one patch per supported CSC branch.

## Apply a patch on a review branch

Unpack the ZIP outside your CSC checkout. Inside a clean CSC checkout,
choose the row for your branch in `BRANCHES.md`. Set `bundle` to the
absolute path of the unpacked folder. This example reviews Dev3:

```sh
bundle=/absolute/path/to/CSC-Recon-Integration
git switch -c review/recon-offline-dev3 f464d5b
git am --3way "$bundle/patches/dev3.patch"
git log --oneline f464d5b..HEAD
git diff --check f464d5b..HEAD
```

Use the exact base listed for your patch. If your branch has moved ahead,
review the patch on its listed base first. Discuss conflicts with the
branch owner before bringing it into newer work. Dev2 and Dev4 can use the
producer guide and demo without applying a branch patch.

## Run the checks

From the directory containing `offline/`, with its package installed:

```sh
python offline/examples/three-host/verify.py
(cd offline && python -m unittest discover -s tests -q)
python offline/benchmarks/report_memory.py --workload mixed
```

The suite starts a temporary loopback server. The mixed benchmark uses
GNU time to measure saved-input runs. It checks 1,000 and 10,000 hosts
with one and four workers. Compare the snapshot hashes between worker
counts at each size. The result rows report runtime, peak memory, and
output bytes.

| Verify | Expected result |
| --- | --- |
| Demo, both modes and worker counts | Three hosts, three services, two URLs. Snapshots match byte for byte across configurations. |
| Dev2 and Dev3 attribution | The shop has one IPv6 service. The SSH host has no JS/API observations. |
| Dev4 handoff | Both web hosts retain `/api/shared`. Processed Dev4 fields survive `merge`. |
| Report recovery tests | Failed publication restores the previous report and preserves user-added files. |
| Scope and malformed inputs | Invalid inputs fail with a diagnostic. A failed run has no completed report bundle. |

## Read common failures

| What you see | What to check |
| --- | --- |
| `out of scope` at preflight, exit 2 | Verify the target belongs in the authorized project scope. Check both the allowlist and exclusions. |
| `outside the approved inputs` during import, exit 1 | Check the artifact's host against the target list and scope. Read the failing stage in `failure.json`. |
| `required artifact is missing`, exit 2 | Check the artifact directory and filename. Passive and service inputs are required. Supply an empty JSON array for a required stage with no observations. |
| `report files already exist`, exit 2 | Choose a fresh destination, or use `--overwrite` on `report` or `merge` to rebuild that bundle. |
| A standalone merge completes with rejected rows | Read `modules` and `diagnostics` in `run-meta.json`, fix the processed array, and rebuild. |
| API coverage is `unavailable` | Saved HTTP evidence exists. Supply an API export if one is available. |

Record the branch, Python version, fixture used, and the expected and
actual counts in your review. Share the report summary when source
records include private details.
