# CSC Recon integration handoff

Start here whether you received a ZIP or checked out the CSC review branch.
Run the three-host demo, then follow the guide for your role.

| If you own | Read |
| --- | --- |
| Dev2 passive exports or Dev4 API and JavaScript exports | [Producer guide](producers.md) |
| Dev1 runner, Dev3 service records, Dev5 reports, or shared main | [Maintainer guide](maintainers.md) |
| Branch integration and acceptance | [Review checklist](review.md) |

## Install and run the demo

From the directory containing `offline/`, use Linux and Python 3.11 or newer
with the standard `sqlite3` module. Use a fresh environment so `recon` comes
from this package.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./offline
recon --help

fixture="$PWD/offline/examples/three-host"
demo=$(mktemp -d)
cd "$demo"
recon check --config "$fixture/recon.example.toml"
recon run --config "$fixture/recon.example.toml" --profile audit --out-dir "$demo/runs"
cat "$demo"/runs/run-*/report/report.txt
recon merge --in "$fixture/csc-exports" --out "$demo/merged"
python "$fixture/verify.py"
```

`check` should show four target entries. One is the shop's IPv6 address,
which joins the shop in the final report. Expect these findings from both
`run` and `merge`:

| Report host | Service | Saved URL | JavaScript findings |
| --- | --- | --- | --- |
| `portal.example.test` | `443/tcp` HTTPS | `/portal` | `/api/portal`, `/api/shared` |
| `shop.example.test` | `8443/tcp` HTTPS on IPv6 | `/shop` | `/api/shop`, `/api/shared` |
| `shell.example.test` | `22/tcp` SSH |  |  |

The report has **3 hosts, 3 services, and 2 URLs**. The shop service appears
once even though two exports describe it. JavaScript findings are separate
from the URL count. View them in `report.json` or `snapshot.json`.

`run` validates scope and reads saved inputs, including local script files.
`merge` combines already-processed arrays and preserves existing JS/API
findings. Only use it with exports that already passed scope checks.

The ZIP includes the package, demo files, review patches, and a branch
manifest. You can run the demo before applying a patch. See the
[CLI manual](../man/recon-tool.1) for all flags and exit codes.
