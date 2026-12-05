# Hand off saved results to Recon

Use the [team integration handoff](handoff/README.md) for the full walkthrough,
role guides, and branch review checklist.

Run `recon run` for saved inputs. Run `recon merge` for files that already
contain processed CSC findings. See the [three-host fixture](examples/three-host).

| Owner | For `recon run` | For `recon merge` |
| --- | --- | --- |
| Dev2 | `passive-results.json`, `.jsonl`, or `dev2.json`. Use `host` and `ips` (an array), plus optional `aliases`, `dns`, or `discovered`. Discovery and DNS tool exports can also be added. | `dev2.json` as a processed array. Each row needs a host and its IP array. |
| Dev3 | `active-results.json`, `.jsonl`, or `dev3.json`. Use `host`, `ip`, `port`, `service`, `http`, and `dirs`. Saved `nmap.xml` and `httpx.jsonl` can accompany it. Leave `dirs` empty for audit. | `dev3.json` as a processed array. Keep the same service fields and provenance. |
| Dev4 | `api-findings.json`, `.jsonl`, or `dev4.json`. Use `host` and optional `urls` and `scripts` arrays. Script paths are relative to the artifacts folder. | `dev4.json` as a processed array. Each row needs `host` and `urls`. Optional `js_endpoints`, `params`, and `secrets_hint` are string arrays. Reports keep endpoint paths and parameter names and replace secret hints with a generic marker. |

For `run`, list every record host in the targets and allowlist files. List
IP-only service hosts there too. Exclusions win in both modes. Supply at least
one passive input and one service input. Use an empty array if a required
stage has no observations. The API input is optional. Use one canonical or
legacy JSON/JSONL file per stage.

`merge` trusts the caller to supply exports that already passed scope checks.
It requires all three processed arrays. Use `[]` for a stage with no records.
It reports rejected rows in the manifest. Keep the exports together with their
original scope and run context.

Use `merge` for precomputed JS/API findings. `run` rejects inputs that
contain these findings and points to the merge command. Processed API
reports omit query values and raw secret text. Source files stay intact.

Dev4 can try both paths using the [raw scripts](examples/three-host/artifacts)
and [processed CSC files](examples/three-host/csc-exports). The demo checks that
the shared `/api/shared` path stays with both web hosts. Share the text or
Markdown summary when detailed source fields are private.

Run the installed smoke test from the CSC checkout:

```sh
python offline/examples/three-host/verify.py
```
