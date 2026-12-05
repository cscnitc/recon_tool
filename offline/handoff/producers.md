# Dev2 and Dev4 · Prepare a handoff

Use `recon run --config recon.toml` to validate saved producer inputs as part
of a project. Use `recon merge` when your files already contain the final
CSC observations. The [demo](README.md#install-and-run-the-demo) exercises both.

## Dev2 · Passive results

For `run`, write `artifacts/passive-results.json` or `passive-results.jsonl`.
The older `dev2.json` and `dns-results.json` names also work, including
their JSONL forms. Supply only one of these primary files. You can add
`subfinder.txt`, `subfinder.jsonl`, `amass.txt`, `amass.jsonl`,
`dns.json`, or `dns.jsonl` as separate sources.

```json
[
  {"host": "shop.example.test", "ips": ["2001:db8::11"]}
]
```

- Each row needs a `host` string and an `ips` array. Use a JSON array,
  `{"results": [...]}` for a passive JSON file, or one object per JSONL line.
- Use `aliases` for alternate hostnames. Put each alias in the target list
  and scope. Point directly to the canonical host. Conflicting owners and
  alias chains fail validation.
- An empty `ips` array is valid input. A host with no address, discovery
  evidence, or DNS observations is recorded as unresolved. To retain a
  discovered host with no address, set `discovered: true`.
- DNS exports use `name`, `type`, and `value`. Supported record types are
  A, AAAA, CNAME, MX, TXT, and NS. Inline `dns` observations use
  `{"type": "AAAA", "value": "2001:db8::11"}` inside the host row.
- For `merge`, write a processed array in `dev2.json`. Use a host and IPs,
  or include discovery or DNS evidence if the IP array is empty.

Compare with the [saved passive input](../examples/three-host/artifacts/passive-results.json)
and the [processed Dev2 example](../examples/three-host/csc-exports/dev2.json).
Expected result for the shop is one host record with address `2001:db8::11`
and one joined HTTPS service on port 8443.

## Dev4 · API and JavaScript

For `run`, write `artifacts/api-findings.json` or `api-findings.jsonl`.
The older `dev4.json` and `endpoints.json` names also work, including
their JSONL forms. Use one primary file with `host` and optional
`urls` and `scripts` string arrays.

```json
[
  {"host": "shop.example.test", "urls": ["/shop"], "scripts": ["shop.js"]}
]
```

The script path is relative to the artifact directory. Keep the file there.
The analyzer reads saved text and extracts quoted paths and parameter names.
A URL can be a relative path or an absolute HTTP(S) URL for that record's host.
Query values are dropped. Possible secret assignments become generic hints.

For `merge`, use `dev4.json` as a processed array. Include `host` and
`urls`. Put precomputed findings in the optional string arrays
`js_endpoints`, `params`, and `secrets_hint`. For example:

```json
[
  {"host": "shop.example.test", "urls": ["/shop"], "js_endpoints": ["/api/shared", "/api/shop"], "params": ["shopId"]}
]
```

CSC Dev4 may supply parameter strings with values and JSON-encoded secret
hints. The report keeps endpoint paths and parameter names. It strips query
values and replaces supplied secret details with a generic hint. Source
files stay intact. Use approved fixtures for shared demos.

Try the [raw input](../examples/three-host/artifacts/api-findings.json)
with `run` and the [processed Dev4 example](../examples/three-host/csc-exports/dev4.json)
with `merge`. Expected result is `/api/shop` and `/api/shared` under
`shop.example.test`, with parameter name `shopId`. The portal's copy of
`/api/shared` stays under the portal host. The synthetic value in the
processed fixture must stay out of report files and console output.

## Confirm your branch's export

Dev2 and Dev4 owners can each compare a sanitized export from their current
branch with their example above. Run the [demo](README.md#install-and-run-the-demo)
first. Then use a temporary project with the matching targets and approved
scope to combine the three processed arrays. Check your expected host and
finding in the resulting report. Record the branch commit, any field
differences, and the expected and actual findings. Keep real addresses,
credentials, and source files out of the review.

## Check before handing off

- For `run`, list all observed hosts and aliases in the project targets and
  scope. Include IP-only service hosts. Supply at least one passive and
  one service input. An empty JSON array can represent a required stage
  with no findings.
- API input is optional. If it is absent, saved HTTP evidence yields
  `unavailable` coverage. Without that evidence it is `not_applicable`.
  Check `api_coverage` in the manifest when API input is absent.
- For `merge`, place all three processed arrays in one directory. Use
  `[]` for empty stages. Check `modules` and `diagnostics` in
  `run-meta.json` for rejected records before sharing.
- Send the filenames and expected host counts to the runner owner. Keep
  private artifacts, real scope lists, and detailed source reports local.
