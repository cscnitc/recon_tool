# Dev3: active scanning and probing

## Handoff to offline Recon

Follow the [Dev3 handoff](../offline/handoff/maintainers.md#dev3--service-records)
to turn saved service records into a report. From the CSC checkout root,
install with `python -m pip install ./offline` and run
`python offline/examples/three-host/verify.py`. The demo joins an IPv6
service from two saved sources and reports it once. See the
[processed service fixture](../offline/examples/three-host/csc-exports/dev3.json)
for the CSC export shape.

## Existing producer

This branch probes live hosts. It takes the subdomain list from Dev2 and returns open ports, service names, web titles, tech fingerprints, and found paths. It is the only branch that sends packets to ports or requests paths that may not exist.

Stack for this branch: Python, naabu to find ports, nmap to fingerprint services, httpx to probe HTTP, ffuf to fuzz paths, all packed in Docker so it runs the same on any Linux laptop.

## Input and output

Input is a text file with one host per line. It usually comes from Dev2.

```
app.college.edu
portal.college.edu
10.10.5.12
```

Output is `dev3.json`, one record per port. Dev5 reads this file directly.

```json
{
  "host": "portal.college.edu",
  "ip": "10.10.5.12",
  "port": 443,
  "service": "https",
  "banner": "nginx 1.18",
  "http": {
    "status": 200,
    "title": "Student Portal",
    "tech": ["nginx", "php"]
  },
  "dirs": ["/admin", "/api/v1/login"],
  "source_tool": "nmap+httpx+ffuf"
}
```

If httpx finds no HTTP on a port, the `http` block is null and `dirs` stays empty. `ip` is an empty string for hostnames. `source_tool` lists only tools that actually ran (can be `none`).

## Modes

The `--mode` flag picks defaults, while `--rate` and `--threads` let the person running it adjust within bounds. Omit them to take mode defaults.

In ctf mode the script runs the full chain: naabu for all common ports, nmap `-sV -sC` on what naabu found, httpx with tech detect and TLS probe, then ffuf with the raft wordlists. Defaults are `rate 1000, threads 100`, adjustable `100-5000` and `10-200`. Masscan (`--scanner masscan`) and feroxbuster (`--fuzzer ferox`) are ctf-only opt-ins when the binary exists, same output shape. Use this on THM, HTB, and other lab targets. ctf with `--override` is ignored with a note; empty discovery exits 0 with a note.

In audit mode the script stays quiet. Defaults are `rate 20, threads 10` with top 100 ports and `nmap -T2`, httpx checks status, title, and TLS only. Adjustable `rate 10-50` and `threads 5-20` freely. Above that needs `--override reason-text`, which is written to the log and report notes. ffuf does not run. This is the setting for college infra.

## Scope check

`--scope` points to a file with one allowed host, domain, or CIDR per line (IPv4 only in v1). Targets are arbitrary, examples are placeholders. Lines are trimmed, blank lines are skipped, and `#` starts a comment — on its own line or after an entry.

```text
# scope.txt (local only; never commit the real one)
portal.college.edu
203.0.113.10
10.10.5.0/24          # range; network and broadcast addresses are skipped
```

A subdomain of a listed domain counts as in scope (`portal.college.edu` matches `college.edu`). Do not list bare public suffixes (`edu`, `com`): a listed suffix matches everything beneath it. Entries that cannot be used — malformed CIDR, IPv6 address/CIDR, scheme URLs, stray whitespace — are skipped with a `note:` line and never widen the allowlist. In audit mode the script reads the file first and compares every target; a target outside scope stops the run before any packet is sent. ctf mode still takes the flag so the call shape stays the same, but the check is lenient for lab IPs. CIDR-as-target exits 2 in both modes; IPv6 targets are dropped even in ctf.

## Layout (as-built, adopted from main's recommended set)

```text
dev3/ (this directory)
  dev3.py                # CLI --in/--mode/--scope/--out/--rate/--threads/--override/--scanner/--fuzzer; naabu->nmap -sV -sC->httpx->[ffuf ctf-only]
  scope.py               # COPY of main scope rule; audit stop before any packet, ctf lenient warn-continue
  parsers.py             # naabu/nmap/httpx/ffuf -> {host,ip,port,service,banner,http|NULL,dirs,source_tool}
  wordlists/raft-small.txt  # placeholder + source URL comment (no large commit)
  Dockerfile             # nmap+ffuf via apt; naabu/httpx manual installs (Go); build context is this directory
  README.md              # this file
  DEV3_SECURITY_AUDIT_REPORT.md  # security audit report for this module
```

No `tests/`, no `requirements.txt` (stdlib-only), no `runners/` split in v1 lite.

`dev3.py` handles flags and calls each step. `scope.py` holds the scope check. `parsers.py` converts nmap, naabu, httpx, and ffuf output into the JSON above. `ffuf` stays off in audit mode (`dirs==[]`, `http==null` when no HTTP).

## Branch structure and integration

This branch carries the adopted monorepo layout: hub files (`README.md` overview, `contracts.md`, `keys.example.env`, `scope.example.txt`, `schemas/`) live at the repo root, synced from `main`; every module gets a slot directory — `dev1/`, `dev2/`, `dev3/` (this module), `dev4/`, `dev5/`.

- Attach point: the shared four flags plus rate flags (see `contracts.md`) and the module function `run(targets, mode, scope_file, out, **opts) -> int`, invoked as `python dev3/dev3.py ...` from the repo root.
- Sibling slots `dev1/`, `dev2/`, `dev4/`, `dev5/` hold pointer READMEs only. Dev1/Dev2/Dev4/Dev5 drop their module files there when they adopt this tree; nothing in this branch depends on them.
- The wordlist path is resolved relative to this file, so runs do not depend on the working directory.

## How to run

Run from the repo root:

```bash
python dev3/dev3.py --in subdomains.txt --mode ctf --scope scope.txt --out dev3.json
python dev3/dev3.py --in subdomains.txt --mode audit --scope scope.txt --out dev3.json
```

Docker build for club laptops (build context is `dev3/`):

```bash
docker build -t csc-recon:dev3 dev3/
docker run --rm --cap-add=NET_RAW --user "$(id -u):$(id -g)" -v "$(pwd)/out:/out" csc-recon:dev3 \
  --in /out/subdomains.txt --mode audit --scope /out/scope.txt --out /out/dev3.json
```

naabu SYN scan needs runtime --cap-add=NET_RAW; without that capability naabu falls back to connect scan, which is slower but fine for small scopes. The image runs as nonroot user dev3 by default; use --user "$(id -u):$(id -g)" for bind-mounted output ownership.

**Path handling:** `--in`, `--scope`, and `--out` reject any path containing `..` traversal components (raw or normalized). Absolute paths and symlinks are permitted as operator-controlled CLI inputs.

## Build order

I built httpx first because it is safe and feeds everything else. Then nmap parsing. Then the mode gate and scope check. ffuf came last since it needs live HTTP hosts from the earlier steps. If you pick this branch up, test in that same order.
