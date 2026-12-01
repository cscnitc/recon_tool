"""
we shud do LOCAL js analysis, right?
do we need archive tools, gau+wayback for CTFs?
gau -> waybackurls -> katana -> local JS analysis w LinkFinder & SecretFinder
todo:
- handle/validate redirects while downloading JS files
- what headers do i pass?
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urljoin
from urllib.request import HTTPRedirectHandler, Request, build_opener

if __package__:
    from .parsers import (
        extract_params,
        is_javascript_url,
        normalize_url,
        parse_linkfinder_output,
        parse_secretfinder_output,
        parse_url_lines,
        secret_hint,
        unique,
    )
    from .scope import ScopeError, check_targets, normalize_host

else:
    from parsers import (
        extract_params,
        is_javascript_url,
        normalize_url,
        parse_linkfinder_output,
        parse_secretfinder_output,
        parse_url_lines,
        secret_hint,
        unique,
    )
    from scope import ScopeError, check_targets, normalize_host


DEFAULTS = {"audit": (20, 10), "ctf": (1000, 100)}
BOUNDS = {"audit": ((10, 50), (5, 20)), "ctf": ((100, 5000), (10, 200))}
KATANA_DEPTH = {"audit": 2, "ctf": 5}
JS_FILE_LIMIT = {"audit": 25, "ctf": 100}
JS_MAX_BYTES = 4 * 1024 * 1024
JS_TIMEOUT = 15
COMMAND_TIMEOUT = 300
SOURCE_ORDER = ["gau", "waybackurls", "katana", "LinkFinder", "SecretFinder"]


class Dev4Error(ValueError):
    """invalid Dev4 input or config"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Dev4 - JS & API Analysis Engine")
    ap.add_argument("--in", dest="input_file", required=True)
    ap.add_argument("--mode", choices=["ctf", "audit"], required=True)
    ap.add_argument("--scope", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rate", type=int, default=None)
    ap.add_argument("--threads", type=int, default=None)
    ap.add_argument("--override", default=None)
    return ap


def _read_targets(path: Path) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise Dev4Error(f"cant read input file: {exc}") from exc
    targets = []
    for line_no, line in enumerate(lines, start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            targets.append(normalize_host(line))
        except (TypeError, ValueError) as exc:
            raise Dev4Error(f"invalid target on line {line_no}: {exc}") from exc
    targets = unique(targets)
    if not targets:
        raise Dev4Error(f"input file contains no usable targets: {path}")
    return targets


def _resolve_opts(mode: str, rate: int | None, threads: int | None,
                  override: str | None) -> tuple[int, int, list[str]]:
    """resolve rate/threads/override with input/contract/defaults"""
    if mode not in DEFAULTS:
        raise Dev4Error(f"unsupported mode: {mode}")

    default_rate, default_threads = DEFAULTS[mode]
    rate = default_rate if rate is None else rate
    threads = default_threads if threads is None else threads

    if type(rate) is not int or type(threads) is not int:
        raise Dev4Error("--rate and --threads must be integers")
    if override is not None and not isinstance(override, str):
        raise Dev4Error("--override must be a string")

    reason = (override or "").strip()
    (rate_min, rate_max), (threads_min, threads_max) = BOUNDS[mode]
    notes = []

    if mode == "audit":
        if rate < rate_min or threads < threads_min:
            raise Dev4Error(f"audit rate/threads below minimum ({rate_min}/{threads_min})")
        if rate > rate_max or threads > threads_max:
            if not reason:
                raise Dev4Error(f"audit values above {rate_max}/{threads_max} require --override")
            notes.append(f"audit override used: {reason}")
    else:
        if not (rate_min <= rate <= rate_max and threads_min <= threads <= threads_max):
            raise Dev4Error(f"CTF rate must be {rate_min}-{rate_max}; "
                f"threads must be {threads_min}-{threads_max}")
        if reason:
            notes.append("--override ignored in CTF mode")

    return rate, threads, notes


def _tool_script(env_name: str, relative_path: str) -> Path | None:
    """find the local Python tool script"""
    configured = os.environ.get(env_name)
    path = Path(configured).expanduser() if configured else Path(__file__).parent / relative_path
    return path.resolve() if path.is_file() else None


def _run(command: list[str], *, input_text: str | None = None,
         timeout: int = COMMAND_TIMEOUT) -> tuple[str, int, str | None]:
    """run a tool without a shell -> stdout, exit code, short error."""
    try:
        result = subprocess.run(
            command,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return (result.stdout or "", result.returncode, None)
    except FileNotFoundError:
        return ("", 127, "binary not installed")
    except subprocess.TimeoutExpired:
        return ("", 124, f"timed out after {timeout}s")
    except OSError as exc:
        return ("", 126, str(exc))


def _archive_urls(host: str, threads: int, sources: set[str], notes: list[str]) -> list[str]:
    """ gau + waybackurls -> newline-delimited URLs"""
    urls = []

    output, code, error = _run(["gau", "--threads", str(threads), host])
    if code == 0:
        sources.add("gau")
        urls.extend(parse_url_lines(output))
    else:
        notes.append(f"gau unavailable/failed for {host}: {error or f'exit {code}'}")

    output, code, error = _run(["waybackurls"], input_text=host + "\n")
    if code == 0:
        sources.add("waybackurls")
        urls.extend(parse_url_lines(output))
    else:
        notes.append(f"waybackurls unavailable/failed for {host}: {error or f'exit {code}'}")

    return urls


def _katana_urls(host: str, mode: str, rate: int, threads: int,
                 sources: set[str], notes: list[str]) -> list[str]:
    """katana -> one-URL-per-line text file"""
    discovered = []
    depth = KATANA_DEPTH[mode]

    for scheme in ("https", "http"):
        with tempfile.TemporaryDirectory(prefix="dev4-katana-") as temp_dir:
            output_file = Path(temp_dir) / "katana.txt"
            command = [
                "katana",
                "-u", f"{scheme}://{host}/",
                "-d", str(depth),
                "-c", str(threads),
                "-p", "1",
                "-rl", str(rate),
                "-fs", "fqdn",
                "-jc",
                "-silent",
                "-duc",
                "-o", str(output_file),
            ]
            _stdout, code, error = _run(command, timeout=180 if mode == "audit" else 600)

            if code != 0:
                if code == 127:
                    notes.append("katana is not installed; crawling skipped")
                    return discovered
                notes.append(f"katana {scheme} crawl failed: {error or f'exit {code}'}")
                continue

            sources.add("katana")
            if output_file.is_file():
                discovered.extend(parse_url_lines(
                    output_file.read_text(encoding="utf-8", errors="replace")))

        if discovered:
            break

    return unique(discovered)


class _SameHostRedirect(HTTPRedirectHandler):
    """prevent redirect outside target host tree
   for that im overriding HTTPRedirectHandler.redirect_request()"""

    def __init__(self, target: str):
        self.target = target

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        destination = urljoin(req.full_url, newurl)
        if normalize_url(destination, self.target) is None:
            raise HTTPError(req.full_url, code, "redirect outside target host", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, destination)


def _download_js(url: str, target: str) -> str:
    """download one JS (in scope) with size and timeout limit"""
    normalized = normalize_url(url, target)
    if normalized is None:
        raise ValueError("JavaScript URL is outside the target host tree")

    request = Request(normalized, headers = {"User-Agent": "ARP-Dev4/1.0", "Accept": "application/javascript, text/javascript, */*;q=0.1",})
    opener = build_opener(_SameHostRedirect(target))
    with opener.open(request, timeout=JS_TIMEOUT) as response:
        if normalize_url(response.geturl(), target) is None:
            raise ValueError("final URL is outside the target host tree")
        if response.headers.get_content_type() in {"text/html", "application/xhtml+xml"}:
            raise ValueError("JavaScript candidate returned HTML")
        body = response.read(JS_MAX_BYTES + 1)
        if len(body) > JS_MAX_BYTES:
            raise ValueError(f"JavaScript file exceeds {JS_MAX_BYTES} bytes")
    return body.decode("utf-8", errors="replace")



def _analyze_js(host: str, js_urls: list[str], mode: str, rate: int,
                linkfinder: Path | None, secretfinder: Path | None,
                sources: set[str], notes: list[str]) -> tuple[list[str], list[str], list[str]]:
    """download JS locally -> run LinkFinder + SecretFinder"""
    endpoints = []
    params = []
    hints = []
    selected = js_urls[:JS_FILE_LIMIT[mode]]

    if len(js_urls) > len(selected):
        notes.append(f"JS asset limit reached: {len(selected)} of {len(js_urls)} analyzed")
    if not selected:
        return endpoints, params, hints
    if linkfinder is None:
        notes.append("LinkFinder not found; set LINKFINDER_PATH")
    if secretfinder is None:
        notes.append("SecretFinder not found; set SECRETFINDER_PATH")

    with tempfile.TemporaryDirectory(prefix="dev4-js-") as temp_dir:
        for number, js_url in enumerate(selected, start=1):
            if number > 1 and rate > 0:
                time.sleep(1 / rate)

            try:
                javascript = _download_js(js_url, host)
            except (OSError, ValueError, HTTPError, TimeoutError) as exc:
                notes.append(f"could not download JS asset {js_url}: {str(exc)[:160]}")
                continue

            js_file = Path(temp_dir) / f"asset-{number}.js"
            js_file.write_text(javascript, encoding="utf-8")

            if mode == "ctf":
                params.extend(extract_params([], javascript))

            if linkfinder is not None:
                output, code, error = _run(
                    [sys.executable, str(linkfinder), "-i", str(js_file), "-o", "cli"],
                    timeout=120,
                )
                if code == 0:
                    sources.add("LinkFinder")
                    endpoints.extend(parse_linkfinder_output(output, js_url, host))
                else:
                    notes.append(f"LinkFinder failed for {js_url}: {error or f'exit {code}'}")

            if secretfinder is not None:
                output, code, error = _run(
                    [sys.executable, str(secretfinder), "-i", str(js_file), "-o", "cli"],
                    timeout=120,
                )
                if code == 0:
                    sources.add("SecretFinder")
                    for kind, value in parse_secretfinder_output(output):
                        hints.append(secret_hint(kind, value, js_url))
                else:
                    notes.append(f"SecretFinder failed for {js_url}: {error or f'exit {code}'}")

    endpoints = unique(endpoints)
    params.extend(extract_params(endpoints))
    params = unique(params)
    hints = unique(hints)

    if mode == "audit":
        notes.append("SecretFinder analysis is shallow in audit mode")
    return endpoints, params, hints


def _analyze_host(host: str, mode: str, rate: int, threads: int,
                  linkfinder: Path | None, secretfinder: Path | None) -> dict:
    notes = []
    sources: set[str] = set()

    archive = _archive_urls(host, threads, sources, notes)
    crawled = _katana_urls(host, mode, rate, threads, sources, notes)

    urls = []
    for raw in archive + crawled:
        normalized = normalize_url(raw, host)
        if normalized:
            urls.append(normalized)
    urls = unique(urls)

    js_urls = [url for url in urls if is_javascript_url(url)]
    endpoints, params, hints = _analyze_js(
        host, js_urls, mode, rate, linkfinder, secretfinder, sources, notes)

    record = {
        "host": host,
        "urls": urls,
        "js_endpoints": endpoints,
        "params": params,
        "secrets_hint": hints,
        "source_tool": "+".join(tool for tool in SOURCE_ORDER if tool in sources) or "none",
    }
    if notes:
        record["notes"] = unique(notes)
    return record


def _write_json(out: str | Path, records: list[dict]) -> None:
    """write to tempfile first to prevent partial write"""
    output = Path(out)
    if not str(out) or "\x00" in str(out):
        raise Dev4Error("invalid output path")
    output.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary = tempfile.mkstemp(prefix=f".{output.name}.", suffix=".tmp", dir=str(output.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(records, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        os.replace(temporary, output)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def run(targets: list[str], mode: str, scope_file: str, out: str, **opts) -> int:
    """ main function """
    try:
        unknown = set(opts) - {"rate", "threads", "override"}
        if unknown:
            raise Dev4Error(f"unknown options: {sorted(unknown)}")
        if mode not in DEFAULTS:
            raise Dev4Error(f"unsupported mode: {mode}")
        if isinstance(targets, (str, bytes)) or not isinstance(targets, list):
            raise Dev4Error("targets must be a list of strings")

        normalized = []
        for index, target in enumerate(targets, start=1):
            try:
                normalized.append(normalize_host(target))
            except (TypeError, ValueError) as exc:
                raise Dev4Error(f"invalid target #{index}: {exc}") from exc

        kept, notes = check_targets(normalized, scope_file, mode)
        rate, threads, rate_notes = _resolve_opts(
            mode, opts.get("rate"), opts.get("threads"), opts.get("override")
        )
        notes.extend(rate_notes)

        linkfinder = _tool_script("LINKFINDER_PATH", "tools/LinkFinder/linkfinder.py")
        secretfinder = _tool_script("SECRETFINDER_PATH", "tools/SecretFinder/SecretFinder.py")
        records = [
            _analyze_host(host, mode, rate, threads, linkfinder, secretfinder)
            for host in kept
        ]
        _write_json(out, records)

        for note in notes:
            print(f"note: {note}", file=sys.stderr)
        print(f"wrote {len(records)} host records to {out}", file=sys.stderr)
        return 0

    except (Dev4Error, ScopeError, OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    input_path = Path(args.input_file)
    if not input_path.is_file():
        parser.error(f"input file does not exist: {input_path}")

    try:
        targets = _read_targets(input_path)
    except Dev4Error as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return run(targets, args.mode, args.scope, args.out,
        rate=args.rate, threads=args.threads, override=args.override)


if __name__ == "__main__":
    raise SystemExit(main())
