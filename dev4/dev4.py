"""
we shud do LOCAL js analysis, right?
do we need archive tools, gau+wayback for CTFs? NO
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
import tomllib
from collections.abc import Sequence
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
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
    """optional cli options"""
    ap = argparse.ArgumentParser(description="Dev4 - JS & API Analysis Engine")
    ap.add_argument("--config", help="path to the global recon.toml")
    ap.add_argument("--profile", help="team handoff profile (e.g. audit or ctf)")
    ap.add_argument("--artifact", type=Path, help="saved JSON/JSONL URL and script artifact")
    ap.add_argument("--in", dest="input_file", help="target list (overrides recon.toml)")
    ap.add_argument("--mode", choices=["ctf", "audit"], help="scan mode (overrides recon.toml)")
    ap.add_argument("--scope", help="scope allowlist (overrides recon.toml)")
    ap.add_argument("--out", help="output JSON path (overrides recon.toml)")
    ap.add_argument("--rate", type=int, default=None, help="request rate (overrides recon.toml)")
    ap.add_argument("--threads", type=int, default=None, help="tool concurrency (overrides recon.toml)")
    ap.add_argument("--override", default=None, help="reason for exceeding Audit limits")
    return ap


def _discover_config(explicit: str | None) -> Path | None:
    """find config: --config > RECON_CONFIG > project root > cwd > Docker mount"""
    configured = explicit or os.environ.get("RECON_CONFIG")
    if configured:
        path = Path(configured).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        if not path.is_file():
            source = "--config" if explicit else "RECON_CONFIG"
            raise Dev4Error(f"{source} file does not exist: {path}")
        return path.resolve()

    candidates = [
        Path(__file__).resolve().parent.parent / "recon.toml",
        Path.cwd() / "recon.toml",
        Path("/config/recon.toml"),
    ]
    seen: set[Path] = set()
    for candidate in candidates:
        candidate = candidate.resolve()
        if candidate in seen:
            continue
        seen.add(candidate)
        if candidate.is_file():
            return candidate
    return None


def _load_config(path: Path | None) -> dict:
    """Read the current [global]/[dev4] format or the team-handoff TOML format."""
    if path is None:
        return {}

    try:
        with path.open("rb") as handle:
            document = tomllib.load(handle)
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise Dev4Error(f"cannot read config {path}: {exc}") from exc

    if not isinstance(document, dict):
        raise Dev4Error("recon.toml must contain TOML tables")

    global_config = document.get("global", {})
    dev4_config = document.get("dev4", {})
    if not isinstance(global_config, dict):
        raise Dev4Error("[global] must be a TOML table")
    if not isinstance(dev4_config, dict):
        raise Dev4Error("[dev4] must be a TOML table")

    resolved: dict[str, object] = {}

    # Shared team-handoff configuration:
    # default_profile + [defaults] + [profiles.<name>]
    defaults = document.get("defaults", {})
    profiles = document.get("profiles", {})
    if not isinstance(defaults, dict):
        raise Dev4Error("[defaults] must be a TOML table")
    if not isinstance(profiles, dict):
        raise Dev4Error("[profiles] must be a TOML table")

    default_profile = document.get("default_profile")
    if default_profile is not None:
        if not isinstance(default_profile, str) or not default_profile.strip():
            raise Dev4Error("default_profile must be a non-empty string")
        resolved["_profile"] = default_profile.strip()

    profile_name = resolved.get("_profile")
    if profile_name:
        profile = profiles.get(profile_name)
        if not isinstance(profile, dict):
            raise Dev4Error(f"profile '{profile_name}' must be a TOML table")
        profile_mode = profile.get("mode")
        if profile_mode is not None:
            if not isinstance(profile_mode, str) or profile_mode not in {"audit", "ctf"}:
                raise Dev4Error("profile mode must be 'audit' or 'ctf'")
            resolved["mode"] = profile_mode

    team_path_keys = {"input": "input_file", "scope": "scope"}
    for key, setting_name in team_path_keys.items():
        value = defaults.get(key)
        if value is not None:
            if not isinstance(value, str) or not value.strip() or "\x00" in value:
                raise Dev4Error(f"config key '{key}' must be a non-empty path string")
            config_value = Path(value).expanduser()
            if not config_value.is_absolute():
                config_value = path.parent / config_value
            resolved[setting_name] = str(config_value.resolve())

    out_dir = defaults.get("out_dir")
    if out_dir is not None:
        if not isinstance(out_dir, str) or not out_dir.strip() or "\x00" in out_dir:
            raise Dev4Error("config key 'out_dir' must be a non-empty path string")
        out_dir_path = Path(out_dir).expanduser()
        if not out_dir_path.is_absolute():
            out_dir_path = path.parent / out_dir_path
        resolved["out"] = str((out_dir_path / "api-findings.json").resolve())
        resolved["artifacts"] = str(out_dir_path.resolve())

    # Preserve the existing recon.toml format below.
    allowed_global = {"mode", "scope", "rate", "threads", "override"}
    allowed_dev4 = {"input", "mode", "scope", "out", "rate", "threads", "override"}
    unknown_dev4 = set(dev4_config) - allowed_dev4
    if unknown_dev4:
        raise Dev4Error(f"unknown [dev4] config keys: {sorted(unknown_dev4)}")

    merged = {key: value for key, value in global_config.items() if key in allowed_global}
    merged.update(dev4_config)

    path_keys = {"input": "input_file", "scope": "scope", "out": "out"}
    for key, value in merged.items():
        if key in path_keys:
            if not isinstance(value, str) or not value.strip() or "\x00" in value:
                raise Dev4Error(f"config key '{key}' must be a non-empty path string")
            config_value = Path(value).expanduser()
            if not config_value.is_absolute():
                config_value = path.parent / config_value
            resolved[path_keys[key]] = str(config_value.resolve())
        elif key == "mode":
            if not isinstance(value, str) or value not in {"audit", "ctf"}:
                raise Dev4Error("config key 'mode' must be 'audit' or 'ctf'")
            resolved[key] = value
        elif key in {"rate", "threads"}:
            if type(value) is not int:
                raise Dev4Error(f"config key '{key}' must be an integer")
            resolved[key] = value
        elif key == "override":
            if not isinstance(value, str):
                raise Dev4Error("config key 'override' must be a string")
            resolved[key] = value
    return resolved


def _resolve_settings(args: argparse.Namespace) -> tuple[dict, Path | None]:
    """Merge CLI > TOML"""
    config_path = _discover_config(args.config)
    settings = _load_config(config_path)

    if getattr(args, "profile", None):
        if config_path:
            try:
                with config_path.open("rb") as handle:
                    document = tomllib.load(handle)
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise Dev4Error(f"cannot read config {config_path}: {exc}") from exc
            profiles = document.get("profiles", {})
            if not isinstance(profiles, dict):
                raise Dev4Error("[profiles] must be a TOML table")
            profile = profiles.get(args.profile)
            if not isinstance(profile, dict):
                raise Dev4Error(f"profile '{args.profile}' must be a TOML table")
            profile_mode = profile.get("mode")
            if not isinstance(profile_mode, str) or profile_mode not in {"audit", "ctf"}:
                raise Dev4Error(f"profile '{args.profile}' mode must be 'audit' or 'ctf'")
            settings["mode"] = profile_mode
        else:
            raise Dev4Error("--profile requires a recon.toml config")

    cli_to_setting = {
        "input_file": "input_file",
        "mode": "mode",
        "scope": "scope",
        "out": "out",
        "rate": "rate",
        "threads": "threads",
        "override": "override",
    }
    for cli_name, setting_name in cli_to_setting.items():
        value = getattr(args, cli_name, None)
        if value is not None:
            settings[setting_name] = value

    missing = [name for name in ("input_file", "mode", "scope", "out") if not settings.get(name)]
    if missing:
        labels = {
            "input_file": "--in / [dev4].input",
            "mode": "--mode / [global].mode",
            "scope": "--scope / [global].scope",
            "out": "--out / [dev4].out",
        }
        raise Dev4Error(
            "missing required settings; provide them in recon.toml or CLI: "
            + ", ".join(labels[name] for name in missing)
        )

    return settings, config_path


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


def _load_artifact_rows(path: Path) -> list[object]:
    """Load saved JSON arrays or JSON Lines for artifact analysis."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise Dev4Error(f"cannot read artifact file: {exc}") from exc

    if path.suffix.lower() == ".jsonl":
        rows = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise Dev4Error(f"invalid JSON in artifact line {line_number}: {exc}") from exc
        return rows

    try:
        rows = json.loads(text)
    except json.JSONDecodeError as exc:
        raise Dev4Error(f"invalid JSON artifact: {exc}") from exc
    if not isinstance(rows, list):
        raise Dev4Error("artifact JSON must contain an array")
    return rows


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

    archive = _archive_urls(host, threads, sources, notes) if mode == "audit" else []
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

    scripts = []
    for js_url in js_urls:
        script_path = urlsplit(js_url).path.lstrip("/")
        if script_path:
            scripts.append(script_path)

    record = {
        "host": host,
        "urls": urls,
        "scripts": unique(scripts),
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
            if output.suffix.lower() == ".jsonl":
                for record in records:
                    handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
                    handle.write("\n")
            else:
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
        unknown = set(opts) - {"rate", "threads", "override", "rows", "directory", "hashes", "errors"}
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

        if "rows" in opts:
            try:
                from .analysis import analyze
                directory = Path(opts.get("directory") or ".").resolve()
                records = analyze(
                    opts["rows"],
                    directory,
                    set(kept),
                    opts.get("hashes"),
                )
            except (OSError, ValueError) as exc:
                errors = opts.get("errors")
                if errors is None:
                    print(f"API analysis: {exc}", file=sys.stderr)
                else:
                    errors.append(str(exc))
                return 1
            _write_json(out, records)
            for note in notes:
                print(f"note: {note}", file=sys.stderr)
            print(f"wrote {len(records)} host records to {out}", file=sys.stderr)
            return 0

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

    if args.artifact is not None:
        missing = []
        if args.input_file is None:
            missing.append("--in")
        if args.scope is None:
            missing.append("--scope")
        if args.out is None:
            missing.append("--out")
        if args.mode is None:
            missing.append("--mode")
        if missing:
            parser.error("missing required arguments: " + ", ".join(missing))
        try:
            targets = _read_targets(Path(args.input_file))
            kept, _ = check_targets(targets, args.scope, args.mode)
            rows = _load_artifact_rows(args.artifact)
        except (Dev4Error, ScopeError, OSError, ValueError) as exc:
            parser.error(str(exc))
        return run(
            kept,
            args.mode,
            args.scope,
            args.out,
            rows=rows,
            directory=args.artifact.resolve().parent,
            override=args.override,
            rate=args.rate,
            threads=args.threads,
        )

    try:
        settings, config_path = _resolve_settings(args)
        input_path = Path(settings["input_file"])
        if not input_path.is_file():
            raise Dev4Error(f"input file does not exist: {input_path}")
        targets = _read_targets(input_path)
    except Dev4Error as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if config_path:
        print(f"note: loaded config from {config_path}", file=sys.stderr)

    return run(
        targets,
        settings["mode"],
        settings["scope"],
        settings["out"],
        rate=settings.get("rate"),
        threads=settings.get("threads"),
        override=settings.get("override"),
    )


if __name__ == "__main__":
    raise SystemExit(main())
