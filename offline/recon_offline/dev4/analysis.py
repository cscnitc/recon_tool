"""Summarize URL lists and JavaScript supplied as local artifacts."""
from hashlib import sha256
from pathlib import Path
import re
from urllib.parse import unquote_plus, urlsplit

from recon_offline.dev1.collectors import read_bounded
from recon_offline.dev3.scope import normalized_name
from recon_offline.dev5.render import terminal_text

PATH_LITERAL = re.compile(r"""['"`](?P<url>/(?!/)[^\s'"`<>]+)['"`]""")
SECRET_ASSIGNMENT = re.compile(
    r"""(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)['"]?\s*[:=]\s*['"][^'"]+"""
)
PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}\Z")


PROCESSED_FIELDS = ("js_endpoints", "params", "secrets_hint", "secrets")
JS_SECRET_HINT = "Possible secret assignment in supplied JavaScript"
PRODUCER_TOOLS = {"gau", "waybackurls", "katana", "LinkFinder", "SecretFinder"}


def summarize_url(raw, host, *, include_subdomains=False):
    if "${" in raw or any(not char.isprintable() for char in raw):
        return None, set()
    try:
        url = urlsplit(raw)
        name = normalized_name(url.hostname) if url.hostname else None
        same_host = name == host or (include_subdomains and name and name.endswith("." + host))
    except ValueError:
        raise ValueError("invalid URL in endpoint artifact") from None
    if url.netloc or url.scheme:
        if url.scheme not in {"http", "https"} or not same_host:
            return None, set()
    if not url.path.startswith("/") or url.path.startswith("//"):
        return None, set()
    return url.path, parameter_names(url.query.split("&"))


def parameter_names(values):
    return {
        key for value in values
        if PARAMETER.fullmatch(key := unquote_plus(value.removeprefix("?").partition("=")[0]))
    }


def report_observations(row, host):
    """Keep processed API findings without copying query values or secret text."""
    clean = {"host": row["host"]}
    params = parameter_names(row.get("params", []))
    for field in ("urls", "js_endpoints"):
        if field not in row:
            continue
        paths = set()
        for value in row[field]:
            if field == "js_endpoints":
                # Older CSC exports annotate an endpoint with its source script.
                value = value.rsplit(" -> ", 1)[-1]
            try:
                path, names = summarize_url(terminal_text(value), host, include_subdomains=True)
            except ValueError:
                continue
            if path:
                paths.add(path)
            params.update(names)
        clean[field] = sorted(paths)
    if params or "params" in row:
        clean["params"] = sorted(params)
    if row.get("secrets_hint") or row.get("secrets"):
        clean["secrets_hint"] = [JS_SECRET_HINT]
    elif "secrets_hint" in row:
        clean["secrets_hint"] = []
    if source := row.get("source_tool"):
        if source in {"none", "saved endpoint artifacts"} or set(source.split("+")) <= PRODUCER_TOOLS:
            clean["source_tool"] = source
        else:
            clean["source_tool"] = "processed API export"
    return clean


def analyze(rows, directory, targets, hashes=None):
    records = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or not isinstance(row.get("host"), str):
            raise ValueError(f"API analysis row {index} requires a host")
        host = normalized_name(row["host"])
        if host not in targets:
            raise ValueError(f"API analysis row {index} host is outside the approved inputs")
        if any(row.get(field) for field in PROCESSED_FIELDS):
            raise ValueError(f"API analysis row {index} contains processed findings; use recon merge "
                             "with the three processed stage files")
        record = records.setdefault(host, {
            "urls": set(), "js_endpoints": set(), "params": set(), "secrets_hint": set(),
        })
        for field in ("urls", "scripts"):
            values = row.get(field, [])
            if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                raise ValueError(f"API analysis row {index} {field} must be an array of strings")
            for value in values:
                if field == "urls":
                    route, params = summarize_url(value, host)
                    if route:
                        record["urls"].add(route)
                    record["params"].update(params)
                    continue
                path = (directory / value).resolve()
                if Path(value).is_absolute() or not path.is_relative_to(directory) or not path.is_file():
                    raise ValueError(f"API analysis row {index} references an invalid script file")
                try:
                    raw_script = read_bounded(path, 2 * 1024 * 1024)
                    script = raw_script.decode("utf-8")
                    if hashes is not None:
                        key = f"script:{path.relative_to(directory).as_posix()}"
                        digest = sha256(raw_script).hexdigest()
                        if hashes.setdefault(key, digest) != digest:
                            raise ValueError(f"API analysis row {index} script changed during analysis")
                except (OSError, UnicodeError) as exc:
                    raise ValueError(f"API analysis row {index} could not read a script file") from exc
                for match in PATH_LITERAL.finditer(script):
                    route, params = summarize_url(match["url"], host)
                    if route:
                        record["js_endpoints"].add(route)
                    record["params"].update(params)
                if SECRET_ASSIGNMENT.search(script):
                    record["secrets_hint"].add(JS_SECRET_HINT)
    return [
        {"host": host, "source_tool": "saved endpoint artifacts",
         **{key: sorted(values) for key, values in record.items()}}
        for host, record in sorted(records.items())
    ]
