"""
- parse gau/waybackurls/katana URLs txt list
- parse linkfinder/secretfinder cli out
- extract_params()
todo:
- dont force htpps on base_host
"""

import ipaddress
import json
import re
from html import unescape
from urllib.parse import (
    parse_qsl,
    unquote_plus,
    urlencode,
    urljoin,
    urlsplit,
    urlunsplit,
)

if __package__:
    from .scope import normalize_host
else:
    from scope import normalize_host


def unique(items: list[str]) -> list[str]:
    """remove duplicate strings. preserve order of apperance"""
    return list(dict.fromkeys(items))


def parse_url_lines(output: str) -> list[str]:
    """read URLs txt list from gau / waybackurls / katana"""
    urls = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith(("http://", "https://")):
            urls.append(line)
    return unique(urls)


def _same_host_tree(host: str, base_host: str) -> bool:
    """accept base_host and its subdomains"""
    try:
        host = normalize_host(host)
        base_host = normalize_host(base_host)
    except (TypeError, ValueError):
        return False

    # IP literals
    try:
        ipaddress.ip_address(base_host)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        return host == base_host
    return host == base_host or host.endswith("." + base_host)



def normalize_url(raw: str, base_host: str, base_url: str | None = None) -> str | None:
    """normalize an HTTP(S) URL and restrict it to the target host tree."""

    if not isinstance(raw, str):
        return None

    value = unescape(raw).strip().strip("\"'<> ")

    if not value:
        return None

    if value.startswith("//"):
        if not base_url:
            return None

        scheme = urlsplit(base_url).scheme.lower()

        if scheme not in {"http", "https"}:
            return None

        value = f"{scheme}:{value}"

    elif not value.lower().startswith(("http://", "https://")):
        if not base_url:
            return None

        value = urljoin(base_url, value)

    try:
        parsed = urlsplit(value)

        if parsed.scheme.lower() not in {"http", "https"}:
            return None

        if (not parsed.hostname or parsed.username is not None or parsed.password is not None):
            return None

        host = normalize_host(parsed.hostname)
        port = parsed.port

    except (TypeError, ValueError):
        return None

    if not _same_host_tree(host, base_host):
        return None

    netloc = host if port is None else f"{host}:{port}"

    return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))


def parse_linkfinder_output(output: str, js_url: str, base_host: str) -> list[str]:
    """parse LinkFinder CLI output."""
    endpoints: list[str] = []
    for line in output.splitlines():
        candidate = unescape(line).strip().strip("\"'` ,;")
        if not candidate or candidate.startswith("[ + ]"):
            continue

        resolved = urljoin(js_url, candidate)
        normalized = normalize_url(resolved, base_host, base_url=js_url)
        if normalized is None:
            continue

        parsed = urlsplit(normalized)
        endpoint = parsed.path or "/"
        if parsed.query:
            endpoint += "?" + parsed.query
        endpoints.append(endpoint)

    return unique(endpoints)


def parse_secretfinder_output(output: str) -> list[tuple[str, str]]:
    """parse SecretFinder cli lines (+multiline strings)"""
    findings: list[tuple[str, list[str]]] = []
    current = None

    for line in output.splitlines():
        if "->" in line:
            kind, value = line.split("->", 1)
            kind, value = kind.strip(), value.strip()
            current = None
            if kind and value and not kind.startswith("["):
                current = (kind, [value])
                findings.append(current)
        elif current and line.strip() and not line.lstrip().startswith("[ + ] URL:"):
            current[1].append(line.rstrip())

    results = []

    for kind, lines in findings:
        value = "\n".join(lines).strip().strip("\"'`; ")

        if value:
            results.append((kind, value))

    return list(dict.fromkeys(results))


def secret_hint(kind: str, value: str, location: str) -> str:
    """one finding, one string"""
    return json.dumps(
        {"type": kind, "value": value, "location": location},
        separators=(",", ":"),
        ensure_ascii=False
    )


def is_javascript_url(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return path.endswith((".js", ".mjs", ".cjs"))


def extract_params(endpoints: list[str], javascript: str = "") -> list[str]:
    """extract query key=value pairs from endpoints or javascript"""
    params = []

    for endpoint in endpoints:
        try:
            query = urlsplit(endpoint).query
        except ValueError:
            continue
        for key, value in parse_qsl(query, keep_blank_values=True):
            if key:
                params.append(urlencode([(key, value)]))

    if javascript:
        pattern = re.compile(r"[?&]([^=\s&\"'`]+)=([^&\s\"'`#]*)")
        for key, value in pattern.findall(javascript):
            if key:
                params.append(urlencode([(unquote_plus(key), unquote_plus(value))]))

    return unique(params)
