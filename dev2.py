#!/usr/bin/env python3
import os
import argparse
import ipaddress
import json
import logging
import sys
import subprocess
import time
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from pathlib import Path

from setproctitle import logger


LOG_DIR = Path("logs")
LOG_FILE = LOG_DIR / "dev2.log"


# ---------------------------------------------------------
# Logging
# ---------------------------------------------------------

def setup_logging() -> logging.Logger:
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("dev2")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s"
        )

        file_handler = logging.FileHandler(
            LOG_FILE,
            encoding="utf-8"
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)

    return logger


# ---------------------------------------------------------
# File helpers
# ---------------------------------------------------------

def read_lines(filename: str) -> list[str]:
    """Read non-empty, non-comment lines from a file."""

    path = Path(filename)

    if not path.is_file():
        raise FileNotFoundError(
            f"File not found: {filename}"
        )

    values = []

    with path.open("r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if line and not line.startswith("#"):
                values.append(line)

    return values


# ---------------------------------------------------------
# IP / CIDR helpers
# ---------------------------------------------------------

def parse_ipv4(value: str) -> ipaddress.IPv4Address | None:
    """Return IPv4 address or None."""

    try:
        address = ipaddress.ip_address(value)

        if address.version != 4:
            return None

        return address

    except ValueError:
        return None


def parse_ipv4_network(
    value: str,
) -> ipaddress.IPv4Network | None:
    """Return IPv4 network or None."""

    try:
        network = ipaddress.ip_network(
            value,
            strict=False
        )

        if network.version != 4:
            return None

        return network

    except ValueError:
        return None


def normalize_host(host: str) -> str:
    """Normalize a hostname/IP for comparisons."""

    return host.strip().lower().rstrip(".")


# ---------------------------------------------------------
# Scope checking
# ---------------------------------------------------------

def host_in_scope(
    target: str,
    scope_entries: list[str],
) -> bool:
    """
    Check whether a target is inside scope.

    Supported:
    - exact hostname
    - subdomain of a scoped domain
    - exact IPv4 address
    - IPv4 address inside a scoped CIDR

    IPv6 is not supported in v1.
    Network and broadcast addresses from a CIDR
    scope entry are skipped.
    """

    target = normalize_host(target)

    # IPv6 is out for v1.
    if ":" in target:
        return False

    target_ip = parse_ipv4(target)

    for raw_entry in scope_entries:

        entry = normalize_host(raw_entry)

        # Ignore IPv6 scope entries.
        if ":" in entry:
            continue

        # -------------------------------------------------
        # CIDR scope
        # -------------------------------------------------

        network = parse_ipv4_network(entry)

        if network is not None:

            if target_ip is None:
                continue

            # Network and broadcast are not considered
            # in-scope through this CIDR entry.
            if target_ip == network.network_address:
                continue

            if target_ip == network.broadcast_address:
                continue

            if target_ip in network:
                return True

            continue

        # -------------------------------------------------
        # Exact IPv4 scope
        # -------------------------------------------------

        entry_ip = parse_ipv4(entry)

        if entry_ip is not None:

            if target_ip is not None:
                if target_ip == entry_ip:
                    return True

            continue

        # -------------------------------------------------
        # Hostname / domain scope
        # -------------------------------------------------

        if target == entry:
            return True

        # Example:
        # scope = college.edu
        # target = portal.college.edu
        if target.endswith("." + entry):
            return True

    return False


def validate_targets_in_scope(
    targets: list[str],
    scope_entries: list[str],
) -> None:
    """
    Check every target before any lookup starts.

    If even one target is outside scope,
    stop the entire run.
    """

    for target in targets:

        if not host_in_scope(target, scope_entries):
            raise ValueError(
                f"Target outside scope: {target}"
            )


# ---------------------------------------------------------
# Rate / thread contract
# ---------------------------------------------------------

def validate_rate_threads(
    mode: str,
    rate: int,
    threads: int,
    override: str | None,
) -> None:
    """Validate rate and thread limits according to the team contract."""

    if mode == "audit":
        rate_min, rate_max = 10, 50
        thread_min, thread_max = 5, 20

        if rate < rate_min or threads < thread_min:
            raise ValueError(
                f"Audit minimums: rate={rate_min}, threads={thread_min}"
            )

        exceeded = []

        if rate > rate_max:
            exceeded.append(f"rate={rate} (maximum {rate_max})")

        if threads > thread_max:
            exceeded.append(f"threads={threads} (maximum {thread_max})")

        if exceeded and not (override and override.strip()):
            raise ValueError(
                "Audit limits exceeded: "
                + ", ".join(exceeded)
                + ". Use --override with a reason."
            )

    elif mode == "ctf":
        if override:
            logging.getLogger("dev2").info(
                "--override is ignored in CTF mode"
            )
        rate_min, rate_max = 100, 5000
        thread_min, thread_max = 10, 200

        if rate < rate_min or rate > rate_max:
            raise ValueError(
                f"CTF rate must be between {rate_min} and {rate_max}"
            )

        if threads < thread_min or threads > thread_max:
            raise ValueError(
                f"CTF threads must be between {thread_min} and {thread_max}"
            )

    else:
        raise ValueError("Invalid mode")


# ---------------------------------------------------------
# Target normalization
# ---------------------------------------------------------

def expand_targets(
    targets: list[str],
) -> list[str]:
    """
    Normalize input targets.

    Domain:
        portal.college.edu
        -> portal.college.edu

    IP:
        10.10.5.12
        -> 10.10.5.12

    CIDR:
        192.0.2.0/30
        -> 192.0.2.1
        -> 192.0.2.2

    IPv6 is rejected because v1 does not support IPv6.
    """

    expanded = []
    seen = set()

    for raw_target in targets:

        target = normalize_host(raw_target)

        if not target:
            continue

        # IPv6
        if ":" in target:
            raise ValueError(
                f"IPv6 is not supported in v1: {raw_target}"
            )

        # -------------------------------------------------
        # CIDR
        # -------------------------------------------------

        if "/" in target:

            network = parse_ipv4_network(target)

            if network is None:
                raise ValueError(
                    f"Invalid CIDR target: {raw_target}"
                )

            # Get usable host addresses, including /31 and /32.
            for address in network.hosts():

                host = str(address)

                if host not in seen:
                    seen.add(host)
                    expanded.append(host)

            continue

        # -------------------------------------------------
        # Plain IP
        # -------------------------------------------------

        ip = parse_ipv4(target)

        if ip is not None:
            target = str(ip)

        # -------------------------------------------------
        # Domain
        # -------------------------------------------------

        if target not in seen:
            seen.add(target)
            expanded.append(target)

    return expanded


# ---------------------------------------------------------
# Dev2 function
# ---------------------------------------------------------
def run_subfinder(domain: str) -> list[str]:
    """Run Subfinder in Docker and return discovered subdomains."""

    command = [
        "docker",
        "run",
        "--rm",
        "projectdiscovery/subfinder:latest",
        "-d",
        domain,
        "-silent",
        "-nc",
        "-duc",
        "-timeout",
        "5",
        "-max-time",
        "1",
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=100,
        )

    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"Subfinder timed out for {domain}"
        )

    if result.returncode != 0:
        error = result.stderr.strip()

        raise RuntimeError(
            f"Subfinder failed for {domain}: {error}"
        )

    subdomains = []

    for line in result.stdout.splitlines():

        line = normalize_host(line)

        if line:
            subdomains.append(line)

    return sorted(set(subdomains))

def load_chaos_key() -> str | None:
    """Read the optional Chaos key from the environment or keys.env."""

    key = os.environ.get("CHAOS_KEY") or os.environ.get("PDCP_API_KEY")

    if key and key.strip():
        return key.strip()

    keys_file = Path(__file__).resolve().parent / "keys.env"

    if not keys_file.is_file():
        return None

    with keys_file.open("r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            name, value = line.split("=", 1)

            if name.strip() in {"CHAOS_KEY", "PDCP_API_KEY"}:
                value = value.strip().strip('"').strip("'")
                return value or None

    return None

def run_crtsh(domain: str) -> list[str]:
    """Get subdomains from crt.sh with retries."""

    domain = normalize_host(domain)

    params = urlencode({
        "q": f"%.{domain}",
        "output": "json",
    })

    url = f"https://crt.sh/?{params}"
    data = None

    # Try up to 3 times if the service temporarily fails.
    for attempt in range(3):

        request = Request(
            url,
            headers={"User-Agent": "Dev2-Recon/1.0"},
        )

        try:
            with urlopen(request, timeout=25) as response:
                data = json.loads(
                    response.read().decode("utf-8")
                )
            break

        except HTTPError as exc:
            # Retry temporary server or rate-limit errors.
            if exc.code not in {429, 500, 502, 503, 504}:
                raise RuntimeError(
                    f"crt.sh returned HTTP {exc.code}"
                ) from exc

            if attempt == 2:
                raise RuntimeError(
                    f"crt.sh failed after 3 attempts: HTTP {exc.code}"
                ) from exc

        except (URLError, TimeoutError) as exc:
            if attempt == 2:
                raise RuntimeError(
                    f"crt.sh failed after 3 attempts: {exc}"
                ) from exc

        except json.JSONDecodeError as exc:
            raise RuntimeError(
                "crt.sh returned invalid JSON"
            ) from exc

        # Wait 2 seconds, then 4 seconds before retrying.
        time.sleep(2 * (attempt + 1))

    if not isinstance(data, list):
        raise RuntimeError("Unexpected crt.sh response")

    subdomains = set()

    for record in data:
        if not isinstance(record, dict):
            continue

        names = record.get("name_value", "")

        if not isinstance(names, str):
            continue

        for name in names.replace(",", "\n").splitlines():
            host = normalize_host(name)

            # Ignore wildcard certificate names.
            if host.startswith("*."):
                continue

            if host == domain or host.endswith("." + domain):
                subdomains.add(host)

    return sorted(subdomains)

def run_chaos(domain: str, api_key: str) -> list[str]:
    """Run Chaos in Docker and return discovered subdomains."""

    env = os.environ.copy()
    env["PDCP_API_KEY"] = api_key

    command = [
        "docker",
        "run",
        "--rm",
        "-e",
        "PDCP_API_KEY",
        "projectdiscovery/chaos-client:latest",
        "-d",
        domain,
        "-silent",
        "-duc",
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=45,
            env=env,
        )

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Chaos timed out for {domain}"
        ) from exc

    if result.returncode != 0:
        raise RuntimeError(
            f"Chaos failed for {domain}: {result.stderr.strip()}"
        )

    subdomains = set()

    for line in result.stdout.splitlines():
        host = normalize_host(line)

        if host and (
            host == domain
            or host.endswith("." + domain)
        ):
            subdomains.add(host)

    return sorted(subdomains)

def load_certspotter_key() -> str | None:
    """Load the optional Certspotter API key."""

    key = os.environ.get("CERTSPOTTER_KEY")

    if key and key.strip():
        return key.strip()

    keys_file = Path(__file__).resolve().parent / "keys.env"

    if not keys_file.is_file():
        return None

    with keys_file.open("r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            name, value = line.split("=", 1)

            if name.strip() == "CERTSPOTTER_KEY":
                value = value.strip().strip('"').strip("'")
                return value or None

    return None

def run_certspotter(
    domain: str,
    api_key: str | None = None,
) -> list[str]:
    """Retrieve subdomains from Certspotter certificate records."""

    domain = normalize_host(domain)

    params = urlencode([
        ("domain", domain),
        ("include_subdomains", "true"),
        ("expand", "dns_names"),
    ])

    url = f"https://api.certspotter.com/v1/issuances?{params}"

    headers = {
        "Accept": "application/json",
        "User-Agent": "Dev2-Recon/1.0",
    }

    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    request = Request(url, headers=headers)

    try:
        with urlopen(request, timeout=20) as response:
            data = json.loads(response.read().decode("utf-8"))

    except HTTPError as exc:
        raise RuntimeError(
            f"Certspotter returned HTTP {exc.code}"
        ) from exc

    except (URLError, TimeoutError) as exc:
        raise RuntimeError(
            f"Certspotter request failed: {exc}"
        ) from exc

    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "Certspotter returned invalid JSON"
        ) from exc

    if not isinstance(data, list):
        raise RuntimeError("Unexpected Certspotter response")

    subdomains = set()

    for record in data:
        if not isinstance(record, dict):
            continue

        names = record.get("dns_names", [])

        if not isinstance(names, list):
            continue

        for name in names:
            if not isinstance(name, str):
                continue

            host = normalize_host(name)

            # Ignore wildcard certificate names.
            if host.startswith("*."):
                continue

            if host == domain or host.endswith("." + domain):
                subdomains.add(host)

    return sorted(subdomains)

def run_dnsx(hosts: list[str]) -> dict[str, list[str]]:
    """Resolve hostnames to IPv4 addresses using dnsx in Docker."""

    # Remove duplicates and skip IP addresses.
    unique_hosts = sorted({
        normalize_host(host)
        for host in hosts
        if host and parse_ipv4(host) is None
    })

    if not unique_hosts:
        return {}

    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "projectdiscovery/dnsx:v1.2.2",
        "-silent",
        "-a",
        "-resp",
        "-retry",
        "1",
        "-t",
        "10",
        "-duc",
    ]

    try:
        result = subprocess.run(
            command,
            input="\n".join(unique_hosts) + "\n",
            capture_output=True,
            text=True,
            timeout=180,
        )

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "dnsx timed out while resolving hostnames"
        ) from exc

    if result.returncode != 0:
        raise RuntimeError(
            f"dnsx failed: {result.stderr.strip()}"
        )

    resolved = {}

    for line in result.stdout.splitlines():
        # Remove terminal color codes before parsing.
        line = re.sub(r"\x1b\[[0-9;]*m", "", line)
        parts = line.strip().split()

        if len(parts) < 2:
            continue

        host = normalize_host(parts[0])

        # Support both:
        # example.com [A] [172.66.147.243]
        # example.com [172.66.147.243]
        for part in parts[1:]:
            ip = part.strip("[]")
            address = parse_ipv4(ip)

            if address is not None:
                resolved.setdefault(host, set()).add(str(address))

    return {
        host: sorted(ips)
        for host, ips in resolved.items()
    }
def run_amass(domain: str) -> list[str]:
    """Run Amass in Docker and return discovered subdomains."""

    domain = normalize_host(domain)

    command = [
        "docker",
        "run",
        "--rm",
        "owaspamass/amass:latest",
        "enum",
        "-d",
        domain,
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=300,
        )

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Amass timed out for {domain}"
        ) from exc

    if result.returncode != 0:
        raise RuntimeError(
            f"Amass failed for {domain}: {result.stderr.strip()}"
        )

    pattern = re.compile(
        rf"(?<![A-Za-z0-9.-])(?:[A-Za-z0-9-]+\.)*{re.escape(domain)}(?![A-Za-z0-9.-])",
        re.IGNORECASE,
    )

    subdomains = set()

    for host in pattern.findall(result.stdout):
        host = normalize_host(host)

        if host == domain or host.endswith("." + domain):
            subdomains.add(host)

    return sorted(subdomains)
def run(
    targets: list[str],
    mode: str,
    scope_file: str,
    out: str,
    **opts
) -> int:
    """Run passive discovery and write results to a JSON file."""

    if mode not in {"ctf", "audit"}:
        raise ValueError("mode must be 'ctf' or 'audit'")

    scope_entries = read_lines(scope_file)

    # In audit mode, check every input before any lookup.
    if mode == "audit":
        validate_targets_in_scope(targets, scope_entries)

    logger = logging.getLogger("dev2")

    if not logger.handlers:
        logger = setup_logging()

        # CTF mode warns about out-of-scope targets but continues.
    if mode == "ctf":
        for target in targets:
            if not host_in_scope(target, scope_entries):
                logger.warning(
                    "Target outside scope: %s. CTF mode continues.",
                    target,
                )

    certspotter_key = load_certspotter_key()
    chaos_key = load_chaos_key()

    if not chaos_key:
        logger.info("Chaos skipped: API key not configured")

    if not certspotter_key:
        logger.info(
            "Certspotter enrichment skipped, no key; crt.sh remains enabled"
        )

    results_by_host = {}

    for target in targets:
        target = normalize_host(target)
        target_ip = parse_ipv4(target)

        # An IP input already has a known IP address.
        if target_ip is not None:
            host = str(target_ip)

            results_by_host.setdefault(
                host,
                {
                    "host": host,
                    "ips": [host],
                    "source_tool": "input",
                },
            )
            continue

        discovered = {}

        # Source 1: Subfinder
        try:
            for host in run_subfinder(target):
                host = normalize_host(host)

                if host == target or host.endswith("." + target):
                    discovered.setdefault(host, set()).add(
                        "subfinder"
                    )

        except (RuntimeError, OSError) as exc:
            logger.warning(
                "Subfinder failed for %s: %s",
                target,
                exc,
            )

        # Source 2: crt.sh
        try:
            for host in run_crtsh(target):
                host = normalize_host(host)

                if host == target or host.endswith("." + target):
                    discovered.setdefault(host, set()).add(
                        "crt.sh"
                    )

        except (RuntimeError, OSError) as exc:
            logger.warning(
                "crt.sh failed for %s: %s",
                target,
                exc,
            )

        # Source 3: Certspotter, only when the key exists.
        if certspotter_key:
            try:
                for host in run_certspotter(
                    target,
                    certspotter_key,
                ):
                    host = normalize_host(host)

                    if host == target or host.endswith("." + target):
                        discovered.setdefault(host, set()).add(
                            "certspotter"
                        )

            except (RuntimeError, OSError) as exc:
                logger.warning(
                    "Certspotter failed for %s: %s",
                    target,
                    exc,
                )
        # Source: Chaos
        if chaos_key:
            try:
                for host in run_chaos(target, chaos_key):
                    host = normalize_host(host)

                    if host == target or host.endswith("." + target):
                        discovered.setdefault(host, set()).add("chaos")

            except (RuntimeError, OSError) as exc:
                logger.warning(
                    "Chaos failed for %s: %s",
                    target,
                    exc,
                )
        # Amass: enabled only in extended CTF mode.
        if opts.get("extended", False):
            if mode != "ctf":
                raise ValueError(
                    "Amass extended mode is only allowed in CTF"
                )

            try:
                for host in run_amass(target):
                    host = normalize_host(host)

                    if host == target or host.endswith("." + target):
                        discovered.setdefault(host, set()).add("amass")

            except (RuntimeError, OSError) as exc:
                logger.warning(
                    "Amass failed for %s: %s",
                    target,
                    exc,
                )
        # Merge results from every source.
        for host, sources in discovered.items():

            # Audit mode keeps only discoveries in scope.
            if mode == "audit" and not host_in_scope(
                host, scope_entries
            ):
                continue

            existing = results_by_host.get(host)

            if existing:
                previous_sources = set(
                    existing["source_tool"].split("+")
                )
                sources.update(previous_sources)

            results_by_host[host] = {
                "host": host,
                "ips": existing["ips"] if existing else [],
                "source_tool": "+".join(sorted(sources)),
            }

    # Resolve all discovered hostnames.
    domain_hosts = [
        host
        for host in results_by_host
        if parse_ipv4(host) is None
    ]

    if domain_hosts:
        logger.info(
            "Resolving %d hostnames with dnsx",
            len(domain_hosts),
        )

        try:
            resolved_ips = run_dnsx(domain_hosts)

            for host, ips in resolved_ips.items():
                if host in results_by_host:
                    results_by_host[host]["ips"] = ips

            logger.info(
                "dnsx resolved %d hostnames",
                len(resolved_ips),
            )

        except (RuntimeError, OSError) as exc:
            logger.warning("dnsx failed: %s", exc)

    # Remove hostnames that could not be resolved.
    unresolved_hosts = [
        host
        for host, record in results_by_host.items()
        if not record["ips"]
    ]

    for host in unresolved_hosts:
        logger.warning(
            "Skipping %s: no IP address resolved",
            host
        )
        del results_by_host[host]

    results = [
        results_by_host[host]
        for host in sorted(results_by_host)
    ]

    output_path = Path(out)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(results, file, indent=2)
        file.write("\n")

    logger.info("wrote %d records to %s", len(results), output_path)
    return 0

# ---------------------------------------------------------
# CLI
# ---------------------------------------------------------

def parse_args() -> argparse.Namespace:

    parser = argparse.ArgumentParser(
        description=(
            "Dev2 Passive Reconnaissance Engine"
        )
    )

    # Shared flags
    parser.add_argument(
        "--in",
        dest="input_file",
        required=True,
        help="Input targets file"
    )

    parser.add_argument(
        "--mode",
        choices=["ctf", "audit"],
        required=True,
        help="Operational mode"
    )

    parser.add_argument(
        "--scope",
        required=True,
        help="Scope file"
    )

    parser.add_argument(
        "--out",
        required=True,
        help="Output JSON file"
    )

    # Shared optional flags
    parser.add_argument(
        "--rate",
        type=int,
        help="Rate limit"
    )

    parser.add_argument(
        "--threads",
        type=int,
        help="Thread count"
    )

    parser.add_argument(
        "--override",
        help="Reason for exceeding mode limits"
    )

    # Dev2-specific flag
    parser.add_argument(
        "--extended",
        action="store_true",
        help="Enable Amass in ctf mode"
    )

    return parser.parse_args()


# ---------------------------------------------------------
# Main
# ---------------------------------------------------------

def main() -> int:

    logger = setup_logging()

    try:

        args = parse_args()

        # -------------------------------------------------
        # Read targets
        # -------------------------------------------------

        raw_targets = read_lines(
            args.input_file
        )

        targets = expand_targets(
            raw_targets
        )

        if not targets:
            raise ValueError(
                "No valid targets found in input file"
            )

        # -------------------------------------------------
        # Shared defaults
        # -------------------------------------------------

        if args.mode == "audit":

            rate = (
                args.rate
                if args.rate is not None
                else 20
            )

            threads = (
                args.threads
                if args.threads is not None
                else 10
            )

        else:

            rate = (
                args.rate
                if args.rate is not None
                else 1000
            )

            threads = (
                args.threads
                if args.threads is not None
                else 100
            )

        # -------------------------------------------------
        # Validate rate/thread
        # -------------------------------------------------

        validate_rate_threads(
            args.mode,
            rate,
            threads,
            args.override
        )

        # -------------------------------------------------
        # Validate --extended
        # -------------------------------------------------

        if (
            args.extended
            and args.mode != "ctf"
        ):
            raise ValueError(
                "--extended is only allowed in ctf mode"
            )

        # -------------------------------------------------
        # Logging
        # -------------------------------------------------

        logger.info(
            "mode=%s",
            args.mode
        )

        logger.info(
            "targets=%d",
            len(targets)
        )

        logger.info(
            "effective rate=%d",
            rate
        )

        logger.info(
            "effective threads=%d",
            threads
        )

        logger.info(
            "override used=%s",
            bool(args.override)
        )

        if args.override:
            logger.info(
                "override reason=%s",
                args.override
            )

        if args.extended:
            logger.info(
                "extended=true"
            )

        # -------------------------------------------------
        # Run Dev2
        # -------------------------------------------------

        return run(
            targets,
            args.mode,
            args.scope,
            args.out,
            rate=rate,
            threads=threads,
            override=args.override,
            extended=args.extended,
        )

    except Exception as exc:

        logger.error(
            "error: %s",
            exc
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())