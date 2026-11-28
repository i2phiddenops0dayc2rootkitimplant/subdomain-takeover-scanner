#!/usr/bin/env python3
"""Find takeover candidates by matching CNAME targets and not-found bodies."""

import argparse
import base64
import json
import re
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = "1.0.0"
DEFAULT_RESOLVER = "https://resolver.example/dns-query"
FINGERPRINTS_PATH = Path(__file__).resolve().parent / "fingerprints.json"


class ScanError(Exception):
    """Base error for scanner operations."""


def load_fingerprints(path=FINGERPRINTS_PATH):
    """Read and validate fingerprint definitions."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise ScanError("cannot read fingerprints: {}".format(exc)) from exc
    except json.JSONDecodeError as exc:
        raise ScanError("invalid fingerprints JSON: {}".format(exc)) from exc
    if not isinstance(data, list) or not data:
        raise ScanError("fingerprints must be a non-empty list")
    for index, item in enumerate(data):
        for key in ("service", "cname_pattern", "expected_signature", "confidence"):
            if key not in item or not str(item[key]).strip():
                raise ScanError("fingerprint {} is missing {}".format(index, key))
        try:
            re.compile(item["cname_pattern"])
        except re.error as exc:
            raise ScanError("fingerprint {} has bad regex: {}".format(index, exc)) from exc
        if item["confidence"] not in ("low", "medium", "high"):
            raise ScanError("fingerprint {} has unknown confidence".format(index))
    return data


def parse_targets(text):
    """Parse host names from a comma, space, or newline separated string."""
    parts = re.split(r"[\s,]+", text.strip()) if text else []
    hosts = []
    for part in parts:
        if not part:
            continue
        host = part.strip().lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host):
            raise ScanError("invalid host name: {}".format(part))
        if ".." in host or len(host) > 253:
            raise ScanError("invalid host name: {}".format(part))
        if host not in hosts:
            hosts.append(host)
    return hosts


def read_target_file(path):
    """Read host names from a file, ignoring blank lines and comments."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        raise ScanError("cannot read target file: {}".format(exc)) from exc
    cleaned = []
    for line in lines:
        cleaned.append(line.split("#", 1)[0].strip())
    return parse_targets("\n".join(cleaned))


def parse_dig_answer(output):
    """Extract CNAME targets from dig output."""
    targets = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[3].upper() == "CNAME":
            targets.append(parts[4].rstrip(".").lower())
    return targets


def resolve_cnames_with_dig(host, timeout=5):
    """Resolve CNAME targets with the dig command when available."""
    result = subprocess.run(
        ["dig", "+short", "CNAME", host],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        return []
    return parse_dig_answer(result.stdout)


def doh_query(host, resolver_url, timeout=5):
    """Perform a DNS-over-HTTPS CNAME query using only the standard library."""
    query = {
        "name": host,
        "type": "CNAME",
    }
    data = json.dumps(query).encode("utf-8")
    request = urllib.request.Request(
        resolver_url,
        data=data,
        headers={"Accept": "application/dns-json", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise ScanError("resolver request failed: {}".format(exc)) from exc
    answers = payload.get("Answer", [])
    if not isinstance(answers, list):
        return []
    targets = []
    for answer in answers:
        if not isinstance(answer, dict):
            continue
        if int(answer.get("type", 0)) == 5:
            targets.append(str(answer.get("data", "")).rstrip(".").lower())
    return targets


def resolve_cnames(host, resolver_url, timeout=5):
    """Prefer dig, then fall back to DNS-over-HTTPS."""
    try:
        targets = resolve_cnames_with_dig(host, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        targets = []
    if targets:
        return targets
    return doh_query(host, resolver_url, timeout=timeout)


def fetch_body(url, timeout=5, insecure=False):
    """Fetch a response body for signature comparison."""
    context = None
    if insecure and urllib.parse.urlparse(url).scheme == "https":
        context = ssl._create_unverified_context()
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "takeover-candidate-check/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.read(65536).decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        raise ScanError("HTTP request failed: {}".format(exc)) from exc


def match_fingerprint(targets, body, fingerprints):
    """Return a fingerprint only when CNAME and body both match."""
    for item in fingerprints:
        pattern = re.compile(item["cname_pattern"], re.IGNORECASE)
        if any(pattern.search(target) for target in targets) and item["expected_signature"].casefold() in body.casefold():
            return item
    return None


def scan_host(host, fingerprints, resolver_url, timeout=5, insecure=False):
    """Check one host and return a candidate dict or None."""
    targets = resolve_cnames(host, resolver_url, timeout=timeout)
    if not targets:
        return None
    url = "https://{}".format(host)
    body = fetch_body(url, timeout=timeout, insecure=insecure)
    match = match_fingerprint(targets, body, fingerprints)
    if match is None:
        return None
    return {
        "host": host,
        "cname_targets": targets,
        "service": match["service"],
        "signature": match["expected_signature"],
        "confidence": match["confidence"],
        "status": "candidate",
    }


def offline_report(targets, fingerprints):
    """Build a report for offline validation without network calls."""
    return {
        "mode": "offline",
        "targets": targets,
        "fingerprints_loaded": len(fingerprints),
        "services": [item["service"] for item in fingerprints],
    }


def build_parser():
    """Construct the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="scan.py",
        description="Check subdomains for CNAME and body patterns; reports candidates only.",
        epilog="Example: scan.py --offline --targets-file examples/targets.txt",
    )
    parser.add_argument("--version", action="version", version="scan.py " + VERSION)
    parser.add_argument("--targets", help="comma or space separated host names")
    parser.add_argument("--targets-file", help="file with one host per line")
    parser.add_argument("--fingerprints", default=str(FINGERPRINTS_PATH), help="fingerprints JSON path")
    parser.add_argument("--resolver-url", default=DEFAULT_RESOLVER, help="DNS-over-HTTPS resolver URL")
    parser.add_argument("--offline", action="store_true", help="validate input and fingerprints without network")
    parser.add_argument("--insecure", action="store_true", help="skip TLS verification for test endpoints")
    parser.add_argument("--timeout", type=int, default=5, help="per-request timeout in seconds")
    return parser


def main(argv=None):
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        fingerprints = load_fingerprints(args.fingerprints)
        text = ""
        if args.targets:
            text += args.targets
        if args.targets_file:
            with open(args.targets_file, "r", encoding="utf-8") as handle:
                text += "\n" + handle.read()
        targets = parse_targets(text)
        if not targets:
            print("error: provide at least one target", file=sys.stderr)
            return 2
        if args.offline:
            print(json.dumps(offline_report(targets, fingerprints), indent=2, sort_keys=True))
            return 0
        results = []
        for host in targets:
            try:
                result = scan_host(
                    host,
                    fingerprints,
                    args.resolver_url,
                    timeout=args.timeout,
                    insecure=args.insecure,
                )
            except ScanError as exc:
                print("warning: {}: {}".format(host, exc), file=sys.stderr)
                result = None
            if result:
                results.append(result)
        print(json.dumps(results, indent=2, sort_keys=True))
        return 0
    except ScanError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
