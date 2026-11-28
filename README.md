# subdomain-takeover-scanner

A Python 3 CLI that looks for takeover candidates using two independent
signals: a CNAME pointing at a hosting role with a known missing-site response,
and that response body on the host itself. A result is printed only when both
signals match, and it is always labelled `candidate`.

## Features

- Standard library only: `socket`, `urllib`, `ssl`, `json`, `argparse`, `re`,
  `subprocess`, and `pathlib`.
- CNAME lookup with `dig` when present; DNS-over-HTTPS fallback with a
  user-configurable resolver URL.
- Fingerprint definitions in `fingerprints.json`: service role, CNAME pattern,
  expected response signature, and confidence.
- `--offline` validates fingerprints and input parsing without network calls.
- No hardcoded target infrastructure; all hosts come from your input.

## Install

Python 3.8 or newer is required. `dig` is optional.

```
python3 scan.py --help
```

## Usage

```
python3 scan.py --offline --targets-file examples/targets.txt
python3 scan.py --targets docs.example.com,status.example.com --fingerprints fingerprints.json
python3 scan.py --targets-file examples/targets.txt --resolver-url https://resolver.example/dns-query
```

Offline output (abridged):

```
{
  "fingerprints_loaded": 5,
  "mode": "offline",
  "targets": ["docs.example.com", "status.example.com"]
}
```

Online candidate output (abridged):

```
[
  {
    "cname_targets": ["tenant-pages.example"],
    "confidence": "medium",
    "host": "docs.example.com",
    "service": "static-site-host",
    "signature": "The site you were looking for does not exist",
    "status": "candidate"
  }
]
```

Exit codes: 0 success, 1 runtime failure, 2 bad input or configuration.

## Fingerprint format

Each object in `fingerprints.json` has four required fields:

- `service`: short role name, for example `object-storage-site`.
- `cname_pattern`: case-insensitive Python regular expression for the CNAME.
- `expected_signature`: literal text to find in the response body.
- `confidence`: `low`, `medium`, or `high`.

The bundled patterns use reserved `.example` names. Replace them with patterns
from your own asset inventory before scanning live hosts. Keep the signature
text literal; long generic phrases produce fewer wrong matches than a single
common word.

## Method

For each host, the scanner resolves CNAME records. If none exist, it stops; no
HTTP request is made. If CNAMEs exist, it fetches `https://<host>/` and
compares the body with every fingerprint. A candidate requires one CNAME match
and one body signature match for the same fingerprint entry. No claim of
takeover is made: registration status and control of the target namespace
must be checked separately.

## Tests

```
python3 -m unittest discover -s tests
```

## Limitations

The DoH fallback expects a resolver that accepts a JSON POST body with `name`
and `type` fields and returns a DNS-JSON `Answer` array. TLS verification is
on by default; `--insecure` exists only for local test endpoints.
