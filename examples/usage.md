# scanner examples

All names below are reserved for documentation. Run commands from the
repository root.

`examples/targets.txt` is the input file used in these commands:

```
docs.example.com
status.example.com
assets.example.com
```

Validate the input and the fingerprint file without any network access:

```
python3 scan.py --offline --targets-file examples/targets.txt
```

Pass targets directly:

```
python3 scan.py --offline --targets "docs.example.com,status.example.com"
```

Use a resolver you control that speaks DNS JSON:

```
python3 scan.py --targets-file examples/targets.txt --resolver-url https://resolver.example/dns-query
```

Expected shape of a candidate entry (only when both signals match):

```
{
  "host": "docs.example.com",
  "cname_targets": ["tenant-pages.example"],
  "service": "static-site-host",
  "signature": "The site you were looking for does not exist",
  "confidence": "medium",
  "status": "candidate"
}
```

The bundled patterns use `.example` names, so an online scan against the file
above will normally produce an empty list. Add your own patterns to
`fingerprints.json` before assessing hosts in scope.
