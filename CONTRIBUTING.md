# Contributing to Cyberspace Scanner

Thank you for your interest in contributing to **Cyberspace Scanner** (Apache-2.0)!

## Clean-Room & Licensing Policy
- All code and templates submitted must be original or derived solely from **Apache-2.0 / MIT / BSD** sources or public RFC specifications.
- Do **not** submit AGPL/GPL code or proprietary fingerprint databases.

## Adding a YAML Protocol Probe
Create or edit a file in `templates/probes/`:
```yaml
- id: probe-example
  protocol: example
  transport: tcp
  ports: [12345]
  send_hex: "00010000"
  contains_hex: "0001"
  tags: ["network"]
```

## Adding a YAML Fingerprint / Version Rule
Create or edit a file in `templates/fingerprints/`:
```yaml
- id: fp-example
  product: Example Server
  category: web-server
  protocol: http
  field: server
  contains: ["example"]
  version_regex: '(?i)example/([0-9]+\.[0-9]+\.[0-9]+)'
  tags: ["web"]
```

## Running Tests Locally
```bash
make build
make test
make bench
```
