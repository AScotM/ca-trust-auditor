# CA Trust Auditor 2.0 — Lunar Edition

Read-only Linux X.509 certificate inventory, metadata screening and trust-store drift analysis. Python 3 standard library; optional OpenSSL 3 CLI for metadata and isolated offline verification. GPLv3.

## Usage

```bash
python3 main.py --unicode
python3 main.py --openssl off --format json
python3 main.py --inspect-files --inspect-policy
python3 main.py --write-baseline baseline.json
python3 main.py --baseline baseline.json --fail-on-change
python3 main.py --format csv --output inventory.csv
python3 main.py --verify-with /etc/ssl/certs/ca-certificates.crt
python3 main.py --help
```

Default discovery selects the first existing bundle from RHEL/Fedora, Debian and openSUSE paths. Explicit paths and `--recursive` are supported. The verifier requires OpenSSL 3 (`-no-CAstore`). No network requests are made by the verification command. Verification does not establish revocation status or vendor trust policy.

## Architecture

The 24 original report sections are retained, including validity distributions, key families, issuer-name correlation, baseline comparison, policy inventory and source integrity. SHA-256 metadata caching avoids repeated decoding. Source hashes are computed from the scanned bytes. Input limits include `--max-bytes`, `--max-total-bytes` and `--max-certificates`. Nonregular inputs are rejected after opening with nonblocking flags. DER inputs with recognized extensions are accepted as certificate candidates. Malformed candidates are reported through decoding diagnostics.

Terminal output supports a lunar truecolor palette, `--color never`, `--unicode`, and adjustable `--width`. CSV formula-like strings are escaped. Reports are written atomically. Use a separate report directory, never a system trust-store directory.

## Exit codes

0: completed without file/parse errors; 1: file/parse errors; 2: configuration or operational failure; 3: selected strict or drift condition. Metadata warnings are not evidence of compromise. A self-issued name is not proof of self-signature. SHA-1 fingerprints are identifiers, not security assurances.

## Tests

```bash
python3 -m unittest -v
```

## Limitations

CPython private certificate decoder and OpenSSL text parsing remain in use. No revocation, complete vendor policy evaluation, SPKI inventory or cryptographic issuer graph. Subprocess output is collected before truncation. Aggregate input limits are not a strict process-memory cap. Source metadata inspection is separate from the byte snapshot. Filters affect displayed/exported certificate selection while some summaries retain full inventory scope. Filtered baselines cannot be written with `--write-baseline`.
