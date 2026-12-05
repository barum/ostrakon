# TSEAL-00090 — Opt-in KMS endpoint probe job

## Summary

Follow-up to TPQ.3 (remediation plan; TSEAL-00081 shipped the probe script and
left the job to the owner). TPQ.3 asks that the post-quantum custody channel be
tested against each documented endpoint in an opt-in job. This change adds it:

- **`kms-endpoint-probe`** job in `.github/workflows/ostrakon-seal.yml`. It runs
  only when the workflow is dispatched with the new boolean input
  **`kms_probe` = true** (default false, so a plain dispatch of the workflow is
  unchanged). It builds CPython 3.15.2 from source (sha256-checked tarball,
  cached) against the OpenSSL 4.1.1 that `.github/actions/setup-openssl`
  builds, asserts `ssl.OPENSSL_VERSION_INFO >= (3, 5)` and that
  `SSLContext.set_groups` / `SSLSocket.group` exist, installs the hash-pinned
  `requirements-lock.txt` (for `cryptography`, which `pq_channel.py` imports
  through `ostrakon_seal_v2`), and runs
  `ostrakon-seal/examples/kms/probe_endpoint.py` against every endpoint in the
  new list. The negotiated group per endpoint goes into the job summary as a
  table and into the `kms-endpoint-probe` artifact (`kms-probe.txt`). The job
  fails if any endpoint does not negotiate a group in `pq_channel.PQ_GROUPS`
  or cannot be reached.
- **`ostrakon-seal/examples/kms/endpoints.txt`**: the documented endpoints,
  one per line: Google Cloud KMS global (`cloudkms.googleapis.com`, the
  `gcp_kms.py` default), AWS KMS regional endpoints in eight regions
  (`kms.<region>.amazonaws.com`, the shape `aws_kms.py` builds) and two AWS
  KMS FIPS endpoints.
- **Docs**: `docs/kms-decapsulator.md` replaces the "Not done here (owner
  follow-up)" note with an "Opt-in endpoint probe" section that explains how
  to run the job and how to read the result; the examples README, the probe
  docstring and the project `CLAUDE.md` point at the job.

The job uses no credentials and no secrets, sends no request (only a TLS
handshake), and lives in a dispatch-only workflow, so it never feeds
`verdict`. Actions are pinned by full commit SHA (the same pins the workflow
already uses).

## Wire/API changes

None. No library code, vectors or public API change. The workflow gains one
`workflow_dispatch` input (`kms_probe`) and one job.

## Migration guidance

None for library users. Maintainers: to run the probe, open Actions →
OstrakonSeal → Run workflow and tick `kms_probe`. To probe another endpoint,
add it to `examples/kms/endpoints.txt`. Locally:
`python3 probe_endpoint.py $(grep -v '^#' endpoints.txt)` with Python 3.15+ on
OpenSSL 3.5+.

## Test plan

- Local run of the probe step's exact command over all eleven endpoints in
  `endpoints.txt`, with a CPython 3.15.2 built from the same tarball (hash
  checked) against OpenSSL 4.1 (`--with-openssl-rpath=auto`): exit 0;
  `X25519MLKEM768` on `cloudkms.googleapis.com` and on the eight AWS regional
  endpoints, `SecP384r1MLKEM1024` on the two AWS FIPS endpoints.
- The summary-table `sed` checked on post-quantum, classical and `FAIL` lines.
- `bash tools/check/all.sh lint validators` (actionlint + shellcheck over the
  new `run:` blocks, markdown links).
- The job itself first runs in CI after merge, on a manual dispatch with
  `kms_probe` = true.

## Rollback

Revert the commit: it removes the job, the input and `endpoints.txt` and
restores the docs. Nothing else depends on them.

## Security considerations

The job opens outbound TLS connections to public KMS endpoints from a GitHub
runner and sends nothing after the handshake; it has no secrets in scope
(`permissions: contents: read`, no `secrets.*` references). The CPython
tarball is checked against a pinned SHA-256 (matching Homebrew's
independently pinned digest for 3.15.2); Python packages are installed with
`--require-hashes` from the existing lock. A green result is evidence about
the path from a GitHub-hosted runner only, not about a deployment's own
network (a TLS-intercepting proxy can still downgrade it); the example back
ends keep enforcing the group at run time. The probe checks the key exchange
only: KMS endpoint certificates are classical, as `docs/kms-decapsulator.md`
already states.
