# 2026-12-05 — TSEAL-00100 — KMS probe job finds the CA bundle; measured endpoint groups recorded

Date: 2026-12-05 · Type: `fix` · Branch: `fix/tseal-00100-kms-probe-results`

## Summary

- The first dispatch of the opt-in `kms-endpoint-probe` job (run 47503380269) failed every handshake with
  `CERTIFICATE_VERIFY_FAILED`: the job's Python links an OpenSSL built from source with no CA store. The step
  now sets `SSL_CERT_FILE` to the runner's bundle.
- A local rerun of the same probe (OpenSSL 4.1.0) measured: Google Cloud KMS and the nine AWS regional
  endpoints negotiate `X25519MLKEM768` (category 3); the AWS FIPS endpoints negotiate
  `SecP384r1MLKEM1024` (category 5). `docs/kms-decapsulator.md` records this and recommends the AWS FIPS
  endpoints when the custody hop should match the format's category.

## Wire/API changes

None.

## Migration guidance

None; AWS users may switch the custodian endpoint to `kms-fips.<region>` where available.

## Test plan

- actionlint clean; local probe output above; the job redispatched with `kms_probe=true` after merge.

## Rollback

Revert the commit.
