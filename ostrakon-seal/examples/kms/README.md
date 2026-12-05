# KMS and HSM decapsulator examples (TSEAL-00081)

Short Python back ends for OstrakonSeal's decapsulator contract: Google Cloud
KMS (ML-KEM-1024), AWS KMS (the P-384 half of v2 profile `0x02`), and a
PKCS#11 3.2 HSM adapter. They are **examples, not part of the library**, and
every one fails closed with `CustodyError` unless the channel to the custodian
negotiated a post-quantum TLS group (`pq_channel.py`).

The documentation, the rate-limit guidance and the minimum client stacks are
in [../../docs/kms-decapsulator.md](../../docs/kms-decapsulator.md).

Tests run against a local fake only (`test_kms_examples.py`, `all.sh` check
`unit:python:ostrakon-seal-kms-examples`); they skip unless Python is 3.15 or
later on OpenSSL 3.5 or later. `probe_endpoint.py` is an opt-in handshake
probe for real endpoints; no required CI check runs it. The documented
endpoints are in `endpoints.txt`, and the dispatch-only `kms-endpoint-probe`
job of `ostrakon-seal.yml` (run it with `kms_probe` = true) probes them all and
reports each negotiated TLS group (TSEAL-00090; how to read the result:
[../../docs/kms-decapsulator.md#opt-in-endpoint-probe-tseal-00090](../../docs/kms-decapsulator.md#opt-in-endpoint-probe-tseal-00090)).

```bash
cd ostrakon-seal/examples/kms && python3 -m pytest -q test_kms_examples.py
python3 probe_endpoint.py cloudkms.googleapis.com     # opt-in, sends no request
python3 probe_endpoint.py $(grep -v '^#' endpoints.txt)   # every documented endpoint
```
