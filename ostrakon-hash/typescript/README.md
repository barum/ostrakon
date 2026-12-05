# ostrakon-hash — TypeScript reference implementation

TypeScript port of the OstrakonHash 73-byte SHAKE-256 content hash (variant `0x03`).
See [../README.md](../README.md) for the format and [../CLAUDE.md](../CLAUDE.md) for invariants.

**Support status:** **Conformance-only** port for OstrakonHash. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

SHAKE-256 is sourced from `node:crypto` (OpenSSL-backed) — Node 22+, Node-only (no browser build).

## Use from another project

Install the npm tarball, never a git URL (the repository root has no `package.json`):

```bash
cd ostrakon-hash/typescript && npm ci && npm pack     # prepare compiles dist/; writes ostrakon-hash-X.Y.Z.tgz
cd /your/project && npm install /path/to/ostrakon-hash-X.Y.Z.tgz
```

A draft GitHub release carries the same tarball. CI installs it from a clean directory
(`packaging:artifacts`); details in the
[distribution posture](../../docs/decisions/2026-06-10-distribution-posture.md#how-to-consume-today-each-path-checked-from-a-clean-directory).

## Build and test

```bash
npm install
npm run build     # tsc -> dist/
npm test
```

## Usage

```ts
import { Generator, hashOnly, encodeBase64URL, verify } from "./ostrakon_hash";
const content = new TextEncoder().encode("hello");
const h = new Generator().newId(content);   // 73-byte Uint8Array (header + tail)
console.log(encodeBase64URL(h));            // 98-char canonical text form
console.log(verify(h, content));            // true
const tail = hashOnly(content);             // just the 64-byte SHAKE-256 tail
```

`Generator.newId` never blocks (TESS-00054, THASH-00016): one clock read per call; counter exhaustion emits
at `lastTs + 1`, counter 0. A clock reading that is not an integer in [0, 2^48 − 1], or exhaustion at
2^48 − 1, throws `ClockRangeError` (an `OstrakonHashError`) with the state unchanged. `Generator.leadMs()`
returns `max(0, lastTs − now)` for alarming.

Text decoders validate the variant byte and pad bits at decode time. Package version 0.9.0 ([versioning](../../docs/versioning.md)), Apache-2.0.
