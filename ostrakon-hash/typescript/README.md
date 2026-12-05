# ostrakon-hash — TypeScript reference implementation

TypeScript port of the OstrakonHash 73-byte SHAKE-256 content hash (variant `0x03`).
See [../README.md](../README.md) for the format and [../CLAUDE.md](../CLAUDE.md) for invariants.

**Support status:** **Conformance-only** port for OstrakonHash. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

SHAKE-256 is sourced from `node:crypto` (OpenSSL-backed) — Node 22+, Node-only (no browser build).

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
