# ostrakon-id — TypeScript reference implementation

TypeScript port of the OstrakonID 41-byte sortable identifier (variants `0x01` Standard / `0x02` HLC).
See [../README.md](../README.md) for the format and [../CLAUDE.md](../CLAUDE.md) for invariants.

**Support status:** **Conformance-only** port for OstrakonID. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

## Build and test

```bash
npm install
npm run build     # tsc -> dist/
npm test
```

## Usage

```ts
import { StandardGenerator, encodeBase64URL } from "./ostrakon_id";
const gen = new StandardGenerator();
const id = gen.newId();             // 41-byte Uint8Array
console.log(encodeBase64URL(id));   // 55-char canonical text form
```

Decoders validate the variant byte and the encoding pad bits at decode time; unknown variants raise
`UnknownVariantError`. Package version 0.9.0 ([versioning](../../docs/versioning.md)), Apache-2.0.

The Standard generator never stalls (TESS-00054, TID-00034): it reads the clock once per call, stays on
`lastTs` when the clock is at or behind it, and on counter exhaustion emits at `lastTs + 1` without waiting.
A clock reading outside `[0, MAX_TIMESTAMP_MS]` (e.g. pre-1970), or exhaustion at `MAX_TIMESTAMP_MS`, throws
`ClockRangeError` with the generator state unchanged. `gen.leadMs()` (and `standardLeadMs()` for the
module-level generator behind `newOstrakonId()`) reports how far the generator runs ahead of the clock.
