// SPDX-License-Identifier: Apache-2.0

// OstrakonSeal v2 DRAFT, TypeScript port (TSEAL-00095): in-suite tests.
//
// TypeScript has no seal conformance runner, so this file is the port's
// conformance proof:
//   1. every record of ../conformance/vectors-v2-draft/*.json, with the same
//      v2_* ops and pass/fail rules as the Python, Go and Rust runners
//      (tools/conformance/{python/seal_v2_ops.py, go/.../v2.go,
//      rust/src/seal_v2.rs}), through the public API of ostrakon_seal_v2.ts.
//      No record may SKIP: profile 0x02 records run since TSEAL-00115 (they
//      were the only allowed SKIPs before); range.json runs through
//      openRandomAccess (TSEAL-00105) with the rules of
//      tools/conformance/python/seal_v2_range_ops.py;
//   2. unit/seal_kat.json opened verify-only (this port has no
//      derandomisation seam, by design: TSEAL-00063);
//   3. Wycheproof hpke_mlkem1024_decrypt and c2sp chunked-encryption
//      Cobblestone-256 against the internal primitive layer;
//   4. streaming, release-after-verify and the temp-file rename of openFile;
//   5. live interop with the Python reference (python/ostrakon_seal_v2.py)
//      through the Go test's helper go/v2/testdata/py_interop.py: Python
//      opens TypeScript's envelopes and TypeScript opens Python's, for
//      profiles 0x01 and 0x02 (TSEAL-00115). Needs a
//      Python 3.11+ with cryptography >= 51 ($OSTRAKON_PYTHON, else python3);
//      skipped without one unless OSTRAKON_SEAL_V2_INTEROP=require.
//
//   cd ostrakon-seal/typescript && npm test

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import * as fsp from "node:fs/promises";
import { join, resolve } from "node:path";
import { Readable } from "node:stream";
import { createInterface } from "node:readline";
import { inflateSync } from "node:zlib";

import * as v2 from "./ostrakon_seal_v2.js";
import {
    Identity, RecipientPublicKey, SignerKey, SignerPublicKey, EpochBundle,
    seal, openEnvelope, openStream, openFile, rewrap, rewrapStream, sealStream, inspect, padme, keyId,
    openRandomAccess, randomAccessFileSource, RandomAccessReader, MAX_RANDOM_ACCESS_READ,
    type RandomAccessSource,
    epochRecipient, verifyEpochBundle, issueEpochKey, envelopeSize,
    SealV2Error, InvalidFormat, BadKey, NoMatchingRecipient, DecryptionError, SignerError, Unsupported,
    PROFILE_MLKEM1024, PROFILE_MLKEM1024_P384, MAX_RECIPIENTS, PREFIX_LEN, CHUNK_SIZE, TRAILER_MAX_LEN,
    type OpenOptions, type OpenResult, type SealOptions,
} from "./ostrakon_seal_v2.js";
// Internal primitive layer (not in the package exports), for Wycheproof.
import { ChunkOpener, ChunkWriter, cobblestoneKeys, hpkeOpenBase } from "./ostrakon_seal_v2_core.js";
import * as core from "./ostrakon_seal_v2_core.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
import { gcm } from "@noble/ciphers/aes.js";

const V2_DIR = "../conformance/vectors-v2-draft";
const UPSTREAM_DIR = "../../tools/upstream-vectors/data";

function unhex(s: string | undefined | null): Uint8Array {
    if (!s) return new Uint8Array(0);
    return new Uint8Array(Buffer.from(s, "hex"));
}
function hx(b: Uint8Array | null | undefined): string {
    return b ? Buffer.from(b).toString("hex") : "";
}
function sha512hex(b: Uint8Array): string {
    return createHash("sha512").update(b).digest("hex");
}
function cat(...parts: Uint8Array[]): Uint8Array {
    return new Uint8Array(Buffer.concat(parts));
}

// ---------------------------------------------------------------------------
// 1. Draft vectors, record by record (port of tools/conformance/rust/src/seal_v2.rs)
// ---------------------------------------------------------------------------

type Rec = Record<string, any>;

class Skip extends Error {}

function kind(e: unknown): string {
    if (e instanceof Unsupported) throw new Skip(e.message);
    if (e instanceof InvalidFormat) return "INVALID_FORMAT";
    if (e instanceof BadKey) return "BAD_KEY";
    if (e instanceof NoMatchingRecipient) return "NO_MATCHING_RECIPIENT";
    if (e instanceof DecryptionError) return "DECRYPT_FAILED";
    if (e instanceof SignerError) return "SIGNER_ERROR";
    return `UNEXPECTED(${(e as Error)?.name}: ${(e as Error)?.message})`;
}

/** Runs f, which must throw the record's error_kind. */
function wantKind(r: Rec, f: () => unknown, verb: string): void {
    const want = r.error_kind as string;
    try {
        f();
    } catch (e) {
        const got = kind(e);
        if (got !== want) throw new Error(`got=${got} want=${want}`);
        return;
    }
    throw new Error(`expected ${want}, ${verb}`);
}

/** Library call that must succeed (Unsupported becomes a SKIP). */
function lib<T>(what: string, f: () => T): T {
    try {
        return f();
    } catch (e) {
        throw new Error(`${what}: ${kind(e)}`);
    }
}

function identities(specs: Rec[] | undefined): Identity[] {
    return (specs ?? []).map((s) => Identity.fromSeed(s.profile, unhex(s.seed_hex)));
}
function recipient(spec: Rec): RecipientPublicKey {
    return RecipientPublicKey.fromBytes(spec.profile, unhex(spec.public_key_hex));
}
function recipients(specs: Rec[] | undefined): RecipientPublicKey[] {
    return (specs ?? []).map(recipient);
}
function trusted(r: Rec): SignerPublicKey[] {
    return (r.trusted_signers_hex ?? []).map((p: string) => SignerPublicKey.fromBytes(unhex(p)));
}
function openOptions(r: Rec, ts: SignerPublicKey[]): OpenOptions {
    const o: OpenOptions = { trustedSigners: ts, requireSigner: r.require_signer === true };
    if (r.recipient_kid_hex !== undefined) o.recipientKid = unhex(r.recipient_kid_hex);
    if (r.max_anonymous_stanzas !== undefined) o.maxAnonymousStanzas = r.max_anonymous_stanzas;
    return o;
}

function resultFields(res: OpenResult, pt: Uint8Array): Rec {
    return {
        plaintext_hex: hx(pt), plaintext_sha512: sha512hex(pt), profile: res.profile, flags: res.flags,
        ts_ms: res.tsMs, nrecip: res.nrecip, recipient_kid_hex: hx(res.recipientKid),
        message_length: res.messageLength, signer: res.signer,
        signer_kid_hex: res.signerKid === null ? null : hx(res.signerKid),
    };
}

/** Every key of `want` must equal the same key of `got`. */
function diff(got: Rec, want: Rec): string {
    return Object.keys(want ?? {}).sort()
        .filter((k) => JSON.stringify(got[k]) !== JSON.stringify(want[k]))
        .map((k) => `${k}: got=${JSON.stringify(got[k])?.slice(0, 64)} want=${JSON.stringify(want[k])?.slice(0, 64)}`)
        .join("; ");
}

function plaintextMatches(pt: Uint8Array, exp: Rec): boolean {
    return exp.plaintext_hex !== undefined ? hx(pt) === exp.plaintext_hex : sha512hex(pt) === exp.plaintext_sha512;
}

async function collect(src: Uint8Array, f: (src: Readable, dst: (b: Uint8Array) => void) => Promise<OpenResult>):
    Promise<{ out: Uint8Array; res?: OpenResult; err?: unknown }> {
    const parts: Uint8Array[] = [];
    // Feed in irregular pieces so the push parsers see split boundaries.
    const pieces: Uint8Array[] = [];
    for (let o = 0, k = 0; o < src.length; k++) {
        const n = [1, 7, 4099, 16_400, 65_536][k % 5]!;
        pieces.push(src.subarray(o, o + n));
        o += n;
    }
    try {
        const res = await f(Readable.from(pieces, { objectMode: true }), (b) => { parts.push(b); });
        return { out: cat(...parts), res };
    } catch (err) {
        return { out: cat(...parts), err };
    }
}

async function runOpen(r: Rec): Promise<void> {
    const env = unhex(r.envelope_hex);
    const ad = unhex(r.expected_ad_hex);
    const ids = lib("identity", () => identities(r.identities));
    const opts = openOptions(r, lib("trusted signer", () => trusted(r)));
    const { out, res, err } = await collect(env, (src, dst) => openStream(src, dst, ids, ad, opts));
    if (err !== undefined) throw new Error(`openStream: ${kind(err)}`);
    const d = diff(resultFields(res!, out), r.expected);
    if (d) throw new Error(d);
    const one = lib("openEnvelope", () => openEnvelope(env, ids, ad, opts));
    if (JSON.stringify(resultFields(one.result, one.message)) !== JSON.stringify(resultFields(res!, out))) {
        throw new Error("openEnvelope disagrees with openStream");
    }
}

async function runOpenShouldFail(r: Rec): Promise<void> {
    const env = unhex(r.envelope_hex);
    const ad = unhex(r.expected_ad_hex);
    const want = r.error_kind;
    const ids = lib("identity", () => identities(r.identities));
    const opts = openOptions(r, lib("trusted signer", () => trusted(r)));
    const { out, err } = await collect(env, (src, dst) => openStream(src, dst, ids, ad, opts));
    if (err === undefined) throw new Error(`expected ${want}, opened ${out.length} bytes`);
    if (kind(err) !== want) throw new Error(`got=${kind(err)} want=${want}`);
    const max = r.max_released_bytes ?? 0;
    if (out.length > max) throw new Error(`released ${out.length} bytes before failing, max ${max}`);
    wantKind(r, () => openEnvelope(env, ids, ad, opts), "openEnvelope returned plaintext");
}

function runInspect(r: Rec): void {
    const rs = lib("recipient", () => recipients(r.recipients));
    const i = lib("inspect", () => inspect(unhex(r.envelope_hex), rs));
    const got = {
        ts_ms: i.tsMs, profile: i.profile, flags: i.flags, signed: i.signed, anonymous: i.anonymous,
        padded: i.padded, nrecip: i.nrecip, tags_hex: i.tags.map(hx), ad_hex: hx(i.ad),
        header_length: i.headerLength, payload_length: i.payloadLength, matching_stanzas: i.matchingStanzas,
    };
    const d = diff(got, r.expected);
    if (d) throw new Error(d);
}

async function runRewrapThenOpen(r: Rec): Promise<void> {
    const env = unhex(r.envelope_hex);
    const ad = unhex(r.expected_ad_hex);
    const exp = r.expected;
    const opener = lib("identity", () => identities(r.identities));
    const newIds = lib("new recipient", () => identities(r.new_recipients));
    const pubs = newIds.map((i) => i.publicKey);
    const fresh = lib("rewrap", () => rewrap(env, opener, pubs));
    // The streaming re-wrap must produce an envelope of the same shape.
    const parts: Uint8Array[] = [];
    await rewrapStream(Readable.from([env.subarray(0, 100), env.subarray(100)], { objectMode: true }),
        (b) => { parts.push(b); }, opener, pubs);
    const streamed = cat(...parts);
    for (const n of [fresh, streamed]) {
        const hOld = inspect(env), hNew = inspect(n);
        if (hx(env.subarray(hOld.headerLength)) !== hx(n.subarray(hNew.headerLength))) throw new Error("payload bytes changed by rewrap");
        if (hx(env.subarray(0, PREFIX_LEN)) !== hx(n.subarray(0, PREFIX_LEN))) throw new Error("FIXED prefix changed by rewrap");
        if (hNew.nrecip !== exp.nrecip || hNew.anonymous !== hOld.anonymous) throw new Error(`nrecip=${hNew.nrecip}`);
        const opts = openOptions(r, lib("trusted signer", () => trusted(r)));
        newIds.forEach((id, i) => {
            let o;
            try {
                o = openEnvelope(n, [id], ad, opts);
            } catch (e) {
                throw new Error(`new recipient ${i} failed: ${kind(e)}`);
            }
            if (!plaintextMatches(o.message, exp)) throw new Error(`new recipient ${i}: plaintext differs`);
            if (exp.signer !== undefined && o.result.signer !== exp.signer) {
                throw new Error(`new recipient ${i}: signer=${o.result.signer} want=${exp.signer}`);
            }
        });
        const dropped = lib("dropped identity", () => identities(r.dropped_identities));
        dropped.forEach((id, i) => {
            try {
                openEnvelope(n, [id], ad);
            } catch (e) {
                if (kind(e) !== r.dropped_error_kind) throw new Error(`dropped identity ${i}: got=${kind(e)}`);
                return;
            }
            throw new Error(`dropped identity ${i} still opens`);
        });
    }
}

function sealArgs(r: Rec): { recipients: RecipientPublicKey[]; opts: SealOptions } {
    const recips = recipients(r.recipients);
    const opts: SealOptions = { pad: r.pad === true, anonymous: r.anonymous === true, tsMs: r.ts_ms ?? 0 };
    if (r.signer_seed_hex !== undefined) opts.signer = SignerKey.fromSeed(unhex(r.signer_seed_hex));
    if (r.signer_recipient_kids_hex !== undefined) opts.signerRecipientKids = r.signer_recipient_kids_hex.map(unhex);
    return { recipients: recips, opts };
}

function runSealOpen(r: Rec): void {
    const m = unhex(r.message_hex);
    const ad = unhex(r.ad_hex);
    const exp = r.expected;
    const a = lib("seal arguments", () => sealArgs(r));
    const envs = [0, 1].map(() => lib("seal", () => seal(m, a.recipients, ad, r.profile, a.opts)));
    if (hx(envs[0]) === hx(envs[1])) throw new Error("two seals produced identical envelopes");
    const ids = lib("identity", () => identities(r.identities));
    const tr = a.opts.signer ? [a.opts.signer.publicKey] : [];
    for (const env of envs) {
        const i = lib("inspect", () => inspect(env, a.recipients));
        if (i.profile !== r.profile || i.flags !== exp.flags || i.nrecip !== exp.nrecip || i.tsMs !== r.ts_ms || hx(i.ad) !== hx(ad)) {
            throw new Error(`header fields (${i.profile}, ${i.flags}, ${i.nrecip}, ${i.tsMs})`);
        }
        if (!i.anonymous) {
            const all = i.matchingStanzas.flat().sort((x, y) => x - y);
            if (JSON.stringify(all) !== JSON.stringify([...Array(i.nrecip).keys()])) throw new Error("stanza tags do not match the recipients");
        }
        if (exp.envelope_length !== undefined && env.length !== exp.envelope_length) {
            throw new Error(`length ${env.length} want ${exp.envelope_length}`);
        }
        for (const id of ids) {
            let o;
            try {
                o = openEnvelope(env, [id], ad, { trustedSigners: tr });
            } catch (e) {
                throw new Error(`open failed: ${kind(e)}`);
            }
            if (hx(o.message) !== hx(m) || o.result.signer !== exp.signer) throw new Error(`open: plaintext or signer (${o.result.signer}) differs`);
        }
    }
}

function runSealShouldFail(r: Rec): void {
    const ad = r.ad_zero_length !== undefined ? new Uint8Array(r.ad_zero_length) : unhex(r.ad_hex);
    wantKind(r, () => {
        const a = sealArgs(r);
        return seal(new TextEncoder().encode("m"), a.recipients, ad, r.profile, a.opts);
    }, "sealed");
}

function eq(got: string, want: string, what: string): void {
    if (got !== want) throw new Error(`${what} got=${got.slice(0, 64)} want=${want.slice(0, 64)}`);
}

// Epoch bundles (SPEC-v2.md 13): inputs under each record's "epoch" object.
function epochPinned(ep: Rec): SignerPublicKey[] {
    return (ep.pinned_hex ?? []).map((p: string) => SignerPublicKey.fromBytes(unhex(p)));
}
function epochRecipientCall(r: Rec): RecipientPublicKey {
    const ep = r.epoch;
    const policy: v2.EpochPolicy = {
        now: ep.now ?? 0, maxLifetime: ep.max_lifetime ?? v2.DEFAULT_EPOCH_MAX_LIFETIME, minSeq: ep.min_seq ?? 0,
    };
    if (ep.previous_bundle_hex !== undefined) policy.previous = unhex(ep.previous_bundle_hex);
    return epochRecipient(unhex(ep.bundle_hex), epochPinned(ep), r.profile, policy);
}
function epochIdentity(r: Rec): Identity {
    const ep = r.epoch;
    return Identity.fromEpochSeed(unhex(ep.seed_hex), unhex(ep.bundle_hex), epochPinned(ep));
}
function epochOpenCall(r: Rec): { message: Uint8Array; result: OpenResult } {
    const id = epochIdentity(r);
    return openEnvelope(unhex(r.envelope_hex), [id], unhex(r.expected_ad_hex), openOptions(r, trusted(r)));
}

function runEpochRecipient(r: Rec): void {
    const rk = lib("epoch recipient", () => epochRecipientCall(r));
    const b = lib("parse", () => EpochBundle.fromBytes(unhex(r.epoch.bundle_hex)));
    const got = {
        identity_kid_hex: hx(rk.epochIdentityKid), not_before: Number(b.notBefore), not_after: Number(b.notAfter),
        seq: Number(b.seq), epoch_public_key_hex: hx(rk.toBytes()), epoch_key_id_hex: hx(rk.keyId()),
    };
    const d = diff(got, r.expected);
    if (d) throw new Error(d);
}

function runEpochOpen(r: Rec): void {
    const { message, result } = lib("open", () => epochOpenCall(r));
    if (!plaintextMatches(message, r.expected)) throw new Error("plaintext differs");
    const d = diff(resultFields(result, message), r.expected);
    if (d) throw new Error(d);
}

function runEpochRewrapThenOpen(r: Rec): void {
    const ep = r.epoch, exp = r.expected;
    const id = lib("epoch identity", () => epochIdentity(r));
    const archive = lib("archive identity", () => Identity.fromSeed(ep.archive.profile, unhex(ep.archive.seed_hex)));
    const env = unhex(r.envelope_hex);
    const arch = lib("rewrap", () => rewrap(env, [id], [archive.publicKey]));
    const record = id.recipientKid;
    eq(hx(record), exp.archive_recipient_kid_hex, "archive record kid");
    const opts = openOptions(r, trusted(r));
    const ad = unhex(r.expected_ad_hex);
    const o = lib("archive open", () => openEnvelope(arch, [archive], ad, { ...opts, recipientKid: record, requireSigner: true }));
    if (!plaintextMatches(o.message, exp) || o.result.signer !== exp.signer) throw new Error("archive open: plaintext or signer differs");
    if (hx(env.subarray(inspect(env).headerLength)) !== hx(arch.subarray(inspect(arch).headerLength))) {
        throw new Error("payload bytes changed by rewrap");
    }
    wantKind({ error_kind: exp.without_record_error_kind }, () => openEnvelope(arch, [archive], ad, opts), "opened without the record");
}

// Random access (TSEAL-00105), the rules of
// tools/conformance/python/seal_v2_range_ops.py: "reads" must each return
// exactly the recorded bytes; with "fail_read" the open and the reads succeed,
// then that read fails with error_kind and the reader is spent.

/** The envelope as a RandomAccessSource that is not a Uint8Array, so both
 * source kinds run every record. */
function objectSource(env: Uint8Array): RandomAccessSource {
    return { size: env.length, readAt: async (o, n) => env.slice(o, o + n) };
}

async function rangeReads(rd: RandomAccessReader, reads: Rec[]): Promise<string> {
    for (const x of reads) {
        const got = await rd.readAt(x.offset, x.length);
        if (!plaintextMatches(got, x)) return `read ${x.offset}+${x.length}: plaintext differs (${got.length} bytes)`;
    }
    return "";
}

async function asyncKind(f: () => Promise<unknown>): Promise<string | null> {
    try {
        await f();
        return null;
    } catch (e) {
        return kind(e);
    }
}

async function runOpenRange(r: Rec): Promise<void> {
    const env = unhex(r.envelope_hex);
    const ad = unhex(r.expected_ad_hex);
    const ids = lib("identity", () => identities(r.identities));
    for (const src of [env, objectSource(env)]) {
        let rd: RandomAccessReader;
        try {
            rd = await openRandomAccess(src, ids, ad);
        } catch (e) {
            throw new Error(`openRandomAccess: ${kind(e)}`);
        }
        const got = {
            message_length: rd.messageLength, signed: rd.signed, profile: rd.profile, flags: rd.flags,
            nrecip: rd.nrecip, recipient_kid_hex: hx(rd.recipientKid),
        };
        const d = diff(got, r.expected) || await rangeReads(rd, r.range.reads);
        if (d) throw new Error(d);
    }
}

async function runOpenRangeShouldFail(r: Rec): Promise<void> {
    const want = r.error_kind as string;
    const env = unhex(r.envelope_hex);
    const ad = unhex(r.expected_ad_hex);
    const ids = lib("identity", () => identities(r.identities));
    const rng = r.range ?? {};
    for (const src of [env, objectSource(env)]) {
        if (rng.fail_read === undefined) {
            const got = await asyncKind(() => openRandomAccess(src, ids, ad));
            if (got === null) throw new Error(`expected ${want}, opened`);
            if (got !== want) throw new Error(`got=${got} want=${want}`);
            continue;
        }
        let rd: RandomAccessReader;
        try {
            rd = await openRandomAccess(src, ids, ad);
        } catch (e) {
            throw new Error(`open raised ${kind(e)}`);
        }
        const d = await rangeReads(rd, rng.reads);
        if (d) throw new Error(d);
        const got = await asyncKind(() => rd.readAt(rng.fail_read.offset, rng.fail_read.length));
        if (got === null) throw new Error(`expected ${want}, read succeeded`);
        if (got !== want) throw new Error(`got=${got} want=${want}`);
        if (await asyncKind(() => rd.readAt(0, 1)) !== "DECRYPT_FAILED") throw new Error("reader not spent after a failed read");
    }
}

async function dispatch(r: Rec): Promise<void> {
    switch (r.op) {
        case "v2_open_range": return runOpenRange(r);
        case "v2_open_range_should_fail": return runOpenRangeShouldFail(r);
        case "v2_open": return runOpen(r);
        case "v2_open_should_fail": return runOpenShouldFail(r);
        case "v2_inspect": return runInspect(r);
        case "v2_inspect_should_fail": return wantKind(r, () => inspect(unhex(r.envelope_hex)), "parsed");
        case "v2_rewrap_then_open": return runRewrapThenOpen(r);
        case "v2_rewrap_should_fail":
            return wantKind(r, () => rewrap(unhex(r.envelope_hex), identities(r.identities), recipients(r.new_recipients)), "re-wrapped");
        case "v2_seal_open": return runSealOpen(r);
        case "v2_seal_should_fail": return runSealShouldFail(r);
        case "v2_key_id": {
            const data = unhex(r.public_key_hex);
            const kid = r.key_kind === "signer"
                ? lib("signer key", () => SignerPublicKey.fromBytes(data)).keyId()
                : lib("recipient key", () => RecipientPublicKey.fromBytes(r.profile, data)).keyId();
            return eq(hx(kid), r.expected_hex, "kid");
        }
        case "v2_identity_from_seed": {
            const id = lib("identity", () => Identity.fromSeed(r.profile, unhex(r.seed_hex)));
            return eq(hx(id.publicKey.toBytes()), r.expected_public_key_hex, "public key");
        }
        case "v2_identity_should_fail": return wantKind(r, () => Identity.fromSeed(r.profile, unhex(r.seed_hex)), "imported");
        case "v2_signer_from_seed": {
            const k = lib("signer", () => SignerKey.fromSeed(unhex(r.seed_hex)));
            eq(hx(k.publicKey.toBytes()), r.expected_public_key_hex, "public key");
            return eq(hx(keyId(k)), r.expected_key_id_hex, "key id");
        }
        case "v2_recipient_key": return eq(hx(lib("recipient key", () => recipient(r)).keyId()), r.expected_key_id_hex, "key id");
        case "v2_recipient_key_should_fail": return wantKind(r, () => recipient(r), "imported");
        case "v2_padme": return eq(String(padme(r.length)), String(r.expected), "padme");
        case "v2_epoch_recipient": return runEpochRecipient(r);
        case "v2_epoch_recipient_should_fail": return wantKind(r, () => epochRecipientCall(r), "accepted");
        case "v2_epoch_identity_should_fail": return wantKind(r, () => epochIdentity(r), "imported");
        case "v2_epoch_open": return runEpochOpen(r);
        case "v2_epoch_open_should_fail": return wantKind(r, () => epochOpenCall(r), "opened");
        case "v2_epoch_rewrap_then_open": return runEpochRewrapThenOpen(r);
        default: throw new Error(`unknown op ${JSON.stringify(r.op)}`);
    }
}

/** Resolves envelope_segments (slices of other records' envelopes in the same file). */
function resolveSegments(records: Rec[]): void {
    const byName = new Map<string, string>();
    for (const r of records) if (r.envelope_hex !== undefined) byName.set(r.name, r.envelope_hex);
    for (const r of records) {
        if (!Array.isArray(r.envelope_segments)) continue;
        const parts = r.envelope_segments.map((s: Rec) =>
            s.hex !== undefined ? unhex(s.hex) : unhex(byName.get(s.from)).subarray(s.start, s.end));
        r.envelope_hex = hx(cat(...parts));
    }
}

// No record may SKIP. Until TSEAL-00115 the profile 0x02 records (p2_seal_only,
// p2_single_open, p2_all_flags and the TSEAL-00103 shared open records that
// need identity H) were allowed to; now every one of them runs.
const ALLOWED_SKIPS = new Set<string>();

const draftFiles = readdirSync(V2_DIR).filter((f) => f.endsWith(".json")).sort();

test("draft vector directory is complete", () => {
    assert.deepEqual(draftFiles, [
        "epoch.json", "inspect.json", "keys.json", "open.json", "open_should_fail.json", "padme.json",
        "range.json", "rewrap.json", "seal.json", "signed_kat.json", "upstream_hpke.json",
    ]);
});

for (const file of draftFiles) {
    test(`vectors-v2-draft/${file}`, async (t) => {
        const records: Rec[] = JSON.parse(readFileSync(join(V2_DIR, file), "utf8"));
        resolveSegments(records);
        const fails: string[] = [];
        const skips: string[] = [];
        let pass = 0;
        for (const r of records) {
            if (r.name === "doc") continue;
            try {
                await dispatch(r);
                pass++;
            } catch (e) {
                if (e instanceof Skip) skips.push(r.name);
                else fails.push(`${r.name}: ${(e as Error).message}`);
            }
        }
        t.diagnostic(`PASS ${pass} SKIP ${skips.length}${skips.length ? ` (${skips.join(", ")})` : ""}`);
        assert.deepEqual(fails, [], fails.join("\n"));
        for (const s of skips) assert.ok(ALLOWED_SKIPS.has(s), `unexpected SKIP ${s}`);
        assert.ok(pass > 0);
        assert.deepEqual(skips, []);
        assert.equal(pass, records.length - 1);
    });
}

// ---------------------------------------------------------------------------
// 2. Byte-exact sealing KATs, verify-only
// ---------------------------------------------------------------------------

test("unit/seal_kat.json: every inline KAT envelope opens for each recipient", () => {
    const records: Rec[] = JSON.parse(readFileSync(join(V2_DIR, "unit", "seal_kat.json"), "utf8"));
    let n = 0;
    for (const r of records) {
        if (r.op !== "v2_seal_kat" || r.expected_envelope_hex === undefined) continue;
        const env = unhex(r.expected_envelope_hex);
        const ids = identities(r.recipients);
        for (const id of ids) {
            const { message, result } = openEnvelope(env, [id], unhex(r.ad_hex), { recipientKid: undefined });
            if (r.message_hex !== undefined) assert.equal(hx(message), r.message_hex, r.name);
            assert.equal(result.tsMs, r.ts_ms, r.name);
            assert.equal(result.flags & v2.FLAG_PADDED ? true : false, r.pad === true, r.name);
        }
        n++;
    }
    assert.ok(n >= 5, `only ${n} inline KATs`);
});

// ---------------------------------------------------------------------------
// 3. Wycheproof: HPKE KEM 0x0042 Open and Cobblestone-256
// ---------------------------------------------------------------------------

function dataFile(name: string): string[][] {
    return readFileSync(join(UPSTREAM_DIR, name), "utf8").split("\n")
        .filter((l) => l.length > 0 && !l.startsWith("#")).map((l) => l.split(" "));
}
const dash = (s: string): Uint8Array => (s === "-" ? new Uint8Array(0) : unhex(s));

test("Wycheproof hpke_mlkem1024_decrypt through the hand-written key schedule", () => {
    const recs = dataFile("wycheproof-hpke-mlkem1024-decrypt.txt");
    assert.equal(recs.length, 45);
    let valid = 0, invalid = 0;
    for (const r of recs) {
        const [tc, result] = r;
        const { secretKey } = ml_kem1024.keygen(dash(r[3]!));
        const got = hpkeOpenBase(secretKey, dash(r[6]!), dash(r[4]!), dash(r[5]!), dash(r[7]!));
        if (result === "valid") {
            assert.equal(hx(got), hx(dash(r[8]!)), `tc${tc}`);
            valid++;
        } else if (result === "invalid") {
            assert.equal(got, null, `tc${tc}`);
            invalid++;
        } else {
            assert.ok(got === null || hx(got) === hx(dash(r[8]!)), `tc${tc}`);
        }
    }
    assert.ok(valid > 0 && invalid > 0);
});

test("Wycheproof c2sp chunked-encryption Cobblestone-256: open and re-encrypt", () => {
    const recs = dataFile("wycheproof-c2sp-chunked-aes-256-gcm.txt");
    assert.equal(recs.length, 35);
    for (const r of recs) {
        const [tc, result, flags] = r;
        const key = dash(r[3]!), ctx = dash(r[4]!);
        const n = r[5] === "-" ? null : Number(r[5]);
        const sha = r[6] === "-" ? "" : r[6]!;
        const ct = new Uint8Array(inflateSync(dash(r[7]!)));
        const parts: Uint8Array[] = [];
        let err: unknown;
        try {
            const o = new ChunkOpener(key, ctx, (pt) => parts.push(pt));
            for (let off = 0; off < ct.length; off += 5000) o.push(ct.subarray(off, off + 5000));
            o.end();
        } catch (e) {
            err = e;
        }
        const out = cat(...parts);
        if (result === "valid") {
            assert.equal(err, undefined, `tc${tc}`);
            assert.equal(out.length, n, `tc${tc}`);
            assert.equal(sha512hex(out), sha, `tc${tc}`);
            // Re-encrypt with the derived key and base nonce.
            const keys = cobblestoneKeys(key, ct.subarray(0, 24), ctx);
            assert.equal(hx(keys.commitment), hx(ct.subarray(24, 56)), `tc${tc}`);
            const w = new ChunkWriter(keys.key, keys.baseNonce);
            const sealed: Uint8Array[] = [];
            w.write(out, sealed);
            w.finish(sealed);
            assert.equal(hx(cat(...sealed)), hx(ct.subarray(56)), `tc${tc}`);
            continue;
        }
        assert.ok(err instanceof DecryptionError, `tc${tc}: ${String(err)}`);
        if ((flags ?? "").split(",").includes("PartialPlaintext")) {
            assert.ok(n !== null && out.length <= n, `tc${tc}`);
            if (out.length === n) assert.equal(sha512hex(out), sha, `tc${tc}`);
        } else {
            assert.equal(out.length, 0, `tc${tc}: released plaintext`);
        }
    }
});

// ---------------------------------------------------------------------------
// 4. API behaviour
// ---------------------------------------------------------------------------

const AD = new TextEncoder().encode("record-0001");

test("round trip: flags, sizes, multi-recipient, rewrap", () => {
    const a = Identity.generate(), b = Identity.generate();
    const s = SignerKey.generate();
    for (const m of [new Uint8Array(0), randomBytes(5), randomBytes(CHUNK_SIZE), randomBytes(3 * CHUNK_SIZE + 77)]) {
        const plain = seal(m, [a.publicKey, b.publicKey], AD);
        assert.equal(plain.length, envelopeSize(PROFILE_MLKEM1024, 2, AD.length, m.length));
        for (const opts of [{}, { pad: true }, { anonymous: true }, { signer: s }, { signer: s, pad: true, anonymous: true }] as SealOptions[]) {
            const env = seal(m, [a.publicKey, b.publicKey], AD, PROFILE_MLKEM1024, opts);
            for (const id of [a, b]) {
                const { message, result } = openEnvelope(env, id, AD, { trustedSigners: [s.publicKey] });
                assert.equal(hx(message), hx(m));
                assert.equal(result.signer, opts.signer ? "verified" : "unsigned");
                assert.equal(hx(result.recipientKid), hx(id.keyId()));
            }
            const r2 = rewrap(env, a, [b.publicKey]);
            assert.equal(hx(openEnvelope(r2, b, AD, { trustedSigners: [s.publicKey] }).message), hx(m));
        }
    }
});

test("error classes: wrong AD, wrong key, flip, profile 0x02", () => {
    const a = Identity.generate(), b = Identity.generate();
    const env = seal(new TextEncoder().encode("x"), a.publicKey, AD);
    assert.throws(() => openEnvelope(env, a, new TextEncoder().encode("other")), DecryptionError);
    assert.throws(() => openEnvelope(env, b, AD), NoMatchingRecipient);
    const bad = env.slice();
    bad[bad.length - 1] ^= 1;
    assert.throws(() => openEnvelope(bad, a, AD), DecryptionError);
    const tagged = env.slice();
    tagged[16] ^= 1;
    assert.throws(() => openEnvelope(tagged, a, AD), NoMatchingRecipient);
    assert.throws(() => openEnvelope(env.subarray(0, 10), a, AD), InvalidFormat);
    assert.throws(() => Identity.generate(3), InvalidFormat);
    assert.throws(() => Identity.fromSeed(3, new Uint8Array(64)), InvalidFormat);
    assert.throws(() => seal(new Uint8Array(1), a.publicKey, AD, 3), InvalidFormat);
    assert.throws(() => seal(new Uint8Array(1), [a.publicKey, a.publicKey], AD), BadKey);
    // Every class shares the base.
    assert.ok(new DecryptionError() instanceof SealV2Error);
    // DecryptionError never names the check.
    try {
        openEnvelope(bad, a, AD);
    } catch (e) {
        assert.equal((e as Error).message, "envelope failed authentication");
    }
});

test("caller buffers are copied, not aliased (Node Buffer.slice is a view)", () => {
    const seed = Buffer.from(randomBytes(64));
    const id = Identity.fromSeed(PROFILE_MLKEM1024, seed);
    const pk = id.publicKey.toBytes();
    seed.fill(0);
    assert.equal(hx(Identity.fromSeed(PROFILE_MLKEM1024, id.seed()).publicKey.toBytes()), hx(pk));
    const env = seal(Buffer.from("hello"), id.publicKey, Buffer.from(AD));
    assert.equal(Buffer.from(openEnvelope(Buffer.from(env), id, Buffer.from(AD)).message).toString(), "hello");
});

test("streaming: Node streams in, Node Writable out, signed holdback", async () => {
    const a = Identity.generate();
    const s = SignerKey.generate();
    const m = randomBytes(5 * CHUNK_SIZE + 123);
    const sealedParts: Uint8Array[] = [];
    await sealStream(Readable.from([m.subarray(0, 1000), m.subarray(1000)]), (b) => { sealedParts.push(b); },
        a.publicKey, AD, PROFILE_MLKEM1024, { signer: s, pad: true, length: m.length });
    const env = cat(...sealedParts);
    assert.equal(hx(openEnvelope(env, a, AD, { trustedSigners: [s.publicKey] }).message), hx(m));
    // Release-after-verify: with the trailer tampered, nothing past the
    // holdback window is ever released, and the open fails.
    const released: Uint8Array[] = [];
    const tampered = env.slice();
    tampered[tampered.length - 20] ^= 1;      // inside the final chunk
    await assert.rejects(openStream(Readable.from([tampered]), (b) => { released.push(b); }, a, AD,
        { trustedSigners: [s.publicKey] }), DecryptionError);
    assert.ok(cat(...released).length < m.length);
    // pad without a length is refused for a stream.
    await assert.rejects(sealStream(Readable.from([m]), () => {}, a.publicKey, AD, PROFILE_MLKEM1024, { pad: true }), InvalidFormat);
    // A source shorter than the declared length aborts.
    await assert.rejects(sealStream(Readable.from([m]), () => {}, a.publicKey, AD, PROFILE_MLKEM1024, { length: m.length + 1 }), InvalidFormat);
});

test("signed open holds back the trailer window until the signature verifies", async () => {
    const a = Identity.generate();
    const s = SignerKey.generate(), other = SignerKey.generate();
    const m = randomBytes(200_000);
    const env = seal(m, a.publicKey, AD, PROFILE_MLKEM1024, { signer: s });
    const released: Uint8Array[] = [];
    // Trusted signer is someone else, and requireSigner: SignerError at the end.
    await assert.rejects(openStream(Readable.from([env]), (b) => { released.push(b); }, a, AD,
        { trustedSigners: [other.publicKey], requireSigner: true }), SignerError);
    const n = cat(...released).length;
    assert.ok(n <= m.length + 4725 - TRAILER_MAX_LEN, `released ${n}`);
    assert.equal(hx(cat(...released)), hx(m.subarray(0, n)));
});

test("openFile writes through a temporary name and renames only on success", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ostrakon-seal-v2-"));
    try {
        const a = Identity.generate();
        const m = randomBytes(3 * CHUNK_SIZE + 5);
        const env = seal(m, a.publicKey, AD);
        writeFileSync(join(dir, "good.tseal"), env);
        const res = await openFile(join(dir, "good.tseal"), join(dir, "out.bin"), a, AD);
        assert.equal(res.messageLength, m.length);
        assert.equal(hx(readFileSync(join(dir, "out.bin"))), hx(m));
        // TSEAL-00102 (B2): exclusive create with mode 0600, kept by the rename.
        if (process.platform !== "win32") assert.equal(statSync(join(dir, "out.bin")).mode & 0o777, 0o600);
        // A failure at the last chunk leaves the destination untouched and no temporary file.
        const bad = env.slice();
        bad[bad.length - 1] ^= 1;
        writeFileSync(join(dir, "bad.tseal"), bad);
        writeFileSync(join(dir, "keep.bin"), "previous");
        await assert.rejects(openFile(join(dir, "bad.tseal"), join(dir, "keep.bin"), a, AD), DecryptionError);
        assert.equal(readFileSync(join(dir, "keep.bin"), "utf8"), "previous");
        await assert.rejects(openFile(join(dir, "bad.tseal"), join(dir, "new.bin"), a, AD), DecryptionError);
        assert.equal(existsSync(join(dir, "new.bin")), false);
        assert.deepEqual(readdirSync(dir).filter((f) => f.endsWith(".partial")), []);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test("epoch keys: issue, seal through the verified bundle, open, rewrap to an archive", () => {
    const idKey = SignerKey.generate();
    const now = Math.floor(Date.now() / 1000);
    const { identity, bundle } = issueEpochKey(idKey, PROFILE_MLKEM1024, { seq: 7, notBefore: now - 10 });
    assert.equal(hx(identity.recipientKid), hx(idKey.keyId()));
    const wire = bundle.toBytes();
    const r = epochRecipient(wire, [idKey.publicKey], PROFILE_MLKEM1024, { now });
    assert.equal(hx(r.epochIdentityKid), hx(idKey.keyId()));
    const sender = SignerKey.generate();
    const env = seal(new TextEncoder().encode("fs"), r, AD, PROFILE_MLKEM1024, { signer: sender });
    // The epoch identity reloaded from its seed and the bundle.
    const reloaded = Identity.fromEpochSeed(identity.seed(), wire, idKey.publicKey);
    const o = openEnvelope(env, reloaded, AD, { trustedSigners: [sender.publicKey], requireSigner: true });
    assert.equal(o.result.signer, "verified");
    assert.equal(hx(o.result.recipientKid), hx(idKey.keyId()));
    assert.throws(() => openEnvelope(env, reloaded, AD, { recipientKid: new Uint8Array(48) }), InvalidFormat);
    // Archive.
    const archive = Identity.generate();
    const arch = rewrap(env, reloaded, archive.publicKey);
    assert.throws(() => openEnvelope(arch, archive, AD, { trustedSigners: [sender.publicKey] }), SignerError);
    const a = openEnvelope(arch, archive, AD, { trustedSigners: [sender.publicKey], recipientKid: reloaded.recipientKid });
    assert.equal(a.result.signer, "verified");
    // Bundle checks.
    assert.throws(() => epochRecipient(wire, [sender.publicKey], PROFILE_MLKEM1024, { now }), BadKey);
    assert.throws(() => epochRecipient(wire, [idKey.publicKey], PROFILE_MLKEM1024, { now: now + 9 * 86_400 }), BadKey);
    assert.throws(() => epochRecipient(wire, [idKey.publicKey], PROFILE_MLKEM1024, { now, minSeq: 8 }), BadKey);
    assert.throws(() => Identity.fromEpochSeed(Identity.generate().seed(), wire, idKey.publicKey), BadKey);
    // Fresh seeds: two epochs never share a key.
    const e2 = issueEpochKey(idKey, PROFILE_MLKEM1024, { seq: 8 });
    assert.notEqual(hx(e2.identity.seed()), hx(identity.seed()));
});

// ---------------------------------------------------------------------------
// 4a. Profile 0x02, MLKEM1024-P384 (TSEAL-00115)
// ---------------------------------------------------------------------------

const P2 = PROFILE_MLKEM1024_P384;

test("TSEAL-00115 MLKEM1024-P384: the draft-ietf-hpke-pq vector (seed, pk, Decap)", () => {
    // draft-ietf-hpke-pq test vector for KEM 0x0051, copied from Go's
    // src/crypto/hpke/testdata/hpke-pq.json (TSEAL-00098); skRm is the 32-byte seed.
    const vec = JSON.parse(readFileSync("../python/testdata/hpke_pq_mlkem1024_p384.json", "utf8"));
    assert.equal(vec.kem_id, 0x51);
    const id = Identity.fromSeed(P2, unhex(vec.skRm));
    assert.equal(hx(id.publicKey.toBytes()), vec.pkRm);
    assert.equal(hx(id.seed()), vec.skRm);
    const sk = core.mlkem1024P384FromSeed(unhex(vec.skRm));
    assert.equal(hx(sk.publicKey), vec.pkRm);
    assert.equal(sk.skT.length, 48);
    assert.equal(hx(core.mlkem1024P384Decap(sk, unhex(vec.enc))), vec.shared_secret);
    // @noble/post-quantum's own MLKEM1024-P384 gives the same bytes.
    assert.equal(hx(ml_kem1024_p384.keygen(unhex(vec.skRm)).publicKey), vec.pkRm);
    assert.equal(hx(ml_kem1024_p384.decapsulate(unhex(vec.enc), unhex(vec.skRm))), vec.shared_secret);
    // The kid of the draft generator's fixed-seed identity H.
    const keys: Rec[] = JSON.parse(readFileSync(join(V2_DIR, "keys.json"), "utf8"));
    const rec = keys.find((r) => r.name === "key_id_profile2_H")!;
    assert.equal(hx(RecipientPublicKey.fromBytes(P2, unhex(rec.public_key_hex)).keyId()), rec.expected_hex);
    assert.ok(MAX_RECIPIENTS === 1024);
});

test("TSEAL-00115 P-384 scalar rejection loop: 0 and >= n are skipped, as in Go and Python", () => {
    const n = unhex("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    const nMinus1 = n.slice();
    nMinus1[47] = nMinus1[47]! - 1;
    const one = new Uint8Array(48);
    one[47] = 1;
    const stream = (cands: Uint8Array[]) => {
        const seen: Uint8Array[] = [];
        return { seen, read: (len: number) => { assert.equal(len, 48); const c = cands[seen.length]!.slice(); seen.push(c); return c; } };
    };
    for (const [cands, want] of [
        [[new Uint8Array(48), n, new Uint8Array(48).fill(0xff), one], one],
        [[nMinus1], nMinus1],
    ] as [Uint8Array[], Uint8Array][]) {
        const s = stream(cands);
        assert.equal(hx(core.p384ScalarFromStream(s.read)), hx(want));
        assert.equal(s.seen.length, cands.length);
        for (const r of s.seen.slice(0, -1)) assert.ok(r.every((x) => x === 0), "rejected candidate not wiped");
    }
});

test("TSEAL-00115 MLKEM1024-P384 agrees with @noble/post-quantum's ml_kem1024_p384 both ways", () => {
    for (let i = 0; i < 8; i++) {
        const seed = new Uint8Array(randomBytes(32));
        const sk = core.mlkem1024P384FromSeed(seed);
        assert.equal(hx(sk.publicKey), hx(ml_kem1024_p384.keygen(seed).publicKey));
        const mine = core.mlkem1024P384Encap(sk.publicKey);
        assert.equal(mine.enc.length, 1665);
        assert.equal(hx(ml_kem1024_p384.decapsulate(mine.enc, seed)), hx(mine.ss));
        const theirs = ml_kem1024_p384.encapsulate(sk.publicKey);
        assert.equal(hx(core.mlkem1024P384Decap(sk, theirs.cipherText)), hx(theirs.sharedSecret));
    }
});

test("TSEAL-00115 profile 0x02: round trip, flags, multi-recipient, rewrap, random access", async () => {
    const a = Identity.generate(P2), b = Identity.fromSeed(P2, Identity.generate(P2).seed());
    assert.equal(a.profile, P2);
    assert.equal(a.seed().length, 32);
    assert.equal(a.publicKey.toBytes().length, 1665);
    assert.equal(hx(Identity.fromSeed(P2, a.seed()).publicKey.toBytes()), hx(a.publicKey.toBytes()));
    const s = SignerKey.generate();
    for (const m of [new Uint8Array(0), randomBytes(5), randomBytes(2 * CHUNK_SIZE + 9)]) {
        assert.equal(seal(m, [a.publicKey, b.publicKey], AD, P2).length, envelopeSize(P2, 2, AD.length, m.length));
        for (const opts of [{}, { pad: true }, { anonymous: true }, { signer: s, pad: true, anonymous: true }] as SealOptions[]) {
            const env = seal(m, [a.publicKey, b.publicKey], AD, P2, opts);
            assert.equal(inspect(env).profile, P2);
            for (const id of [a, b]) {
                const { message, result } = openEnvelope(env, id, AD, { trustedSigners: [s.publicKey] });
                assert.equal(hx(message), hx(m));
                assert.equal(result.profile, P2);
                assert.equal(result.signer, opts.signer ? "verified" : "unsigned");
                assert.equal(hx(result.recipientKid), hx(id.keyId()));
                const ra = await openRandomAccess(env, id, AD);
                assert.equal(hx(await ra.readAt(0, m.length)), hx(m));
                ra.close();
            }
            const r2 = rewrap(env, a, [b.publicKey]);
            assert.equal(inspect(r2).profile, P2);
            assert.equal(hx(openEnvelope(r2, b, AD, { trustedSigners: [s.publicKey] }).message), hx(m));
            assert.throws(() => openEnvelope(r2, a, AD), opts.anonymous ? DecryptionError : NoMatchingRecipient);
        }
    }
    // Sealer freshness: the HPKE_ENC differs between two seals to the same key.
    const e1 = seal(randomBytes(9), a.publicKey, AD, P2), e2 = seal(randomBytes(9), a.publicKey, AD, P2);
    assert.notEqual(hx(e1.subarray(20, 20 + 1665)), hx(e2.subarray(20, 20 + 1665)));
});

test("TSEAL-00115 profile 0x02 negatives: bad keys, profile/key mismatch, invalid points, wrong-length enc", () => {
    const a = Identity.generate(P2), p1 = Identity.generate();
    const pk = a.publicKey.toBytes();
    // Recipient key checks at import: BadKey.
    assert.throws(() => RecipientPublicKey.fromBytes(P2, pk.subarray(0, 1664)), BadKey);
    const compressed = cat(pk.subarray(0, 1568), Uint8Array.of(0x02), pk.subarray(1569, 1617), new Uint8Array(48));
    assert.throws(() => RecipientPublicKey.fromBytes(P2, compressed), BadKey);
    const offCurve = pk.slice();
    offCurve[1665 - 1] ^= 1;
    assert.throws(() => RecipientPublicKey.fromBytes(P2, offCurve), BadKey);
    const zero = cat(pk.subarray(0, 1568), Uint8Array.of(0x04), new Uint8Array(96));
    assert.throws(() => RecipientPublicKey.fromBytes(P2, zero), BadKey);
    const badCoeff = pk.slice();
    badCoeff[0] = 0xff;
    badCoeff[1] = badCoeff[1]! | 0x0f;
    assert.throws(() => RecipientPublicKey.fromBytes(P2, badCoeff), BadKey);
    // Seeds: 32 bytes for profile 0x02, 64 for profile 0x01; anything else BadKey.
    assert.throws(() => Identity.fromSeed(P2, new Uint8Array(64)), BadKey);
    assert.throws(() => Identity.fromSeed(PROFILE_MLKEM1024, new Uint8Array(32)), BadKey);
    // Profile/key consistency (SPEC-v2.md 10 step 1, 11 step 2): BadKey.
    assert.throws(() => seal(new Uint8Array(1), a.publicKey, AD, PROFILE_MLKEM1024), BadKey);
    assert.throws(() => seal(new Uint8Array(1), p1.publicKey, AD, P2), BadKey);
    assert.throws(() => seal(new Uint8Array(1), [a.publicKey, p1.publicKey], AD, P2), BadKey);
    const env2 = seal(new Uint8Array(1), a.publicKey, AD, P2);
    const env1 = seal(new Uint8Array(1), p1.publicKey, AD);
    assert.throws(() => openEnvelope(env2, p1, AD), BadKey);
    assert.throws(() => openEnvelope(env1, a, AD), BadKey);
    assert.throws(() => rewrap(env2, a, p1.publicKey), BadKey);
    // Invalid P-384 point in the stanza (anonymous, so no tag hides it): a
    // failed candidate, DecryptionError, never another class (issue I2).
    const anon = seal(new Uint8Array(3), a.publicKey, AD, P2, { anonymous: true });
    const pointAt = 16 + 4 + 1568;
    for (const mutate of [
        (e: Uint8Array) => { e[pointAt] = 0x02; },                      // not uncompressed
        (e: Uint8Array) => { e[pointAt + 96] = e[pointAt + 96]! ^ 1; },  // off the curve
        (e: Uint8Array) => { e.fill(0, pointAt + 1, pointAt + 97); },    // (0, 0)
    ]) {
        const bad = anon.slice();
        mutate(bad);
        assert.throws(() => openEnvelope(bad, a, AD), DecryptionError);
    }
    // The core layer: wrong-length enc, invalid points and short ciphertexts are null.
    const sk = core.mlkem1024P384FromSeed(a.seed());
    const { enc } = core.mlkem1024P384Encap(pk);
    assert.notEqual(core.mlkem1024P384Decap(sk, enc), null);
    assert.equal(core.mlkem1024P384Decap(sk, enc.subarray(0, 1664)), null);
    assert.equal(core.mlkem1024P384Decap(sk, cat(enc, Uint8Array.of(0))), null);
    assert.equal(core.mlkem1024P384Decap(sk, enc.subarray(0, 1568)), null);
    const off = enc.slice();
    off[1664] = off[1664]! ^ 1;
    assert.equal(core.mlkem1024P384Decap(sk, off), null);
    assert.equal(core.validP384Point(enc.subarray(1568)), true);
    assert.equal(core.validP384Point(off.subarray(1568)), false);
    assert.equal(core.hpkeOpenBaseP384(sk, enc, new Uint8Array(0), new Uint8Array(0), new Uint8Array(15)), null);
    // Encapsulating to an invalid point is refused, never a result.
    assert.throws(() => core.mlkem1024P384Encap(offCurve));
    // A flip in the ML-KEM half is ML-KEM implicit rejection: a different secret, never an error.
    const flipPQ = enc.slice();
    flipPQ[7] = flipPQ[7]! ^ 1;
    const ssFlip = core.mlkem1024P384Decap(sk, flipPQ);
    assert.ok(ssFlip !== null && ssFlip.length === 32);
    assert.throws(() => core.mlkem1024P384FromSeed(new Uint8Array(31)), RangeError);
});

test("TSEAL-00115 I2: no ML-KEM decapsulation for an invalid P-384 half (point checked first)", async () => {
    const a = Identity.generate(P2);
    let calls = 0;
    core.onMlkemDecapsulateForTesting(() => { calls++; });
    try {
        // Control: a valid envelope reaches the ML-KEM step exactly once.
        const good = seal(new Uint8Array(3), a.publicKey, AD, P2, { anonymous: true });
        openEnvelope(good, a, AD);
        assert.equal(calls, 1);
        const pointAt = 16 + 4 + 1568;
        const mutations: [string, (e: Uint8Array) => void][] = [
            ["compressed prefix", (e) => { e[pointAt] = 0x02; }],
            ["off the curve", (e) => { e[pointAt + 96] = e[pointAt + 96]! ^ 1; }],
            ["(0, 0)", (e) => { e.fill(0, pointAt + 1, pointAt + 97); }],
            ["x = p (not a field element)", (e) => { e.fill(0xff, pointAt + 1, pointAt + 49); }],
        ];
        for (const [what, mutate] of mutations) {
            const bad = good.slice();
            mutate(bad);
            calls = 0;
            assert.throws(() => openEnvelope(bad, a, AD), DecryptionError, what);
            await assert.rejects(openRandomAccess(bad, a, AD), DecryptionError, what);
            assert.equal(calls, 0, `${what}: ML-KEM decapsulation ran before the P-384 check`);
            // The core layer alone: same rule.
            const enc = bad.subarray(16 + 4, 16 + 4 + 1665);
            assert.equal(core.mlkem1024P384Decap(core.mlkem1024P384FromSeed(a.seed()), enc), null, what);
            assert.equal(calls, 0, `${what}: core Decap ran ML-KEM before the P-384 check`);
        }
    } finally {
        core.onMlkemDecapsulateForTesting(null);
    }
});

test("TSEAL-00115 profile 0x02 epoch keys: issue, seal through the bundle, open, archive rewrap", () => {
    const idKey = SignerKey.generate();
    const now = Math.floor(Date.now() / 1000);
    const { identity, bundle } = issueEpochKey(idKey, P2, { seq: 1, notBefore: now - 10 });
    assert.equal(identity.profile, P2);
    assert.equal(identity.seed().length, 32);
    const wire = bundle.toBytes();
    assert.equal(bundle.profile, P2);
    const r = epochRecipient(wire, [idKey.publicKey], P2, { now });
    assert.equal(r.profile, P2);
    assert.throws(() => epochRecipient(wire, [idKey.publicKey], PROFILE_MLKEM1024, { now }), BadKey);
    const sender = SignerKey.generate();
    const env = seal(new TextEncoder().encode("fs"), r, AD, P2, { signer: sender });
    const reloaded = Identity.fromEpochSeed(identity.seed(), wire, idKey.publicKey);
    assert.equal(reloaded.profile, P2);
    const o = openEnvelope(env, reloaded, AD, { trustedSigners: [sender.publicKey], requireSigner: true });
    assert.equal(o.result.signer, "verified");
    assert.equal(hx(o.result.recipientKid), hx(idKey.keyId()));
    const archive = Identity.generate(P2);
    const arch = rewrap(env, reloaded, archive.publicKey);
    const ao = openEnvelope(arch, archive, AD, { trustedSigners: [sender.publicKey], recipientKid: reloaded.recipientKid });
    assert.equal(ao.result.signer, "verified");
    assert.throws(() => Identity.fromEpochSeed(Identity.generate(P2).seed(), wire, idKey.publicKey), BadKey);
});

// ---------------------------------------------------------------------------
// 4b. TSEAL-00102: fixes from an internal AI adversarial review (not the
//     external review of V2.11/V2.12)
// ---------------------------------------------------------------------------

/** Builds a profile 0x01 envelope by hand from the internal primitives, with
 * a valid header MAC, so a test can shape stanzas and the payload plaintext
 * P directly. `corrupt` lists stanza indices whose HPKE_CT gets one byte
 * flipped (tag kept, so the stanza still tag-matches). */
function handEnvelope(o: { pks: Uint8Array[]; corrupt?: number[]; flags?: number; ad?: Uint8Array; P: Uint8Array }): Uint8Array {
    const ad = o.ad ?? AD;
    const flags = o.flags ?? 0;
    const fileKey = new Uint8Array(randomBytes(32));
    const fixed = core.concat(core.beBytes(0, 6), Uint8Array.of(0x06, 0x01), core.beBytes(flags, 2),
        core.beBytes(ad.length, 4), core.beBytes(o.pks.length, 2));
    const stanzas = o.pks.map((pk, i) => {
        const out = core.hpkeSealBase(pk, core.concat(core.WRAP_INFO, fixed), fileKey);
        const tag = flags & v2.FLAG_ANONYMOUS ? new Uint8Array(4) : core.stanzaTag(pk, out.subarray(0, 1568));
        if (o.corrupt?.includes(i)) out[1568 + 3] ^= 0x01;
        return core.concat(tag, out);
    });
    const mac = core.headerMac(fileKey, fixed, stanzas, ad);
    const salt = new Uint8Array(randomBytes(24));
    const keys = core.cobblestoneKeys(fileKey, salt, core.payloadContext(fixed.subarray(0, PREFIX_LEN), ad));
    const w = new ChunkWriter(keys.key, keys.baseNonce);
    const body: Uint8Array[] = [];
    w.write(o.P, body);
    w.finish(body);
    return core.concat(fixed, ...stanzas, mac, ad, salt, keys.commitment, ...body);
}

test("TSEAL-00102 tagged-mode bound: at most MAX_TAGGED_CANDIDATES stanzas per identity", async () => {
    assert.equal(v2.MAX_TAGGED_CANDIDATES, 4);
    const a = Identity.generate(), b = Identity.generate();
    const pk = a.publicKey.toBytes();
    const m = new TextEncoder().encode("bounded");
    // Real stanza fourth: opens. Real stanza fifth: never attempted -> DecryptionError.
    const fourth = handEnvelope({ pks: [pk, pk, pk, pk], corrupt: [0, 1, 2], P: m });
    assert.equal(hx(openEnvelope(fourth, a, AD).message), hx(m));
    const fifth = handEnvelope({ pks: [pk, pk, pk, pk, pk], corrupt: [0, 1, 2, 3], P: m });
    assert.throws(() => openEnvelope(fifth, a, AD), DecryptionError);
    await assert.rejects(openStream(Readable.from([fifth]), () => {}, a, AD), DecryptionError);
    assert.throws(() => rewrap(fifth, a, b.publicKey), DecryptionError);       // every opener path
    // The bound is per identity: B's matching stanzas do not use A's budget.
    const pkB = b.publicKey.toBytes();
    const mixed = handEnvelope({ pks: [pkB, pkB, pkB, pkB, pk], corrupt: [0, 1, 2, 3], P: m });
    assert.equal(hx(openEnvelope(mixed, [b, a], AD).message), hx(m));
    // Round 2 parity: the cap counts per position in the identity list, not
    // per object. With [a, a] the candidates are s0/a#0, s0/a#1, s1/a#0,
    // s1/a#1, s2/a#0, ...: counted per object (the old Map) the budget of 4
    // would be spent after stanza 1 and the real stanza 2 never tried.
    const third = handEnvelope({ pks: [pk, pk, pk], corrupt: [0, 1], P: m });
    assert.equal(hx(openEnvelope(third, [a, a], AD).message), hx(m));
    // ...and per entry the cap is still 4: a fifth matching stanza is never tried.
    assert.throws(() => openEnvelope(fifth, [a, a], AD), DecryptionError);
    // Anonymous envelopes are not tag-bounded (their own bound applies).
    const anon = handEnvelope({ pks: [pk, pk, pk, pk, pk], corrupt: [0, 1, 2, 3], flags: v2.FLAG_ANONYMOUS, P: m });
    assert.equal(hx(openEnvelope(anon, a, AD).message), hx(m));
});

test("TSEAL-00102 maxAnonymousStanzas: undefined = 1 024, n refuses NRECIP > n, 0 refuses all", () => {
    const a = Identity.generate(), b = Identity.generate();
    const m = new TextEncoder().encode("anon");
    const anon = seal(m, [a.publicKey, b.publicKey], AD, PROFILE_MLKEM1024, { anonymous: true });
    const tagged = seal(m, [a.publicKey, b.publicKey], AD);
    assert.equal(hx(openEnvelope(anon, a, AD).message), hx(m));
    assert.equal(hx(openEnvelope(anon, a, AD, { maxAnonymousStanzas: 2 }).message), hx(m));
    assert.throws(() => openEnvelope(anon, a, AD, { maxAnonymousStanzas: 1 }), InvalidFormat);
    assert.throws(() => openEnvelope(anon, a, AD, { maxAnonymousStanzas: 0 }), InvalidFormat);
    assert.throws(() => rewrap(anon, a, b.publicKey, { maxAnonymousStanzas: 0 }), InvalidFormat);
    assert.equal(hx(openEnvelope(tagged, a, AD, { maxAnonymousStanzas: 0 }).message), hx(m)); // tagged: unaffected
    // Round 2 parity: negative is InvalidFormat (every port); non-integer stays TypeError.
    for (const neg of [-1, -1024]) {
        assert.throws(() => openEnvelope(anon, a, AD, { maxAnonymousStanzas: neg }), InvalidFormat);
        assert.throws(() => rewrap(anon, a, b.publicKey, { maxAnonymousStanzas: neg }), InvalidFormat);
    }
    for (const bad of [1.5, Number.NaN, "2" as unknown as number]) {
        assert.throws(() => openEnvelope(anon, a, AD, { maxAnonymousStanzas: bad }), TypeError);
    }
});

test("TSEAL-00102 recipient binding only for a verified trailer", () => {
    const a = Identity.generate();
    const s = SignerKey.generate();
    const m = new TextEncoder().encode("forwarded");
    const other = Identity.generate().keyId();
    // Signed for someone else's kid only, then delivered to `a` (a forward).
    const env = seal(m, a.publicKey, AD, PROFILE_MLKEM1024, { signer: s, signerRecipientKids: [other] });
    const unk = openEnvelope(env, a, AD);                                // signer unknown: binding skipped
    assert.equal(unk.result.signer, "unverified");
    assert.equal(hx(unk.result.signerKid), hx(s.keyId()));
    assert.equal(hx(unk.message), hx(m));
    assert.throws(() => openEnvelope(env, a, AD, { requireSigner: true }), SignerError);
    assert.throws(() => openEnvelope(env, a, AD, { trustedSigners: [s.publicKey] }), SignerError); // verified: bound
});

test("TSEAL-00102 supplied recipientKid: 48 bytes, exactly one identity, not an epoch identity", () => {
    const a = Identity.generate(), b = Identity.generate();
    const env = seal(new TextEncoder().encode("k"), a.publicKey, AD);
    const kid = a.keyId();
    assert.throws(() => openEnvelope(env, [a, b], AD, { recipientKid: kid }), InvalidFormat);
    assert.throws(() => openEnvelope(env, [], AD, { recipientKid: kid }), InvalidFormat);
    assert.throws(() => openEnvelope(env, a, AD, { recipientKid: kid.subarray(0, 47) }), InvalidFormat);
    assert.equal(hx(openEnvelope(env, [a], AD, { recipientKid: kid }).result.recipientKid), hx(kid));
});

test("TSEAL-00102 epoch bundles: parsed EPOCH_PK not sealable, previous bundle, window at sealing", () => {
    const idKey = SignerKey.generate();
    const now = Math.floor(Date.now() / 1000);
    const e7 = issueEpochKey(idKey, PROFILE_MLKEM1024, { seq: 7, notBefore: now - 10 });
    const wire = e7.bundle.toBytes();
    const parsed = EpochBundle.fromBytes(wire);
    // B5: a parsed bundle hands out bytes only; its constructor is closed.
    assert.equal("epochPublicKey" in parsed, false);
    assert.ok(parsed.epochPublicKeyBytes() instanceof Uint8Array);
    assert.throws(() => seal(new Uint8Array(1), parsed.epochPublicKeyBytes() as unknown as RecipientPublicKey, AD),
        (e) => e instanceof TypeError || e instanceof BadKey);
    assert.throws(() => new (EpochBundle as any)(Symbol("x"), 1, 1, new Uint8Array(48), 0n, 1n, 0n, new Uint8Array(1568), new Uint8Array(0)), TypeError);
    const pinned = [idKey.publicKey];
    // Previous bundle (SEQ rules, per identity and profile).
    const e6 = issueEpochKey(idKey, PROFILE_MLKEM1024, { seq: 6, notBefore: now - 10 });
    const e7b = issueEpochKey(idKey, PROFILE_MLKEM1024, { seq: 7, notBefore: now - 10 });
    const e8 = issueEpochKey(idKey, PROFILE_MLKEM1024, { seq: 8, notBefore: now - 10 });
    const P = PROFILE_MLKEM1024;
    epochRecipient(wire, pinned, P, { previous: wire });                              // same bytes: OK
    epochRecipient(wire, pinned, P, { previous: e6.bundle });                         // higher SEQ: OK
    // Equal SEQ, different signed part (another epoch key): BadKey, with the (identity, profile) wording.
    assert.throws(() => epochRecipient(wire, pinned, P, { previous: e7b.bundle }),
        (e) => e instanceof BadKey && /same SEQ as the previous bundle for this \(identity, profile\) but different signed content/.test((e as Error).message));
    // Equal SEQ, same signed part, different BSIG (a hedged re-signature): accepted.
    const resigned = core.concat(e7.bundle.signedPart(), new Uint8Array(randomBytes(v2.MLDSA87_SIG_LEN)));
    epochRecipient(wire, pinned, P, { previous: resigned });
    assert.throws(() => epochRecipient(wire, pinned, P, { previous: e8.bundle.toBytes() }),
        (e) => e instanceof BadKey && /below the highest seen for this \(identity, profile\)/.test((e as Error).message)); // rollback
    assert.throws(() => epochRecipient(wire, pinned, P, { minSeq: 8 }),
        (e) => e instanceof BadKey && /below the highest seen for this \(identity, profile\)/.test((e as Error).message));
    const otherId = issueEpochKey(SignerKey.generate(), P, { seq: 1, notBefore: now - 10 });
    assert.throws(() => epochRecipient(wire, pinned, P, { previous: otherId.bundle }), InvalidFormat);
    assert.throws(() => epochRecipient(wire, pinned, P, { previous: wire.subarray(1) }), BadKey); // unparsable
    assert.throws(() => verifyEpochBundle(wire, pinned, P, { previous: e8.bundle }), BadKey);
    // B11: the window is checked again at sealing, from the recipient object.
    const r = epochRecipient(wire, pinned, P);
    const m = new TextEncoder().encode("w");
    assert.ok(seal(m, r, AD).length > 0);
    const realNow = Date.now;
    try {
        Date.now = () => realNow() + 9 * 86_400_000;                                   // past NOT_AFTER
        assert.throws(() => seal(m, r, AD), BadKey);
        const opener = Identity.generate();
        assert.throws(() => rewrap(seal(m, opener.publicKey, AD), opener, r), BadKey);
    } finally {
        Date.now = realNow;
    }
    // Round 2: a `now` given to epochRecipient() verifies the bundle only; it
    // is not stored, and sealing reads the real clock (here past NOT_AFTER).
    const old = issueEpochKey(idKey, P, { seq: 1, notBefore: 1_000 });
    const rFixed = epochRecipient(old.bundle, pinned, P, { now: 1_005 });
    assert.deepEqual(rFixed.epochWindow, { notBefore: 1_000n, notAfter: 1_000n + BigInt(v2.DEFAULT_EPOCH_MAX_LIFETIME) });
    assert.throws(() => seal(m, rFixed, AD), BadKey);
    const opener = Identity.generate();
    assert.throws(() => rewrap(seal(m, opener.publicKey, AD), opener, rFixed), BadKey);
    return (async () => {
        let wrote = 0;
        await assert.rejects(sealStream(Readable.from([m]), () => { wrote++; }, rFixed, AD), BadKey);
        assert.equal(wrote, 0, "bytes written before the window check");
        // Only the internal test seam (outside the package exports) moves the seal-time clock.
        core.setEpochNowForTesting(1_005);
        try {
            const env = seal(m, rFixed, AD);
            assert.equal(hx(openEnvelope(env, old.identity, AD).message), hx(m));
            core.setEpochNowForTesting(1_000 + v2.DEFAULT_EPOCH_MAX_LIFETIME);          // == NOT_AFTER
            assert.throws(() => seal(m, rFixed, AD), BadKey);
            assert.throws(() => seal(m, r, AD), BadKey);                                // seam overrides the real clock
        } finally {
            core.setEpochNowForTesting(null);
        }
        assert.ok(seal(m, r, AD).length > 0);
    })();
});

test("TSEAL-00102 fromEpochSeed re-parses the bundle and wipes its intermediate key", () => {
    const idKey = SignerKey.generate();
    const e = issueEpochKey(idKey, PROFILE_MLKEM1024, { seq: 1 });
    const captured: Identity[] = [];
    const orig = Identity.fromSeed;
    try {
        (Identity as any).fromSeed = (p: number, s: Uint8Array) => {
            const id = orig.call(Identity, p, s);
            captured.push(id);
            return id;
        };
        const id = Identity.fromEpochSeed(e.identity.seed(), e.bundle, idKey.publicKey);
        assert.equal(hx(id.recipientKid), hx(idKey.keyId()));
        assert.equal(id.isEpoch, true);
    } finally {
        (Identity as any).fromSeed = orig;
    }
    assert.equal(captured.length, 1);
    assert.ok(captured[0]!.seed().every((x) => x === 0), "throwaway identity not wiped");
});

test("TSEAL-00102 declared lengths: payload limit checked before anything is written", async () => {
    const a = Identity.generate();
    const s = SignerKey.generate();
    const LIMIT = v2.MAX_PAYLOAD_PLAINTEXT;
    assert.equal(LIMIT, (2 ** 38 - 1) * CHUNK_SIZE);
    const cases: SealOptions[] = [
        { length: LIMIT + 1 },                                   // L itself
        { length: LIMIT, signer: s },                            // L + trailer
        { length: LIMIT - 4_000_000_000, pad: true },            // padme(8 + L) beyond the limit
        { length: Number.MAX_SAFE_INTEGER },
    ];
    for (const opts of cases) {
        let wrote = 0;
        await assert.rejects(sealStream(Readable.from([]), () => { wrote++; }, a.publicKey, AD, PROFILE_MLKEM1024, opts),
            InvalidFormat, JSON.stringify({ ...opts, signer: undefined }));
        assert.equal(wrote, 0, "bytes written before the length check");
    }
    // At the limit (unpadded, unsigned) the header is accepted.
    let wrote = 0;
    await assert.rejects(sealStream(Readable.from([new Uint8Array(1)]), () => { wrote++; }, a.publicKey, AD,
        PROFILE_MLKEM1024, { length: LIMIT }), InvalidFormat);                    // source shorter than declared
    assert.ok(wrote > 0);
    // Opening: a hostile LEN = 2^64 - 1 in the padding prefix is DecryptionError, no overflow.
    const P = core.concat(core.beBytes(2n ** 64n - 1n, 8), new Uint8Array(8));
    const env = handEnvelope({ pks: [a.publicKey.toBytes()], flags: v2.FLAG_PADDED, P });
    assert.throws(() => openEnvelope(env, a, AD), DecryptionError);
    // padme stays exact (bigint) and refuses results beyond 2^53.
    assert.throws(() => padme(Number.MAX_SAFE_INTEGER), RangeError);
});

test("TSEAL-00102 streaming: nothing of the final chunk is released before end of input", async () => {
    const a = Identity.generate();
    const m = randomBytes(CHUNK_SIZE + 100);
    const env = seal(m, a.publicKey, AD);
    for (const extra of [Uint8Array.of(0), new Uint8Array(17), new Uint8Array(16_400)]) {
        const released: Uint8Array[] = [];
        await assert.rejects(openStream(Readable.from([env, extra]), (b) => { released.push(b); }, a, AD), DecryptionError);
        const n = cat(...released).length;
        assert.ok(n <= CHUNK_SIZE, `released ${n} bytes, including the final chunk`);
    }
});

// ---------------------------------------------------------------------------
// 4c. TSEAL-00103: v2 test-coverage gaps from the internal AI review
// ---------------------------------------------------------------------------

/** A source that yields `env` one byte at a time and counts what it handed out. */
function* countingSource(env: Uint8Array, counter: { n: number }): Generator<Uint8Array> {
    for (let i = 0; i < env.length; i++) {
        counter.n++;
        yield env.subarray(i, i + 1);
    }
}

test("TSEAL-00103 header MAC verified before any payload byte is read (counting source)", async () => {
    const a = Identity.generate(), b = Identity.generate();
    const ad = new TextEncoder().encode("record-0001 with some associated data");
    const m = randomBytes(2 * CHUNK_SIZE + 7);
    for (const anonymous of [false, true]) {
        const env = seal(m, [b.publicKey, a.publicKey], ad, PROFILE_MLKEM1024, { anonymous });
        const hdr = inspect(env).headerLength;
        assert.equal(hdr, 16 + 2 * 1620 + 64 + ad.length);
        const macAt = 16 + 2 * 1620;
        for (const p of [macAt, macAt + 31, macAt + 63]) {
            const bad = env.slice();
            bad[p]! ^= 0x04;
            const counter = { n: 0 };
            const released: Uint8Array[] = [];
            await assert.rejects(openStream(countingSource(bad, counter), (x) => { released.push(x); }, a, ad), DecryptionError);
            // FIXED || stanzas || HEADER_MAC || AD only: no salt, commitment or chunk byte.
            assert.equal(counter.n, hdr, `MAC flip at ${p} (anonymous=${anonymous}): read ${counter.n} bytes, header ${hdr}`);
            assert.equal(cat(...released).length, 0);
        }
        // Control: the untampered envelope opens through the same source.
        const out: Uint8Array[] = [];
        const res = await openStream(countingSource(env, { n: 0 }), (x) => { out.push(x); }, a, ad);
        assert.equal(res.messageLength, m.length);
        assert.equal(hx(cat(...out)), hx(m));
    }
});

test("TSEAL-00103 streaming: an empty piece is not end of input; a byte after it fails the open", async () => {
    // A ByteSource ends only when its iterator is done, so "end of input,
    // then one more byte" (the C read-callback case) cannot be expressed here;
    // the nearest case is an empty piece followed by one byte.
    const a = Identity.generate();
    for (const n of [0, 5, CHUNK_SIZE + 5]) {
        const m = randomBytes(n);
        const env = seal(m, a.publicKey, AD);
        const released: Uint8Array[] = [];
        await assert.rejects(openStream([env, new Uint8Array(0), Uint8Array.of(0)], (b) => { released.push(b); }, a, AD),
            DecryptionError, `n=${n}`);
        assert.equal(cat(...released).length, Math.floor(n / CHUNK_SIZE) * CHUNK_SIZE, `n=${n}: final chunk released`);
        const ok: Uint8Array[] = [];
        await openStream([env, new Uint8Array(0)], (b) => { ok.push(b); }, a, AD);
        assert.equal(hx(cat(...ok)), hx(m), `n=${n}: control`);
    }
});

test("TSEAL-00103 sealer freshness: HPKE enc, payload salt and file key differ between two seals", () => {
    const seed = new Uint8Array(randomBytes(64));
    const a = Identity.fromSeed(PROFILE_MLKEM1024, seed);
    const sk = ml_kem1024.keygen(seed).secretKey;
    const m = new TextEncoder().encode("same input twice");
    const opts: SealOptions = { tsMs: 1_764_892_800_000 };
    const envs = [0, 1].map(() => seal(m, a.publicKey, AD, PROFILE_MLKEM1024, opts));
    const parts = envs.map((env) => {
        const hdr = inspect(env).headerLength;
        const fixed = env.subarray(0, 16);
        const stanza = env.subarray(16, 16 + 1620);
        const enc = stanza.subarray(4, 4 + 1568);
        const fileKey = hpkeOpenBase(sk, enc, core.concat(core.WRAP_INFO, fixed), new Uint8Array(0), stanza.subarray(4 + 1568));
        assert.ok(fileKey !== null && fileKey.length === 32, "stanza opens with the recipient key");
        // The recovered file key is the one the header MAC was made with.
        assert.equal(hx(core.headerMac(fileKey!, fixed, [stanza], AD)), hx(env.subarray(16 + 1620, 16 + 1620 + 64)));
        return { fixed: hx(fixed), enc: hx(enc), salt: hx(env.subarray(hdr, hdr + 24)), fileKey: hx(fileKey), mac: hx(env.subarray(16 + 1620, 16 + 1620 + 64)) };
    });
    assert.equal(parts[0]!.fixed, parts[1]!.fixed, "same FIXED (same TS, profile, flags, AD, NRECIP)");
    assert.notEqual(parts[0]!.enc, parts[1]!.enc, "HPKE enc repeated");
    assert.notEqual(parts[0]!.salt, parts[1]!.salt, "payload salt repeated");
    assert.notEqual(parts[0]!.fileKey, parts[1]!.fileKey, "file key repeated");
    assert.notEqual(parts[0]!.mac, parts[1]!.mac, "header MAC repeated");
});

// ---------------------------------------------------------------------------
// Random access (SPEC-v2.md 11, TSEAL-00105)
// ---------------------------------------------------------------------------

/** A source over `env.current`, so a test can change it under an open reader. */
function mutableSource(env: { current: Uint8Array }, size: number): RandomAccessSource {
    return { size, readAt: (o, n) => env.current.slice(o, o + n) };
}

test("TSEAL-00105 random access: every flag set and size agrees with a full open; file source", async () => {
    const a = Identity.generate(), b = Identity.generate();
    const s = SignerKey.generate();
    const dir = mkdtempSync(join(tmpdir(), "ostrakon-seal-v2-ra-"));
    try {
        const sizes = [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE, 3 * CHUNK_SIZE + 77];
        for (const len of sizes) {
            const m = randomBytes(len);
            for (const opts of [{}, { pad: true }, { anonymous: true }, { signer: s }, { signer: s, pad: true, anonymous: true }] as SealOptions[]) {
                const what = `len ${len} ${JSON.stringify(Object.keys(opts))}`;
                const env = seal(m, [a.publicKey, b.publicKey], AD, PROFILE_MLKEM1024, opts);
                const full = openEnvelope(env, b, AD, { trustedSigners: [s.publicKey] });
                const path = join(dir, "env");
                writeFileSync(path, env);
                const fh = await fsp.open(path, "r");
                try {
                    for (const src of [env, await randomAccessFileSource(fh)]) {
                        const r = await openRandomAccess(src, [a, b], AD);
                        assert.equal(r.messageLength, len, what);
                        assert.equal(r.signed, opts.signer !== undefined, what);
                        assert.equal(r.flags, full.result.flags, what);
                        assert.equal(r.nrecip, 2);
                        assert.equal(r.tsMs, full.result.tsMs);
                        assert.equal(hx(r.ad), hx(AD));
                        assert.ok([hx(a.keyId()), hx(b.keyId())].includes(hx(r.recipientKid)), what);
                        assert.equal(hx(await r.readAt(0, len)), hx(full.message), what);
                        for (const off of [0, 1, CHUNK_SIZE - 2, CHUNK_SIZE, len - 1, len, len + 5]) {
                            if (off < 0) continue;
                            assert.equal(hx(await r.readAt(off, 7)), hx(m.subarray(off, off + 7)), `${what} @${off}`);
                        }
                        assert.equal((await r.readAt(2n ** 70n, 3)).length, 0);
                        r.close();
                        await assert.rejects(r.readAt(0, 1), InvalidFormat, "a closed reader refuses reads");
                    }
                } finally {
                    await fh.close();
                }
            }
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test("TSEAL-00105 random access: options, argument errors and the single-read bound", async () => {
    const a = Identity.generate();
    const s = SignerKey.generate();
    const m = randomBytes(2 * CHUNK_SIZE + 9);
    const env = seal(m, a.publicKey, AD, PROFILE_MLKEM1024, { signer: s });
    // No signer options: a caller must not believe they were honoured (SPEC-v2.md 11).
    for (const bad of [{ trustedSigners: [s.publicKey] }, { requireSigner: true }, { recipientKid: a.keyId() }, { other: 1 }]) {
        await assert.rejects(openRandomAccess(env, a, AD, bad as any), TypeError, JSON.stringify(Object.keys(bad)));
    }
    await assert.rejects(openRandomAccess(42 as any, a, AD), TypeError);
    await assert.rejects(openRandomAccess({ size: -1, readAt: () => new Uint8Array(0) }, a, AD), TypeError);
    // Structure, then key, then authentication, as a full open.
    await assert.rejects(openRandomAccess(env.subarray(0, 10), a, AD), InvalidFormat);
    await assert.rejects(openRandomAccess(env.subarray(0, 100), a, AD), InvalidFormat);
    await assert.rejects(openRandomAccess(env, Identity.generate(), AD), NoMatchingRecipient);
    await assert.rejects(openRandomAccess(env, a, new TextEncoder().encode("other")), DecryptionError);
    const r = await openRandomAccess(env, a, AD);
    assert.equal(MAX_RANDOM_ACCESS_READ, 1 << 24);
    await assert.rejects(r.readAt(0, MAX_RANDOM_ACCESS_READ + 1), InvalidFormat);
    await assert.rejects(r.readAt(-1, 1), InvalidFormat);
    await assert.rejects(r.readAt(-1n, 1), InvalidFormat);
    await assert.rejects(r.readAt(0, -1), InvalidFormat);
    await assert.rejects(r.readAt(0.5, 1), TypeError);
    await assert.rejects(r.readAt(0, 1.5), TypeError);
    // None of those spent the reader; a read at the cap is allowed (clamped).
    assert.equal(hx(await r.readAt(0, MAX_RANDOM_ACCESS_READ)), hx(m));
    // DecryptionError never names the check.
    await assert.rejects(openRandomAccess(env, a, new TextEncoder().encode("other")),
        (e: Error) => e instanceof DecryptionError && e.message === "envelope failed authentication");
});

test("TSEAL-00105 random access: maxAnonymousStanzas as the full open (undefined = 1 024, 0 refuses)", async () => {
    const a = Identity.generate(), b = Identity.generate();
    const m = randomBytes(100);
    const anon = seal(m, [a.publicKey, b.publicKey], AD, PROFILE_MLKEM1024, { anonymous: true });
    assert.equal(hx(await (await openRandomAccess(anon, b, AD)).readAt(0, 100)), hx(m));
    assert.equal(hx(await (await openRandomAccess(anon, b, AD, { maxAnonymousStanzas: 2 })).readAt(0, 100)), hx(m));
    await assert.rejects(openRandomAccess(anon, b, AD, { maxAnonymousStanzas: 1 }), InvalidFormat);
    await assert.rejects(openRandomAccess(anon, b, AD, { maxAnonymousStanzas: 0 }), InvalidFormat);
    await assert.rejects(openRandomAccess(anon, b, AD, { maxAnonymousStanzas: -1 }), InvalidFormat);
    await assert.rejects(openRandomAccess(anon, b, AD, { maxAnonymousStanzas: 1.5 }), TypeError);
    // 0 refuses anonymous envelopes only; a tagged one still opens.
    const tagged = seal(m, a.publicKey, AD);
    assert.equal(hx(await (await openRandomAccess(tagged, a, AD, { maxAnonymousStanzas: 0 })).readAt(0, 100)), hx(m));
});

test("TSEAL-00105 random access: tagged-mode bound, tamper, reorder and a shrinking source", async () => {
    const a = Identity.generate();
    const pk = a.publicKey.toBytes();
    const m = randomBytes(3 * CHUNK_SIZE + 5);
    // At most MAX_TAGGED_CANDIDATES stanzas per identity, as every opener.
    const fourth = await openRandomAccess(handEnvelope({ pks: [pk, pk, pk, pk], corrupt: [0, 1, 2], P: m }), a, AD);
    assert.equal(hx(await fourth.readAt(0, 3)), hx(m.subarray(0, 3)));
    await assert.rejects(openRandomAccess(handEnvelope({ pks: [pk, pk, pk, pk, pk], corrupt: [0, 1, 2, 3], P: m }), a, AD), DecryptionError);

    const env = seal(m, a.publicKey, AD);
    const hl = inspect(env).headerLength;
    const chunk = (i: number) => hl + 56 + i * (CHUNK_SIZE + 16);
    // A flip in chunk 1: open and reads of chunks 0 and 3 succeed; a read
    // touching chunk 1 fails, releases nothing and spends the reader.
    const mid = env.slice();
    mid[chunk(1) + 100]! ^= 1;
    const r = await openRandomAccess(mid, a, AD);
    assert.equal(hx(await r.readAt(0, 10)), hx(m.subarray(0, 10)));
    assert.equal(hx(await r.readAt(3 * CHUNK_SIZE, 5)), hx(m.subarray(3 * CHUNK_SIZE)));
    await assert.rejects(r.readAt(CHUNK_SIZE - 2, 4), DecryptionError);
    await assert.rejects(r.readAt(0, 1), DecryptionError);
    // Chunks 0 and 1 swapped: the nonce binds each chunk to its index.
    const swapped = cat(env.subarray(0, chunk(0)), env.subarray(chunk(1), chunk(2)), env.subarray(chunk(0), chunk(1)), env.subarray(chunk(2)));
    const rs = await openRandomAccess(swapped, a, AD);
    assert.equal(hx(await rs.readAt(2 * CHUNK_SIZE, 4)), hx(m.subarray(2 * CHUNK_SIZE, 2 * CHUNK_SIZE + 4)));
    await assert.rejects(rs.readAt(0, 4), DecryptionError);
    // Truncation and extension fail at open, before any byte.
    await assert.rejects(openRandomAccess(env.subarray(0, env.length - 1), a, AD), DecryptionError);
    await assert.rejects(openRandomAccess(env.subarray(0, chunk(3)), a, AD), DecryptionError);
    await assert.rejects(openRandomAccess(cat(env, Uint8Array.of(0)), a, AD), DecryptionError);
    // A source that becomes shorter after the open: DecryptionError, and the reader is spent.
    const cur = { current: env };
    const rr = await openRandomAccess(mutableSource(cur, env.length), a, AD);
    assert.equal(hx(await rr.readAt(5, 5)), hx(m.subarray(5, 10)));
    cur.current = env.subarray(0, chunk(2));
    await assert.rejects(rr.readAt(2 * CHUNK_SIZE, 4), DecryptionError);
    cur.current = env;
    await assert.rejects(rr.readAt(0, 4), DecryptionError);
    // A source whose own read fails: that error propagates unchanged.
    let calls = 0;
    const flaky: RandomAccessSource = {
        size: env.length,
        readAt: (o, n) => {
            if (++calls > 4) throw new Error("io failure");
            return env.slice(o, o + n);
        },
    };
    const rf = await openRandomAccess(flaky, a, AD);
    await assert.rejects(rf.readAt(0, 1), /io failure/);
});

test("TSEAL-00105 random access: padding checked only in chunks it reads", async () => {
    const a = Identity.generate();
    // LEN = 196 592: 8 + LEN = 196 600, padme = 196 608 = 12 chunks exactly,
    // so the 8 padding bytes sit at the end of chunk 11 and the final chunk
    // 12 is empty. A non-zero padding byte there is caught only by a read
    // that touches chunk 11, and always by a full open.
    const LEN = 196_592;
    assert.equal(padme(8 + LEN), 12 * CHUNK_SIZE);
    const msg = randomBytes(LEN);
    const P = new Uint8Array(12 * CHUNK_SIZE);
    P.set(core.beBytes(LEN, 8), 0);
    P.set(msg, 8);
    const pk = a.publicKey.toBytes();
    const ok = await openRandomAccess(handEnvelope({ pks: [pk], flags: v2.FLAG_PADDED, P }), a, AD);
    assert.equal(ok.messageLength, LEN);
    assert.equal(hx(await ok.readAt(LEN - 4, 10)), hx(msg.subarray(LEN - 4)));
    P[8 + LEN + 3] = 1;
    const bad = handEnvelope({ pks: [pk], flags: v2.FLAG_PADDED, P });
    assert.throws(() => openEnvelope(bad, a, AD), DecryptionError);
    const r = await openRandomAccess(bad, a, AD);
    assert.equal(hx(await r.readAt(0, 16)), hx(msg.subarray(0, 16)));
    await assert.rejects(r.readAt(LEN - 1, 1), DecryptionError);
    // A length prefix that breaks the Padmé rule fails at open.
    P[8 + LEN + 3] = 0;
    P.set(core.beBytes(100, 8), 0);                       // padme(108) = 112, not 196 608
    await assert.rejects(openRandomAccess(handEnvelope({ pks: [pk], flags: v2.FLAG_PADDED, P }), a, AD), DecryptionError);
});

test("TSEAL-00105 random access: close() during a pending source read refuses the read, never returns data", async () => {
    const a = Identity.generate();
    const m = new Uint8Array(3 * CHUNK_SIZE + 5).fill(0x41);
    const env = seal(m, a.publicKey, AD);
    const hl = inspect(env).headerLength;
    const chunk = (i: number) => hl + 56 + i * (CHUNK_SIZE + 16);
    // Chunk 1 replaced by one sealed under the all-zero key and nonce 0 XOR 1:
    // a read that went on with a wiped key would accept it.
    const evil = gcm(new Uint8Array(32), core.chunkNonce(new Uint8Array(12), 1)).encrypt(new Uint8Array(CHUNK_SIZE).fill(0x45));
    const forged = env.slice();
    forged.set(evil, chunk(1));
    assert.throws(() => openEnvelope(forged, a, AD), DecryptionError);
    for (const [name, data, off] of [
        ["forged chunk", forged, CHUNK_SIZE], ["honest envelope", env, CHUNK_SIZE],
        ["second chunk of a two-chunk read", env, CHUNK_SIZE - 4],
    ] as [string, Uint8Array, number][]) {
        let hook: (() => void) | null = null;
        let reads = 0;
        const src: RandomAccessSource = {
            size: data.length,
            readAt: async (o, n) => {
                await new Promise((res) => setImmediate(res));
                // Close on the source call that serves the last chunk this read touches.
                if (hook !== null && ++reads === (off === CHUNK_SIZE ? 1 : 2)) {
                    const h = hook;
                    hook = null;
                    h();
                }
                return data.slice(o, o + n);
            },
        };
        const r = await openRandomAccess(src, a, AD);
        hook = () => r.close();
        const p = r.readAt(off, 8);
        await assert.rejects(p, InvalidFormat, `${name}: a read pending at close() must be refused, not answered`);
        await assert.rejects(r.readAt(0, 1), InvalidFormat, `${name}: a read after close`);
    }
    // close() with no read pending, and twice: later reads are refused.
    const r2 = await openRandomAccess(env, a, AD);
    r2.close();
    r2.close();
    await assert.rejects(r2.readAt(0, 1), InvalidFormat);
});

test("TSEAL-00105 random access: concurrent reads are serialised and all verified", async () => {
    const a = Identity.generate();
    const m = randomBytes(5 * CHUNK_SIZE + 123);
    const r = await openRandomAccess(seal(m, a.publicKey, AD), a, AD);
    const offs = Array.from({ length: 40 }, (_, i) => (i * 7919) % m.length);
    const got = await Promise.all(offs.map((o) => r.readAt(o, 3000)));
    offs.forEach((o, i) => assert.equal(hx(got[i]!), hx(m.subarray(o, o + 3000))));
});

test("TSEAL-00102 ChunkOpener and cobblestoneKeys wipe key material on every path", () => {
    const key = new Uint8Array(randomBytes(32)), ctx = new Uint8Array(8);
    const salt = new Uint8Array(randomBytes(24));
    const k = core.cobblestoneKeys(key, salt, ctx);
    // Detached copies (the OKM they came from is wiped).
    assert.notEqual(k.key.buffer, k.commitment.buffer);
    assert.notEqual(k.key.buffer, k.baseNonce.buffer);
    const w = new ChunkWriter(core.copyBytes(k.key), k.baseNonce);
    const sealed: Uint8Array[] = [];
    w.write(randomBytes(CHUNK_SIZE + 5), sealed);
    w.finish(sealed);
    const good = core.concat(salt, k.commitment, ...sealed);
    const zero = (o: ChunkOpener): boolean => {
        const ks = (o as any).keys as core.CobblestoneKeys | null;
        return (ks === null || (ks.key.every((x) => x === 0) && ks.baseNonce.every((x) => x === 0)))
            && ((o as any).inputKey as Uint8Array).every((x) => x === 0);
    };
    const variants: [string, Uint8Array, boolean][] = [
        ["success", good, true],
        ["bad commitment", (() => { const b = good.slice(); b[30] ^= 1; return b; })(), false],
        ["bad chunk tag", (() => { const b = good.slice(); b[100] ^= 1; return b; })(), false],
        ["bad final chunk", (() => { const b = good.slice(); b[b.length - 1] ^= 1; return b; })(), false],
        ["truncated", good.subarray(0, 40), false],
    ];
    for (const [what, data, ok] of variants) {
        const o = new ChunkOpener(key, ctx, () => {});
        let err: unknown;
        try {
            o.push(data);
            o.end();
        } catch (e) {
            err = e;
        }
        assert.equal(err === undefined, ok, what);
        assert.ok(zero(o), `${what}: key material left`);
    }
    // A throwing sink wipes too, and abort() spends the opener.
    const o = new ChunkOpener(key, ctx, () => { throw new Error("sink"); });
    assert.throws(() => o.push(good), /sink/);
    assert.ok(zero(o));
    assert.throws(() => o.end(), DecryptionError);
});

// ---------------------------------------------------------------------------
// 5. Live interop with the Python reference
// ---------------------------------------------------------------------------

const HELPER = resolve("../go/v2/testdata/py_interop.py");

function pythonOrSkip(t: { skip: (m: string) => void }): string | null {
    const py = process.env.OSTRAKON_PYTHON || "python3";
    const probe = spawnSync(py, ["-I", "-B", "-c",
        "import sys; assert sys.version_info >= (3, 11); "
        + "from cryptography.hazmat.primitives import hpke; "
        + "from cryptography.hazmat.primitives.asymmetric import mldsa; hpke.KEM.MLKEM1024"], { encoding: "utf8" });
    if (probe.status === 0) return py;
    const msg = `Python with cryptography >= 51 not available (${py}): ${(probe.stderr || "").trim().split("\n").pop()}`;
    if (process.env.OSTRAKON_SEAL_V2_INTEROP === "require") assert.fail(msg);
    t.skip(`${msg}; set OSTRAKON_PYTHON, or OSTRAKON_SEAL_V2_INTEROP=require to fail instead`);
    return null;
}

// Ranges read through random access in the interop test: inside, across a
// chunk boundary, at and past the end.
const RA_READS: [number, number][] = [[0, 5], [CHUNK_SIZE - 3, 10], [2 * CHUNK_SIZE + 700, 200], [3 * CHUNK_SIZE + 770, 50], [1 << 20, 4]];

test("interop with the Python reference (both directions, both profiles)", async (t) => {
    const py = pythonOrSkip(t);
    if (py === null) return;
    const child = spawn(py, ["-I", "-B", HELPER], {
        env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" }, stdio: ["pipe", "pipe", "inherit"],
    });
    const lines = createInterface({ input: child.stdout! })[Symbol.asyncIterator]();
    const call = async (req: Rec): Promise<Rec> => {
        child.stdin!.write(JSON.stringify(req) + "\n");
        const { value, done } = await lines.next();
        assert.ok(!done, "python helper exited");
        return JSON.parse(value as string);
    };
    const must = async (req: Rec): Promise<Rec> => {
        const r = await call(req);
        assert.equal(r.error, undefined, `python ${req.op}: ${r.error}: ${r.detail}`);
        return r;
    };
    try {
        const signer = SignerKey.generate();
        let r = await must({ op: "signer", seed: hx(signer.seed()) });
        assert.equal(r.pk, hx(signer.publicKey.toBytes()), "ML-DSA-87 key from seed differs");
        assert.equal(r.kid, hx(signer.keyId()));

        // Both profiles (profile 0x02 since TSEAL-00115): seeds, kids, seal and
        // open both ways, random access and rewrap.
        for (const profile of [PROFILE_MLKEM1024, PROFILE_MLKEM1024_P384]) {
            const tsId = Identity.generate(profile);
            const g = await must({ op: "gen", profile });
            const pyPK = RecipientPublicKey.fromBytes(profile, unhex(g.pk));
            r = await must({ op: "kid", profile, pk: hx(tsId.publicKey.toBytes()) });
            assert.equal(r.kid, hx(tsId.keyId()));
            r = await must({ op: "import", profile, seed: hx(tsId.seed()) });
            assert.equal(r.pk, hx(tsId.publicKey.toBytes()), `profile 0x0${profile} seed expands differently`);
            assert.equal(hx(Identity.fromSeed(profile, unhex(g.seed)).publicKey.toBytes()), g.pk);

            const flagsets = [
                { name: "plain" }, { name: "padded", pad: true }, { name: "anonymous", anonymous: true },
                { name: "signed", signed: true }, { name: "all", pad: true, anonymous: true, signed: true },
            ];
            const msgs = [new Uint8Array(0), new TextEncoder().encode("hello"), randomBytes(CHUNK_SIZE), randomBytes(3 * CHUNK_SIZE + 777)];
            for (const fs of flagsets) {
                for (const [i, m] of msgs.entries()) {
                    const what = `profile 0x0${profile} ${fs.name} msg ${i}`;
                    // Python seals to TypeScript (and itself); TypeScript opens.
                    r = await must({ op: "seal", profile, recipients: [hx(tsId.publicKey.toBytes()), g.pk], ad: hx(AD),
                        msg: hx(m), pad: fs.pad === true, anonymous: fs.anonymous === true, signer_seed: fs.signed ? hx(signer.seed()) : "" });
                    const env = unhex(r.env);
                    const o = openEnvelope(env, tsId, AD, { trustedSigners: [signer.publicKey] });
                    assert.equal(hx(o.message), hx(m), `py->ts ${what}`);
                    assert.equal(o.result.signer, fs.signed ? "verified" : "unsigned", `py->ts ${what}`);
                    assert.equal(o.result.nrecip, 2);
                    const ins = inspect(env, [tsId.publicKey]);
                    assert.equal(ins.padded, fs.pad === true);
                    assert.equal(ins.anonymous, fs.anonymous === true);
                    const flipped = env.slice();
                    flipped[flipped.length - 1] ^= 1;
                    assert.throws(() => openEnvelope(flipped, tsId, AD), DecryptionError, `py->ts ${what} tampered`);
                    // Random access over Python's envelope (TSEAL-00105).
                    const ra = await openRandomAccess(env, tsId, AD);
                    assert.equal(ra.messageLength, m.length, `py->ts ${what} random access`);
                    assert.equal(ra.signed, fs.signed === true);
                    for (const [off, len] of RA_READS) {
                        assert.equal(hx(await ra.readAt(off, len)), hx(m.subarray(off, off + len)), `py->ts ${what} readAt ${off}+${len}`);
                    }
                    await assert.rejects(openRandomAccess(flipped, tsId, AD), DecryptionError, `py->ts ${what} tampered random access`);

                    // TypeScript seals to Python (and itself); Python opens.
                    const tenv = seal(m, [pyPK, tsId.publicKey], AD, profile,
                        { pad: fs.pad, anonymous: fs.anonymous, signer: fs.signed ? signer : undefined });
                    r = await must({ op: "open", env: hx(tenv), handles: [g.handle], ad: hx(AD), trusted: [hx(signer.publicKey.toBytes())] });
                    assert.equal(r.ok, true, `ts->py ${what}`);
                    assert.equal(r.msg, hx(m), `ts->py ${what}`);
                    assert.equal(r.signer, fs.signed ? "verified" : "unsigned", `ts->py ${what}`);
                    assert.equal(r.recipient_kid, hx(pyPK.keyId()));
                    const tflip = tenv.slice();
                    tflip[tflip.length - 1] ^= 1;
                    r = await call({ op: "open", env: hx(tflip), handles: [g.handle], ad: hx(AD) });
                    assert.equal(r.error, "DecryptionError", `ts->py ${what} tampered`);
                    r = await call({ op: "open", env: hx(tenv), handles: [g.handle], ad: hx(new TextEncoder().encode("other")) });
                    assert.equal(r.error, "DecryptionError", `ts->py ${what} wrong AD`);
                    // Python random access over TypeScript's envelope (TSEAL-00105).
                    r = await must({ op: "range", env: hx(tenv), handles: [g.handle], ad: hx(AD), reads: RA_READS });
                    assert.equal(r.message_length, m.length, `ts->py ${what} random access`);
                    assert.equal(r.signed, fs.signed === true);
                    assert.deepEqual(r.reads, RA_READS.map(([off, len]) => hx(m.subarray(off, off + len))), `ts->py ${what} reads`);
                }
            }

            // Rewrap across implementations; payload bytes unchanged.
            const m = randomBytes(2 * CHUNK_SIZE + 3);
            r = await must({ op: "seal", profile, recipients: [hx(tsId.publicKey.toBytes())], ad: hx(AD), msg: hx(m),
                pad: false, anonymous: false, signer_seed: "" });
            const penv = unhex(r.env);
            const re = rewrap(penv, tsId, pyPK);
            assert.equal(hx(penv.subarray(inspect(penv).headerLength)), hx(re.subarray(inspect(re).headerLength)));
            r = await must({ op: "open", env: hx(re), handles: [g.handle], ad: hx(AD) });
            assert.equal(r.msg, hx(m), "Python cannot open TypeScript's rewrap");
            const tenv = seal(m, pyPK, AD, profile);
            r = await must({ op: "rewrap", env: hx(tenv), handles: [g.handle], recipients: [hx(tsId.publicKey.toBytes())] });
            assert.equal(hx(openEnvelope(unhex(r.env), tsId, AD).message), hx(m), "TypeScript cannot open Python's rewrap");
            r = await must({ op: "inspect", env: hx(tenv) });
            assert.equal(r.header_length, inspect(tenv).headerLength);
        }
    } finally {
        child.stdin!.end();
        await new Promise((res) => child.once("exit", res));
    }
});
