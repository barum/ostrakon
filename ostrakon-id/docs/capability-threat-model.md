# OstrakonID as a key, OstrakonID as a credential: threat model and storage rule

**Date:** 2026-12-05 · **Status:** non-normative operator guidance; the storage rule it relies on is
normative in the whitepaper (`ostrakon-id/latex/sec03_part2_spec.tex`, § "Storage and ordered keys").
**Ticket:** TID-00037 (remediation task T8.9; closes the critic gaps "sortable claim fails in the
recommended column" and "bearer-capability positioning unreviewed", design proposal P11).

An OstrakonID can do one of two jobs in a system. They need opposite handling, so a deployment picks
one per identifier and never mixes them:

| Role | What the ID is | Where it may appear | Stored as |
|------|----------------|---------------------|-----------|
| **Key** (the default) | A public name for a record: sortable, unique, unguessable but not secret | Anywhere: logs, URLs shown to users who may see the record, foreign keys, associated data, metrics | The 41-byte binary value, indexed (storage rule below) |
| **Credential** (opt-in) | A bearer secret: whoever presents it gets access | Only in transit between the holder and the verifier, over TLS | Never stored. `SHA-256(id)` under a unique index; the row is keyed by something else |

The repository-wide statements that an OstrakonID "is a public identifier anyone can mint"
([docs/composition-patterns.md](../../docs/composition-patterns.md)) and "not a credential"
([SECURITY.md](../../SECURITY.md) post-quantum claims table) describe the **key** role. They stay
true: an ID in the key role is public. The credential role is an exception that a system opts into
for specific IDs; it is legitimate only under the rules in this document.

## 1. Assets and adversaries

- **Asset (key role):** the record's identity and its time order. Nothing is secret.
- **Asset (credential role):** the access the ID grants (a share link, an unlisted object, an API
  resource handle). The secret is the 256-bit random tail; the timestamp, variant and counter are
  public by construction and add no secrecy (whitepaper sec07).
- **Online guesser:** submits guesses to the verifier. With `q` guesses against `n` live credentials
  the success probability is about `q · n / 2^256`, so guessing is not the threat (whitepaper
  sec07 "Guessing"; quantum search does not apply to an online oracle).
- **Reader of stored or logged data:** anyone who can read a database dump, a backup, a replica, an
  analytics export, a log pipeline, an APM trace, a crash report or the associated data of an
  OstrakonSeal envelope (which travels in clear). This is the realistic threat to a credential.
- **Minter:** anyone with a CSPRNG can mint a well-formed OstrakonID with any timestamp. An
  OstrakonID proves neither origin nor time (whitepaper sec07 `sec:not-evidence`).

## 2. Rules for an ID used as a credential

1. **Never store it.** Store `SHA-256(id)` (32 bytes, over the 41-byte binary value) under a unique
   index and look the presented credential up by that digest. A 256-bit uniformly random input needs
   no salt and no slow hash: the digest reveals nothing useful and cannot be inverted by search. A
   database reader then learns digests, not credentials.
2. **Key the row with something else**, for example a native UUIDv7 primary key (`uuid` column,
   `uuidv7()` in PostgreSQL 18). Foreign keys, joins and secondary indexes reference that key, never
   the credential or its digest, so the credential does not spread through the schema.
3. **Never log it.** Not in access logs, query logs, traces, error messages or metrics labels.
   Redact it at the edge; log the row key or a short prefix of the digest instead.
4. **Never use it as associated data** (an OstrakonSeal AD, a JWT claim, a signed field) or in any
   other place that is stored or sent in clear. The OstrakonID-as-AD pattern
   ([ostrakon-seal/CLAUDE.md](../../ostrakon-seal/CLAUDE.md)) is for IDs in the key role only.
5. **Never use it as a sorted or paginated key.** Order by the row key. A sortable index over
   credentials (or over anything derived from them that preserves order) lets a reader enumerate them
   by time.
6. **Revoke by deleting the digest row**; rotate by minting a fresh ID. The credential carries no
   expiry: enforce lifetime with a column on the row (the embedded timestamp is producer-chosen and is
   not an expiry).
7. **Compare in constant time** if the verifier ever compares raw credentials (it should compare
   digests through an index lookup instead).
8. **Transport over TLS only**, and keep credentials out of URLs that are logged, cached or sent as
   `Referer` (put them in a header or a POST body, or strip them with `Referrer-Policy: no-referrer`).

An ID that breaks any of these rules is in the key role, whatever the system intended: treat it as
public and grant no access on possession alone.

## 3. Rules for an ID used as a key (storage rule)

The time order of OstrakonIDs is the byte order of their 41-byte binary values. Store and index the
binary value:

- **PostgreSQL:** `bytea` with `CHECK (octet_length(id) = 41)`. `BYTEA(41)` is not valid PostgreSQL
  (`bytea` takes no length modifier). `bytea` compares bytewise.
- **MySQL / MariaDB:** `BINARY(41)`.
- **SQLite:** `BLOB` with `CHECK (length(id) = 41)` (compared with `memcmp`).

Text forms:

- **Crockford Base32 (66 characters)** is an ordered key in **one case only**: every stored value is
  the canonical upper-case encoder output and the column compares bytes (PostgreSQL `COLLATE "C"`,
  a MySQL `_bin` collation, SQLite `COLLATE BINARY`). A locale or case-insensitive collation, or a
  column that also holds lower-case or confusable spellings (`I`, `L`, `O`), does not sort in
  generation order, and the last two let one ID occupy several rows. Canonicalize (decode, re-encode)
  before storing.
- **Base64URL (55 characters)** is **never** an ordered key: its alphabet is not monotonic in ASCII,
  so text order differs from byte order. `CHAR(55)` is a transport field, not a sort key.

[tools/scripts/check_id_ordering.py](../../tools/scripts/check_id_ordering.py)
(`validator:id-ordering`, part of the `verdict` merge gate) generates IDs with the Python reference,
stores them in SQLite and checks that `BLOB` and byte-collated upper-case Crockford keys return
generation order under `ORDER BY` and keyset pagination, and that its negative controls (Base64URL
text, mixed-case Crockford) do not.

## 4. Schemas

Key role (PostgreSQL):

```sql
CREATE TABLE event (
    id      bytea PRIMARY KEY CHECK (octet_length(id) = 41),  -- OstrakonID, binary
    payload jsonb NOT NULL
);
-- keyset pagination in generation order
SELECT id, payload FROM event WHERE id > $1 ORDER BY id LIMIT 100;
```

Credential role (PostgreSQL):

```sql
CREATE TABLE share_link (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),               -- row key, never the credential
    token_sha256  bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    object_id     uuid NOT NULL REFERENCES object (id),
    expires_at    timestamptz NOT NULL
);
-- verify a presented credential (decoded to its 41 bytes by the application):
SELECT object_id FROM share_link
 WHERE token_sha256 = sha256($1::bytea) AND expires_at > now();
```

## 5. What this does not cover

- **Unforgeability and time evidence.** No role makes an OstrakonID evidence of who made a record or
  when; use signatures and a witnessed append-only log (whitepaper sec07).
- **Credentials that must expire, be scoped or be attributable.** A random bearer token carries no
  claims. A system that needs them issues a signed token, or keeps the claims on the digest row.
- **Separating a locator from a token.** Splitting one value into a public sortable locator and a
  secret token (design proposal P11's second half) is remediation task T12.7, not this document.
