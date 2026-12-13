# TMARK-00019 — OstrakonMark: `Mark.score` applies the L_cov limit before sorting (fix)

## Summary

Found by the TESS-00091 claim validation (claim C-MARK-009). SPEC v0.2 §5.3 and whitepaper
§5.3 (`latex/sec05_attribution.tex`) said that `Mark.score` raises `BAD_COUNT` for more than
`L_max = 2^14` distinct covered segments "before any work or allocation that depends on `L_cov`".
`false_match_probability`, `false_match_fraction` and `accusation_threshold` already did this in
every port, because they take `L_cov` as a scalar argument. `Mark.score` did not, in any of the four
ports (Python, Rust, Go, TypeScript). Each one built the full §5.1 observation set first, which
means deduplicating it, dropping conflicts and **sorting** it (O(L log L)), and checked the count
only after that. Rust's `BTreeMap` sorted on every insert. In Python, rejecting 2^14 + 1 readings
cost 11–18 % of a full score at the limit (TESS-00091 measured 11 %).

**Which "L" the rule is about.** `L_cov` in §5.3 is the size of the §5.1 set: distinct segments,
with conflicting readings dropped. It is not the number of raw readings. Repeated and conflicting
readings are legal (`test_repetition_does_not_add_evidence`, and the existing "duplicates straddling
the limit" tests), so a capture can hold more than 2^14 readings and still have `L_cov ≤ 2^14`.
Rejecting on the raw input length would therefore reject valid captures, and the spec does not
allow it. `L_cov` is known only after one pass over the input. That pass is needed anyway, because
it is where every reading is validated for `BAD_OBSERVATION`. So the decision is to **fix the code
and correct the wording**:

- **Code (all four ports).** The §5.1 pass (`_collect_observations` in Python,
  `collect_observations` in Rust, `collectObservations` in Go and TypeScript) validates every reading,
  keeps one hash-map entry per distinct segment and keeps `L_cov` as a running count (+1 for a new
  segment, −1 when a segment first conflicts). `Mark.score` checks the §5.3 limit right after this
  pass. Only then does it sort the set, group it by block, compute pattern blocks and compute binomial
  tails. Rust's collection moves from `BTreeMap` to `HashMap` (std SipHash with per-process random
  keys) so that the pass does not sort. The public `observation_set` / `ObservationSet` /
  `observationSet` is unchanged: same validation, same sorted output, built from the same two
  helpers.
- **Spec and whitepaper.** SPEC.md §5.3 and §10, `latex/sec05_attribution.tex` and the §10 error
  table in `latex/sec06_record_and_text.tex` now say what the code does. The bound functions raise
  `BAD_COUNT` before any work that depends on `L_cov`. `Mark.score` raises it immediately after the
  one validating pass of §5.1, before sorting, grouping, any pattern block or any tail. That pass uses
  memory proportional to the distinct segments read. An implementation MUST NOT reject on the raw
  number of readings.

After the fix, the rejection costs one linear pass. Python CPU time for 2^14 + 1 shuffled readings
with 3 candidates was 0.009–0.016 s, against 0.017–0.022 s before. A full score at the limit took
0.11–0.18 s on the same shared machine, a range that is mostly noise.

## Wire/API changes

None. No wire format, vector or error code changes. The same inputs give the same results and the
same error codes, in the same order: `BAD_OBSERVATION`, then `CODE_RANGE`, then `BAD_COUNT`. The only
observable difference is how much work happens before an over-limit `Mark.score` is refused. SPEC.md
and the whitepaper source change wording only, and the whitepaper PDF rebuild is pending
(`latex.yml`).

## Migration guidance

None for callers. Implementers of a new port must apply the `Mark.score` limit to the running count
of distinct covered segments, taken in the validating pass and before sorting. They must not apply it
to the raw number of readings.

## Security considerations

- **Before:** a scoring service fed more than 2^14 distinct segments sorted and grouped the whole
  capture (O(L log L) time) before rejecting it, contrary to SPEC §5.3: a cheap way to make the
  service spend work on input it must refuse.
- **After:** the limit is checked right after the one validating pass that §5.1 requires anyway;
  memory before rejection is still proportional to the distinct segments read, so a service should
  also cap the request size it accepts. No key, tag or constant-time comparison is touched.

## Test plan

Each port has a new test that fails on the old ordering and passes with the fix. The old ordering
was checked by reverting the implementation, or by re-inserting the sort before the check, and
running the test:

- Python `Scoring.test_l_cov_limit_before_l_dependent_work`. The test patches the module's `sorted`,
  `Mark.pattern_block` and `_tails` to raise. It feeds 2^14 + 1 readings through a generator and
  asserts `BAD_COUNT`, with each reading consumed exactly once. Before the fix it fails with
  "L_cov-dependent work before the §5.3 limit check".
- Rust `mark::tests::l_cov_limit_before_sorting`, an in-crate unit test. A `#[cfg(test)]`-only
  thread-local counts sorts. The test asserts that an over-limit `score` is `BadCount` with zero sorts,
  and that one sort happens at the limit.
- Go `TestLCovCapBeforeSorting`. The test wraps the unexported `sortObservations`, asserts zero calls
  on an over-limit `Score`, and asserts one call at the limit.
- TypeScript test "TMARK-00019: the L_cov limit is checked before the set is sorted or any pattern is
  computed". The test counts `Array.prototype.sort` and `Mark.prototype.patternBlock` calls during an
  over-limit `score` and expects zero.

Commands:

```bash
(cd ostrakon-mark/python && python3 -B -m unittest test_ostrakon_mark)
cargo test -p ostrakon-mark
(cd ostrakon-mark/go && go vet ./... && go test -race -count=1 ./...)
(cd ostrakon-mark/typescript && npm ci && npm test)
bash tools/check/all.sh --langs "python rust go typescript" unit harness
```

The existing limit tests still pass in every port: at the limit, over it, and with duplicates
straddling it, where 2^15 + 2 readings give `L_cov = 2^14`. So do the OstrakonMark conformance
vectors, which are unchanged.

## Rollback

Revert the commit. Nothing persisted or on the wire depends on it.
