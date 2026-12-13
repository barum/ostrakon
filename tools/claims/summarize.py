#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Combine the per-language claim results into one verdict per claim (TESS-00091).

Reads tools/claims/claims.json and tools/claims/results/{rust,go,python,java,citations}.json,
writes tools/claims/results/summary.json and tools/claims/REPORT.md.

Combination rule for a code or math claim: any language "refuted" makes the claim refuted;
otherwise any "partial" makes it partial; otherwise it is confirmed if at least one language
confirmed it; a claim no language could test is "untestable". A citation or opinion claim takes
the citation leg's verdict. A claim is publishable as worded only when its combined verdict is
"confirmed"; partial, refuted and stale claims are publishable only in their rewritten form;
opinion, unverifiable and untestable claims stay out of the papers.

--check writes nothing and exits non-zero if a result file is missing a claim its language is
listed for, has a claim twice, or names an unknown claim, or if summary.json or REPORT.md is not
what this script would write (validator:claims, TESS-00091).
"""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANGS = ["rust", "go", "python", "java"]
ORDER = {"refuted": 0, "partial": 1, "confirmed": 2, "untestable-here": 3}
CITATION_VERDICTS = {"confirmed", "partial", "refuted", "stale", "unverifiable", "opinion"}


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def combine_code(verdicts):
    tested = [v for v in verdicts.values() if v != "untestable-here"]
    if not tested:
        return "untestable"
    return min(tested, key=lambda v: ORDER[v])


def publish_status(verdict, rewrite):
    if verdict == "confirmed":
        return "as worded"
    if verdict in ("partial", "refuted", "stale"):
        return "rewrite" if rewrite else "drop (no rewrite)"
    return "drop"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="validate coverage only; write nothing")
    args = ap.parse_args()

    claims = load(HERE / "claims.json")["claims"]
    by_id = {c["id"]: c for c in claims}
    review = load(HERE / "review.json")["claims"] if (HERE / "review.json").exists() else {}
    results, problems = {}, []
    for cid in review:
        if cid not in by_id:
            problems.append(f"review.json: unknown claim {cid}")
    for lang in LANGS:
        p = HERE / "results" / f"{lang}.json"
        if not p.exists():
            problems.append(f"{lang}: results/{lang}.json missing")
            continue
        seen = {}
        for r in load(p)["claims"]:
            if r["id"] in seen:
                problems.append(f"{lang}: {r['id']} listed twice")
            if r["id"] not in by_id:
                problems.append(f"{lang}: unknown claim {r['id']}")
            if r.get("verdict") not in ORDER:
                problems.append(f"{lang}: {r['id']} has unknown verdict {r.get('verdict')!r}")
            seen[r["id"]] = r
        for c in claims:
            if c["testable_by"] in ("code", "math") and lang in c["languages"] and c["id"] not in seen:
                problems.append(f"{lang}: {c['id']} not tested")
        results[lang] = seen
    cites = {r["id"]: r for r in load(HERE / "results" / "citations.json")["claims"]}
    for c in claims:
        if c["testable_by"] in ("citation", "none") and c["id"] not in cites:
            problems.append(f"citations: {c['id']} not checked")
    for cid, r in cites.items():
        if r.get("verdict") not in CITATION_VERDICTS:
            problems.append(f"citations: {cid} has unknown verdict {r.get('verdict')!r}")

    if problems:
        print("\n".join(problems), file=sys.stderr)
        if args.check:
            return 1
    out = []
    for c in claims:
        row = {"id": c["id"], "project": c["project"], "testable_by": c["testable_by"],
               "errata": c.get("errata"), "quote": c["quote"]}
        if c["testable_by"] in ("code", "math"):
            per = {lang: results[lang][c["id"]]["verdict"]
                   for lang in LANGS if lang in results and c["id"] in results[lang]}
            row["per_language"] = per
            row["verdict"] = combine_code(per)
            tested = {v for v in per.values() if v != "untestable-here"}
            row["languages_disagree"] = len(tested) > 1
            notes = [f"{lang}: {results[lang][c['id']]['notes']}" for lang in per
                     if per[lang] in ("refuted", "partial")]
            row["notes"] = notes
            # Only a written rewrite counts; a failure note is not a publishable sentence.
            row["rewrite"] = c.get("rewrite")
        else:
            r = cites.get(c["id"], {})
            row["verdict"] = r.get("verdict", "unchecked")
            row["source_url"] = r.get("source_url")
            row["notes"] = [r.get("notes", "")]
            row["rewrite"] = r.get("rewrite") or c.get("rewrite")
        rv = review.get(c["id"], {})
        if rv.get("rewrite"):
            row["rewrite"] = rv["rewrite"]
        if rv.get("covers_quote") is False and row["verdict"] == "confirmed":
            row["verdict"] = "partial"
            row["notes"] = row.get("notes", []) + [f"review: {rv.get('reason', 'tests cover only part of the quote')}"]
        row["publish"] = publish_status(row["verdict"], row["rewrite"])
        out.append(row)

    summary = json.dumps({"claims": out}, indent=2, ensure_ascii=False) + "\n"

    def count(key, rows):
        d = {}
        for r in rows:
            d[r[key]] = d.get(r[key], 0) + 1
        return d

    lines = ["# Claim validation report (TESS-00091)", "",
             "Generated by `python3 tools/claims/summarize.py` from `claims.json` and `results/*.json`. "
             "Do not edit by hand.", "",
             "Every claim of the chapters TESS-00045 removed (and the quantitative claims of the current "
             "papers) was tested in Rust, Go, Python and Java against the repository's own ports, or "
             "checked against its primary source. A claim may return to a whitepaper as worded only if "
             "it is **confirmed**; partial, refuted and stale claims only in their rewritten form, citing "
             "the check; the rest stay out. `review.json` caps at partial the claims whose tests cover only "
             "part of the quoted sentence.", "",
             "Results are committed snapshots: `validator:claims` checks that they are complete and that this "
             "report is current, not that a re-run gives the same verdicts. Re-run each leg's `--check` when a "
             "claim or a port changes. The performance figures were measured on a shared, heavily loaded host "
             "(CPU time, ratios with tolerances); re-measure on a quiet machine before quoting a performance "
             "number.", "",
             "## Totals", "",
             "| Verdict | Claims |", "|---|---|"]
    for k, v in sorted(count("verdict", out).items(), key=lambda kv: -kv[1]):
        lines.append(f"| {k} | {v} |")
    lines += ["", "| Publishable | Claims |", "|---|---|"]
    for k, v in sorted(count("publish", out).items(), key=lambda kv: -kv[1]):
        lines.append(f"| {k} | {v} |")
    dis = [r for r in out if r.get("languages_disagree")]
    lines += ["", f"Claims where the languages disagree: {len(dis)}"
              + (" (" + ", ".join(r["id"] for r in dis) + ")" if dis else "") + ".", ""]
    for proj in ["id", "hash", "seal", "mark", "umbrella"]:
        rows = [r for r in out if r["project"] == proj]
        if not rows:
            continue
        lines += [f"## {proj}", "", "| Claim | Verdict | Publish | Per language / source | Claim text |",
                  "|---|---|---|---|---|"]
        for r in rows:
            if "per_language" in r:
                detail = ", ".join(f"{k} {v}" for k, v in r["per_language"].items())
            else:
                detail = r.get("source_url") or ""
            quote = r["quote"].replace("|", "\\|").replace("\n", " ")
            if len(quote) > 160:
                quote = quote[:157] + "..."
            lines.append(f"| {r['id']} | {r['verdict']} | {r['publish']} | {detail} | {quote} |")
        lines.append("")
    report = "\n".join(lines) + "\n"
    if args.check:
        stale = [name for name, text in (("results/summary.json", summary), ("REPORT.md", report))
                 if not (HERE / name).exists() or (HERE / name).read_text(encoding="utf-8") != text]
        if stale:
            print("summarize: out of date, run python3 tools/claims/summarize.py: " + ", ".join(stale),
                  file=sys.stderr)
            return 1
        print(f"summarize: {len(claims)} claims, every listed language and citation covered, "
              "summary.json and REPORT.md current")
        return 0
    (HERE / "results" / "summary.json").write_text(summary, encoding="utf-8")
    (HERE / "REPORT.md").write_text(report, encoding="utf-8")
    print(f"summarize: wrote results/summary.json and REPORT.md ({len(out)} claims)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
