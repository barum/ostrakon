// SPDX-License-Identifier: Apache-2.0

//! TESS-00091 claim validation, Rust leg.
//!
//! Runs a check for every claim in tools/claims/claims.json whose `languages` lists "rust" and
//! writes tools/claims/results/rust.json. Each check tries to refute its claim; a claim is
//! `confirmed` only when the measurement supports it as worded.
//!
//! ```text
//! cargo run --release --manifest-path tools/claims/rust/Cargo.toml -- --out tools/claims/results/rust.json
//! cargo run --release --manifest-path tools/claims/rust/Cargo.toml -- --check
//! cargo run --release --manifest-path tools/claims/rust/Cargo.toml -- --only C-ID-001,C-MARK-013
//! ```

#![forbid(unsafe_code)]

mod c_hash;
mod c_id;
mod c_mark;
mod c_seal;
mod c_umb;
mod util;

use std::collections::BTreeMap;
use std::process::ExitCode;

use serde_json::Value;

use crate::util::{Outcome, hexd, hexe, load_json, repo_root};

type Check = fn() -> Outcome;

fn registry() -> BTreeMap<&'static str, Check> {
    let list: &[(&str, Check)] = &[
        ("C-ID-001", c_id::c_id_001),
        ("C-ID-002", c_id::c_id_002),
        ("C-ID-003", c_id::c_id_003),
        ("C-ID-004", c_id::c_id_004),
        ("C-ID-005", c_id::c_id_005),
        ("C-ID-006", c_id::c_id_006),
        ("C-ID-007", c_id::c_id_007),
        ("C-ID-008", c_id::c_id_008),
        ("C-ID-009", c_id::c_id_009),
        ("C-ID-010", c_id::c_id_010),
        ("C-ID-014", c_id::c_id_014),
        ("C-ID-019", c_id::c_id_019),
        ("C-ID-020", c_id::c_id_020),
        ("C-ID-033", c_id::c_id_033),
        ("C-ID-037", c_id::c_id_037),
        ("C-ID-042", c_id::c_id_042),
        ("C-ID-048", c_id::c_id_048),
        ("C-ID-049", c_id::c_id_049),
        ("C-ID-054", c_id::c_id_054),
        ("C-ID-057", c_id::c_id_057),
        ("C-HASH-001", c_hash::c_hash_001),
        ("C-HASH-002", c_hash::c_hash_002),
        ("C-HASH-003", c_hash::c_hash_003),
        ("C-HASH-004", c_hash::c_hash_004),
        ("C-HASH-005", c_hash::c_hash_005),
        ("C-HASH-006", c_hash::c_hash_006),
        ("C-HASH-013", c_hash::c_hash_013),
        ("C-HASH-014", c_hash::c_hash_014),
        ("C-HASH-017", c_hash::c_hash_017),
        ("C-HASH-018", c_hash::c_hash_018),
        ("C-HASH-019", c_hash::c_hash_019),
        ("C-HASH-020", c_hash::c_hash_020),
        ("C-SEAL-001", c_seal::c_seal_001),
        ("C-SEAL-002", c_seal::c_seal_002),
        ("C-SEAL-003", c_seal::c_seal_003),
        ("C-SEAL-004", c_seal::c_seal_004),
        ("C-SEAL-005", c_seal::c_seal_005),
        ("C-SEAL-006", c_seal::c_seal_006),
        ("C-SEAL-007", c_seal::c_seal_007),
        ("C-SEAL-009", c_seal::c_seal_009),
        ("C-SEAL-011", c_seal::c_seal_011),
        ("C-SEAL-012", c_seal::c_seal_012),
        ("C-SEAL-015", c_seal::c_seal_015),
        ("C-SEAL-016", c_seal::c_seal_016),
        ("C-SEAL-017", c_seal::c_seal_017),
        ("C-SEAL-018", c_seal::c_seal_018),
        ("C-SEAL-019", c_seal::c_seal_019),
        ("C-SEAL-020", c_seal::c_seal_020),
        ("C-SEAL-021", c_seal::c_seal_021),
        ("C-SEAL-022", c_seal::c_seal_022),
        ("C-SEAL-023", c_seal::c_seal_023),
        ("C-SEAL-024", c_seal::c_seal_024),
        ("C-SEAL-026", c_seal::c_seal_026),
        ("C-MARK-001", c_mark::c_mark_001),
        ("C-MARK-002", c_mark::c_mark_002),
        ("C-MARK-003", c_mark::c_mark_003),
        ("C-MARK-004", c_mark::c_mark_004),
        ("C-MARK-005", c_mark::c_mark_005),
        ("C-MARK-006", c_mark::c_mark_006),
        ("C-MARK-007", c_mark::c_mark_007),
        ("C-MARK-008", c_mark::c_mark_008),
        ("C-MARK-009", c_mark::c_mark_009),
        ("C-MARK-010", c_mark::c_mark_010),
        ("C-MARK-011", c_mark::c_mark_011),
        ("C-MARK-012", c_mark::c_mark_012),
        ("C-MARK-013", c_mark::c_mark_013),
        ("C-MARK-014", c_mark::c_mark_014),
        ("C-MARK-015", c_mark::c_mark_015),
        ("C-MARK-016", c_mark::c_mark_016),
        ("C-MARK-017", c_mark::c_mark_017),
        ("C-MARK-022", c_mark::c_mark_022),
        ("C-MARK-023", c_mark::c_mark_023),
        ("C-MARK-024", c_mark::c_mark_024),
        ("C-MARK-025", c_mark::c_mark_025),
        ("C-MARK-026", c_mark::c_mark_026),
        ("C-MARK-027", c_mark::c_mark_027),
        ("C-MARK-028", c_mark::c_mark_028),
        ("C-UMB-001", c_umb::c_umb_001),
        ("C-UMB-002", c_umb::c_umb_002),
        ("C-UMB-003", c_umb::c_umb_003),
        ("C-UMB-004", c_umb::c_umb_004),
        ("C-UMB-005", c_umb::c_umb_005),
        ("C-UMB-006", c_umb::c_umb_006),
        ("C-UMB-007", c_umb::c_umb_007),
        ("C-UMB-008", c_umb::c_umb_008),
        ("C-UMB-009", c_umb::c_umb_009),
        ("C-UMB-011", c_umb::c_umb_011),
        ("C-UMB-012", c_umb::c_umb_012),
        ("C-UMB-013", c_umb::c_umb_013),
        ("C-UMB-016", c_umb::c_umb_016),
    ];
    list.iter().copied().collect()
}

fn js(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

fn toolchain() -> String {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    std::process::Command::new(rustc)
        .arg("-V")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

struct Row {
    id: String,
    expected: String,
    outcome: Outcome,
}

fn render(rows: &[Row]) -> String {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!(
        "  \"language\": \"rust\",\n  \"toolchain\": {},\n",
        js(&toolchain())
    ));
    s.push_str(&format!(
        "  \"cpu_clock\": {},\n",
        js(util::cpu_clock_name())
    ));
    s.push_str("  \"claims\": [\n");
    for (i, r) in rows.iter().enumerate() {
        s.push_str(&format!(
            "    {{\n      \"id\": {},\n      \"verdict\": {},\n      \"measured\": {},\n      \"expected\": {},\n      \"evidence\": {},\n      \"notes\": {}\n    }}{}\n",
            js(&r.id),
            js(r.outcome.verdict.as_str()),
            js(&r.outcome.measured),
            js(&r.expected),
            js(&format!("tools/claims/rust/src/{}", r.outcome.evidence.replace("::", ".rs::"))),
            js(&r.outcome.notes),
            if i + 1 < rows.len() { "," } else { "" }
        ));
    }
    s.push_str("  ]\n}\n");
    s
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Helper for C-HASH-019 (the same content hashed in a second process).
    if let [flag, hex] = args.as_slice()
        && flag == "--hash-only-hex"
    {
        println!("{}", hexe(&ostrakon_hash::hash_only(&hexd(hex))));
        return ExitCode::SUCCESS;
    }
    let mut out_path: Option<String> = None;
    let mut check = false;
    let mut only: Option<Vec<String>> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => out_path = it.next().cloned(),
            "--check" => check = true,
            "--only" => only = it.next().map(|s| s.split(',').map(String::from).collect()),
            "-h" | "--help" => {
                println!("usage: claims [--out FILE] [--check] [--only ID,ID,...]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument {other}");
                return ExitCode::from(2);
            }
        }
    }
    let claims = load_json("tools/claims/claims.json");
    let all: Vec<&Value> = claims["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c["languages"]
                .as_array()
                .is_some_and(|l| l.iter().any(|x| x == "rust"))
        })
        .collect();
    let reg = registry();
    let missing: Vec<&str> = all
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .filter(|id| !reg.contains_key(id))
        .collect();
    let extra: Vec<&&str> = reg
        .keys()
        .filter(|k| !all.iter().any(|c| c["id"] == **k))
        .collect();
    if !missing.is_empty() || !extra.is_empty() {
        eprintln!(
            "claim registry out of step with claims.json: missing {missing:?}, not rust-listed {extra:?}"
        );
        return ExitCode::from(2);
    }
    let started = std::time::Instant::now();
    let mut rows = Vec::new();
    for c in &all {
        let id = c["id"].as_str().unwrap();
        if let Some(o) = &only
            && !o.iter().any(|x| x == id)
        {
            continue;
        }
        let t = std::time::Instant::now();
        let outcome = reg[id]();
        eprintln!(
            "{id:<11} {:<16} {:>7.1} s  {}",
            outcome.verdict.as_str(),
            t.elapsed().as_secs_f64(),
            if outcome.verdict == util::Verdict::Confirmed {
                outcome.measured.chars().take(150).collect::<String>()
            } else {
                format!("{} | {}", outcome.measured, outcome.notes)
            }
        );
        rows.push(Row {
            id: id.to_string(),
            expected: c["expected"].as_str().unwrap_or("").to_string(),
            outcome,
        });
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &rows {
        *counts.entry(r.outcome.verdict.as_str()).or_default() += 1;
    }
    eprintln!(
        "{} claims in {:.0} s: {counts:?}",
        rows.len(),
        started.elapsed().as_secs_f64()
    );

    if check {
        let path = repo_root().join("tools/claims/results/rust.json");
        let committed: Value = match std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
        {
            Some(v) => v,
            None => {
                eprintln!("--check: cannot read {}", path.display());
                return ExitCode::FAILURE;
            }
        };
        let old: BTreeMap<String, String> = committed["claims"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["id"].as_str().unwrap().to_string(),
                    c["verdict"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let mut diffs = Vec::new();
        for r in &rows {
            let now = r.outcome.verdict.as_str();
            match old.get(&r.id) {
                Some(v) if v == now => {}
                other => diffs.push(format!("{}: committed {:?}, now {now}", r.id, other)),
            }
        }
        if only.is_none() && old.len() != rows.len() {
            diffs.push(format!(
                "committed file has {} claims, run has {}",
                old.len(),
                rows.len()
            ));
        }
        if !diffs.is_empty() {
            eprintln!(
                "--check: verdicts differ from {}:\n  {}",
                path.display(),
                diffs.join("\n  ")
            );
            return ExitCode::FAILURE;
        }
        eprintln!("--check: every verdict matches {}", path.display());
    }
    if let Some(p) = out_path {
        if only.is_some() {
            eprintln!("--out with --only would drop claims; refusing to write");
            return ExitCode::from(2);
        }
        let p = std::path::PathBuf::from(p);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).ok();
        }
        std::fs::write(&p, render(&rows)).expect("write results");
        eprintln!("wrote {}", p.display());
    }
    ExitCode::SUCCESS
}
