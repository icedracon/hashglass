//! Drift guard: every committed hashcat example must still identify as its mode.
//!
//! This retires the "representative fixture" debt from M1 — the fixtures in
//! `fixtures/hashcat_examples.tsv` are canonical, and if a ruleset change ever
//! stops matching one, this test names it.

use hashglass::identify::{Opts, identify_with};

#[test]
fn identifies_every_committed_example() {
    let data = include_str!("../fixtures/hashcat_examples.tsv");
    // Enable salted so the opt-in hash:salt fixtures verify too.
    let opts = Opts {
        all: true,
        salted: true,
        strict: false,
    };
    let mut failures = Vec::new();

    for (i, raw) in data.lines().enumerate() {
        let line = raw.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (mode_s, example) = line
            .split_once('\t')
            .unwrap_or_else(|| panic!("line {}: expected mode<TAB>example, got {line:?}", i + 1));
        let mode: u32 = mode_s
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("line {}: bad mode {mode_s:?}", i + 1));
        let example = example.trim();

        let candidates = identify_with(example, opts);
        if !candidates.iter().any(|c| c.mode == mode) {
            let shown: String = example.chars().take(48).collect();
            failures.push(format!("  -m {mode}: {shown}"));
        }
    }

    assert!(
        failures.is_empty(),
        "hashcat example drift — {} example(s) no longer identify:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
