//! The false-positive rail.
//!
//! "18/18 correct" was meaningless without this: a corpus of things that are
//! NOT password hashes and must not be reported as such. Splits into what the
//! always-on guards catch, and what only `--strict` can (bare hex that is
//! structurally identical to a real hash).

use hashglass::identify::{Opts, identify_with};

fn def_opts() -> Opts {
    Opts::default()
}
fn strict_opts() -> Opts {
    Opts {
        strict: true,
        ..Opts::default()
    }
}

#[test]
fn degenerate_hex_rejected_even_by_default() {
    // All-zeros / all-f / 2-distinct patterns are placeholders, not hashes.
    let all_f = "f".repeat(40);
    let pattern = "0f".repeat(20);
    for junk in [
        "00000000000000000000000000000000",
        all_f.as_str(),
        pattern.as_str(),
    ] {
        assert!(
            identify_with(junk, def_opts()).is_empty(),
            "claimed a hash for {junk}"
        );
    }
}

#[test]
fn manifest_and_kv_lines_not_claimed_as_salted_by_default() {
    // hex:filename / hex:value — exactly the false positive the greedy salted
    // rule produced before it was made opt-in.
    for junk in [
        "d41d8cd98f00b204e9800998ecf8427e:avatar.png",
        "5f4dcc3b5aa765d61d8327deb882cf99:config.yaml",
    ] {
        assert!(
            identify_with(junk, def_opts()).is_empty(),
            "claimed salted for {junk}"
        );
    }
}

#[test]
fn plain_text_and_base64_return_nothing() {
    for junk in [
        "password",
        "hello world",
        "SGVsbG8gV29ybGQ=",
        "not-a-hash",
        "user@example.com",
    ] {
        assert!(
            identify_with(junk, def_opts()).is_empty(),
            "claimed a hash for {junk:?}"
        );
    }
}

#[test]
fn strict_refuses_to_guess_from_bare_hex() {
    // A git commit SHA (40 hex) and a hex UUID (32 hex) are byte-identical to
    // SHA-1 / MD5 — only --strict can decline them.
    let git_sha = "a1b2c3d4e5f6789012345678901234567890abcd";
    let hex_uuid = "550e8400e29b41d4a716446655440000";
    assert!(identify_with(git_sha, strict_opts()).is_empty());
    assert!(identify_with(hex_uuid, strict_opts()).is_empty());

    // Honest limitation, asserted not hidden: in DEFAULT mode these DO match,
    // because nothing structural distinguishes them from a real hash.
    assert!(!identify_with(git_sha, def_opts()).is_empty());
}

#[test]
fn strict_still_identifies_real_structured_hashes() {
    assert_eq!(
        identify_with("$1$28772684$iEwNOgGugqO9.bIz5sk8k/", strict_opts())[0].mode,
        500
    );
    assert_eq!(
        identify_with(
            "$2a$05$LhayLxezLhK1LhWvKxCyLOj0j1u.Kj0jZ0pEmm134uzrQlFvQJLF6",
            strict_opts()
        )[0]
        .mode,
        3200
    );
}
