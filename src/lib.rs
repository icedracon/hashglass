//! hashglass — identify which hashcat `-m` mode(s) a hash matches.
//!
//! Identification only. hashglass never cracks, never shells out to hashcat;
//! it takes a string (or, later, a file/stdin) and tells you the mode number
//! to paste into hashcat, ranked by confidence.
//!
//! M1 covers the delimiter-prefixed and structurally-distinct formats
//! (bcrypt, the crypt(3) family, Kerberos, Office, KeePass, DPAPI, JWT,
//! archives, NetNTLM, …) where the wire format is near-unambiguous.

pub mod auto;
pub mod batch;
pub mod context;
pub mod cost;
pub mod extract;
pub mod gpu;
pub mod hex;
pub mod identify;
pub mod input;
pub mod output;
pub mod potfile;
pub mod rules;
pub mod wordlist;

pub use identify::{Candidate, identify};
