# Changelog

All notable changes to hashglass are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — Unreleased

First public release. Fast pentester-focused hash identifier that hands you a
runnable `hashcat` command, cost estimate, and split output per detected mode.

**Coverage:** ~302 unique hashcat `-m` modes = ~60% of hashcat's ~500 modes.
Correctness on a 57-hash hashcat-example corpus: **100%** (vs hashid 49%).

### Added — Identification (M1–M2 + Phase A/B/C/D)

- ~302 hash modes covered end-to-end via a declarative regex ruleset:
  bcrypt, `md5crypt`/`sha256crypt`/`sha512crypt`, `apr1`, `sha1crypt`,
  phpass, Drupal7, Django, LDAP `{SHA}`/`{SSHA}`, Cisco `$8$`/`$9$`,
  Kerberos 5 TGS-REP (etypes 17/18/23) + AS-REP + pre-auth + AES keys,
  MS Office 2007/2010/2013 + legacy ≤2003 (9700-9820), KeePass, DPAPI mk v1/v2, 7-Zip, RAR3/5, WinZip, PKZIP variants,
  PDF (all Acrobat versions), JWT, NetNTLMv1/v2, DCC / DCC2, WPA-PMKID+EAPOL (mode 22000).
- **Full disk-encryption family:** VeraCrypt (all cipher×KDF×boot combos, 48 modes), TrueCrypt legacy (24 modes),
  LUKS v1 (12 modes), DiskCryptor (3 modes), BestCrypt v3/v4. One prefix-regex per family; hashcat picks exact `-m`.
- **Crypto wallets (15+):** Bitcoin, Ethereum PBKDF2+SCRYPT+Pre-Sale, Electrum v1-5, Blockchain My Wallet v1/v2/2nd-pw,
  MultiBit Classic/HD, MetaMask Chrome+Mobile, Exodus, Stellar.
- **Enterprise / apps (25+):** SAP CODVN B/F/G/H, Lotus Notes 6/8, FortiGate/FortiGate256, Citrix NetScaler SHA1/SHA512,
  IPMI2 RAKP, IKE-PSK MD5/SHA1, TACACS+, iSCSI CHAP, SNMPv3 all etypes, SIP digest, RACF/RACF-KDFAES, AS/400,
  AIX smd5/ssha*, macOS PBKDF2-SHA512, iPhone passcode, VirtualBox, VMware VMX.
- **DBs (10+):** MSSQL 2000/2005/2012+, MySQL 4.1/5/CRAM/caching_sha2, PostgreSQL CRAM+SCRAM-256, Oracle S/H/T,
  MongoDB SCRAM-SHA-1/256.
- **KDFs (15+):** PBKDF2-HMAC-MD5/SHA1/SHA256/SHA512, Argon2 i/d/id, scrypt, Amazon AWS4-HMAC-SHA256,
  Microsoft Online Account, mega.nz link, CRAM-MD5, SipHash, TOTP.
- Bare-hex tier with prevalence-ranked candidates for MD5/NTLM/MD4 (32),
  SHA-1/RIPEMD-160 (40), SHA-256/SHA3-256/Keccak-256 (64), etc. Confidence
  is capped so a structured match always ranks above ambiguous hex.
- `--strict` flag suppresses the ambiguous bare-hex tier entirely — a git
  SHA / hex UUID returns "no match" rather than a wrong SHA-1 guess.
- `--salted` opt-in tier for `hash:salt` family (mode 10/20/110/1410/1100).
  Off by default because `<hex>:<anything>` collides with common non-hash
  patterns like `checksum:filename`.
- Degeneracy guard rejects all-zeros / all-f / low-entropy hex placeholders
  even in default mode (prevents `00000...` being called "MD5").

### Added — Workflow (M3–M4, slice 6)

- Auto mode (zero flags): `hashglass <path>` decides string vs container vs
  dump and picks the right output automatically.
- Split by mode: `hashglass secretsdump.txt` writes per-mode files into
  `secretsdump.hashglass/` alongside the source. Each mode file contains
  raw hash tokens ready to pipe straight into hashcat.
- Container recognition by magic bytes: `.kdbx`, `.7z`, `.rar`, `.zip`
  (with OOXML Office split by extension), OLE2 legacy Office, PDF, plus
  extension-only fallback for VeraCrypt. Emits mode + `*2john` extractor.
- pwdump / secretsdump line parser recognizes `user:rid:LM:NT:::` shape
  and pins NT hashes to mode 1000 (NTLM) and LM to mode 3000 — resolves
  what the token alone cannot (a bare 32-hex could be MD5, NTLM, or MD4).
- Cost annotation per mode: coarse speed class (fast / medium / slow /
  very-slow) plus rockyou-exhaust time estimate. Turns "which mode" into
  "should I bother cracking this."

### Added — Robustness & UX (slices 7–13)

- Wordlist auto-fill: `<wordlist>` placeholder in emitted commands
  substitutes a real path when one exists on disk. Order: `HASHGLASS_WORDLIST`
  env var, `/usr/share/wordlists/rockyou.txt` (Kali), `~/wordlists/rockyou.txt`,
  `%USERPROFILE%\wordlists\rockyou.txt`. Silent hint when nothing found.
- Messy-input tolerance: strips UTF-8 BOM, CRLF, indentation, wrapping
  quotes, trailing commas. Extracts hashes from JSON values, CSV cells,
  `NT: <hex>` prefixes, and `hashcat --show` output shape.
- Full secretsdump parser: recognizes machine accounts (`SERVER$`),
  `_historyN` labels, Kerberos AES128/256 keys pinned to modes 19600/19700
  by etype, impacket banner lines skipped as comments.
- pcap / pcapng recognition (magic bytes) → `hcxpcapngtool` extractor hint.
- NTDS.dit recognition (ESE database magic at offset 4, plus `.dit`
  extension fallback) → `impacket-secretsdump` hint.
- GPU auto-detect via `nvidia-smi` for cost calibration. Tiers: Datacenter
  (A100/H100) 2×, Baseline (4090/4080/3090) 1×, Mid (3080/4070) 0.5×,
  Low (3060/laptop) 0.25×. Result cached to disk with 24h TTL — one probe
  per day per user. `HASHGLASS_GPU=off` disables entirely.

### Added — Phase 1 polish

- Fast-path prefix dispatch bypasses regex compilation for `$1$` / `$2*$` /
  `$5$` / `$6$` / `$P$`/`$H$` — the ~5 most common structured formats.
  Single-hash CLI use never pays the ~40-regex compile tax.
- `memchr` crate for byte-search primitives in line parsing.
- Release profile: `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`,
  `strip = true` for maximum hot-path optimization.
- Split output files created with 0600 permissions on Unix (owner-only) —
  live NTLM hashes and Kerberos AES keys must not be world-readable on
  a shared box. Windows uses default ACLs.
- `--pot <path>` support: reads hashcat potfile (auto-locates default
  paths if `<path>` omitted), skips hashes already cracked from split
  output and batch summary. Mid-engagement re-runs stop re-suggesting
  solved hashes.

### Testing

- 84 unit tests + 13 CLI integration tests (via `assert_cmd`) +
  1 drift test (fixtures from hashcat example-hashes) +
  5 false-positive rail tests. Total: **103 tests**.
- CI on Linux / Windows / macOS via GitHub Actions (fmt + clippy +
  test + drift + false-positive rails).

### Performance

Measured on Windows 11, single-hash cold start (n=30, warmed):

- **~27ms** for fast-path prefix hits (md5crypt, bcrypt)
- **~32ms** for regex-path hits
- **~55ms** for batch 20 000 lines

For comparison — the tools we replace on the same box:
- hashid (Python): ~140ms single, ~670ms batch 20k
- Name-That-Hash (Python): ~315ms single, ~47 000ms batch 20k
- hashcat --identify: ~1 500ms single-hash

### Deferred / not in this release

- GPU crack ports of hashcat kernels — outside project scope. hashglass is
  identification only; hashcat remains the cracker.
- Modes beyond the ~40 covered here. `hashcat --identify` is pointed to
  as fallback in output when nothing matches.
- Combinator / hybrid attacks — out of scope.

[0.1.0]: https://github.com/zevs/hashglass/releases/tag/v0.1.0
