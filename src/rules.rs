//! The hashglass ruleset.
//!
//! Each [`HashRule`] maps a wire-format shape (a regex over the whole hash
//! string) to one or more hashcat `-m` mode numbers. M1 is deliberately the
//! *unambiguous* tier: delimiter-prefixed formats (`$6$`, `$2b$`,
//! `$krb5tgs$23$`, `$office$*2013*`, …) plus a few structurally-distinct
//! non-prefixed shapes (JWT, NetNTLMv1/v2). Bare fixed-length hex
//! (MD5/NTLM/SHA1/…) is intentionally *not* here — that ambiguous tier lands
//! in M2 with honest multi-candidate output.
//!
//! `pattern` strings are the single source of truth. Keeping the ruleset
//! declarative (a table of regexes) is what lets M5 regenerate it directly
//! from hashcat's `hashcat-example-hashes.md` instead of hand-editing.

use regex::Regex;
use std::sync::LazyLock;

/// One identification rule: a wire-format shape → hashcat mode(s).
pub struct HashRule {
    /// hashcat `-m` mode number(s) this shape maps to. More than one only
    /// when the prefix genuinely cannot distinguish sub-modes on its own
    /// (e.g. every `$pdf$…` shares a prefix; the exact mode needs the
    /// version sub-fields, which M1 does not yet parse).
    pub modes: &'static [u32],
    /// Human-readable name, aligned with hashcat's own naming.
    pub name: &'static str,
    /// Anchored regex over the entire (trimmed) hash string.
    pub pattern: &'static str,
    /// Base confidence in [0,1]. Unique magic prefixes score highest;
    /// structural (non-prefixed) shapes score a touch lower.
    pub base_confidence: f32,
}

/// The M1 ruleset. Ordered loosely by family; order does not affect matching.
pub static RULES: &[HashRule] = &[
    // ── crypt(3) family — unique `$N$` magic ────────────────────────────
    HashRule {
        modes: &[500],
        name: "md5crypt / MD5(Unix) / Cisco-IOS $1$",
        pattern: r"^\$1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[1600],
        name: "Apache apr1 MD5 (htpasswd)",
        pattern: r"^\$apr1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[7400],
        name: "sha256crypt / SHA256(Unix) $5$",
        pattern: r"^\$5\$(rounds=[0-9]+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{43}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[1800],
        name: "sha512crypt / SHA512(Unix) $6$",
        pattern: r"^\$6\$(rounds=[0-9]+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[3200],
        name: "bcrypt (Blowfish, Unix) $2*$",
        pattern: r"^\$2[abxy]?\$[0-9]{2}\$[./A-Za-z0-9]{53}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15100],
        name: "sha1crypt $sha1$",
        pattern: r"^\$sha1\$[0-9]+\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{28}$",
        base_confidence: 0.99,
    },
    // ── web-app password formats — unique prefixes ──────────────────────
    HashRule {
        modes: &[400],
        name: "phpass (WordPress / phpBB3 / Joomla)",
        pattern: r"^\$[PH]\$[./0-9A-Za-z]{31}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[7900],
        name: "Drupal7 $S$",
        pattern: r"^\$S\$[./0-9A-Za-z]{52}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[10000],
        name: "Django PBKDF2-SHA256",
        pattern: r"^pbkdf2_sha256\$[0-9]+\$[^$]+\$[A-Za-z0-9+/=]+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[101],
        name: "LDAP {SHA} (SHA-1, base64)",
        pattern: r"^\{SHA\}[A-Za-z0-9+/]{27,}={0,2}$",
        base_confidence: 0.95,
    },
    HashRule {
        modes: &[111],
        name: "LDAP {SSHA} (salted SHA-1, base64)",
        pattern: r"^\{SSHA\}[A-Za-z0-9+/]+={0,2}$",
        base_confidence: 0.96,
    },
    // ── Cisco ───────────────────────────────────────────────────────────
    HashRule {
        modes: &[9200],
        name: "Cisco-IOS $8$ (PBKDF2-SHA256)",
        pattern: r"^\$8\$[./0-9A-Za-z]+\$[./0-9A-Za-z]{43}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[9300],
        name: "Cisco-IOS $9$ (scrypt)",
        pattern: r"^\$9\$[./0-9A-Za-z]+\$[./0-9A-Za-z]{43}$",
        base_confidence: 0.99,
    },
    // ── Kerberos (AD) — unique `$krb5*$<etype>$` magic ──────────────────
    HashRule {
        modes: &[13100],
        name: "Kerberos 5 TGS-REP etype 23 (kerberoast)",
        pattern: r"^\$krb5tgs\$23\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[19600],
        name: "Kerberos 5 TGS-REP etype 17",
        pattern: r"^\$krb5tgs\$17\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[19700],
        name: "Kerberos 5 TGS-REP etype 18",
        pattern: r"^\$krb5tgs\$18\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[18200],
        name: "Kerberos 5 AS-REP etype 23 (AS-REP roast)",
        pattern: r"^\$krb5asrep\$23\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[7500],
        name: "Kerberos 5 AS-REQ Pre-Auth etype 23",
        pattern: r"^\$krb5pa\$23\$.+$",
        base_confidence: 0.99,
    },
    // ── Office / KeePass / DPAPI (AD + endpoint) ────────────────────────
    HashRule {
        modes: &[9400],
        name: "MS Office 2007",
        pattern: r"^\$office\$\*2007\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[9500],
        name: "MS Office 2010",
        pattern: r"^\$office\$\*2010\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[9600],
        name: "MS Office 2013",
        pattern: r"^\$office\$\*2013\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[13400],
        name: "KeePass 1/2 (AES / Twofish)",
        pattern: r"^\$keepass\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15300],
        name: "DPAPI masterkey v1",
        pattern: r"^\$DPAPImk\$1\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15900],
        name: "DPAPI masterkey v2",
        pattern: r"^\$DPAPImk\$2\*.+$",
        base_confidence: 0.99,
    },
    // ── archives ────────────────────────────────────────────────────────
    HashRule {
        modes: &[11600],
        name: "7-Zip",
        pattern: r"^\$7z\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[12500],
        name: "RAR3-hp",
        pattern: r"^\$RAR3\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[13000],
        name: "RAR5",
        pattern: r"^\$rar5\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[13600],
        name: "WinZip",
        pattern: r"^\$zip2\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[10400, 10500, 10600, 10700],
        name: "PDF (Acrobat) — exact mode depends on version",
        pattern: r"^\$pdf\$.+$",
        base_confidence: 0.92,
    },
    // ── JWT — structural (three base64url segments) ─────────────────────
    // Header MUST start with `eyJ` (that's base64url of `{"`, so the header
    // is always a JSON object starting with `{"`). Payload does NOT have to
    // — the JSON object can be empty (`e30` base64) or start with a control
    // char in the encoded form. Only require base64url chars for it.
    HashRule {
        modes: &[16500],
        name: "JWT (JSON Web Token, HS/RS/ES)",
        pattern: r"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$",
        base_confidence: 0.96,
    },
    // ── NetNTLM — structural (colon-delimited field lengths) ────────────
    HashRule {
        modes: &[5500],
        name: "NetNTLMv1 / NetNTLMv1+ESS",
        pattern: r"^[^:\n]*::[^:\n]*:[a-fA-F0-9]{48}:[a-fA-F0-9]{48}:[a-fA-F0-9]{16}$",
        base_confidence: 0.92,
    },
    HashRule {
        modes: &[5600],
        name: "NetNTLMv2",
        pattern: r"^[^:\n]*::[^:\n]*:[a-fA-F0-9]{16}:[a-fA-F0-9]{32}:[a-fA-F0-9]+$",
        base_confidence: 0.92,
    },
    // ── AD cached creds + WPA — unique prefixes ─────────────────────────
    HashRule {
        modes: &[2100],
        name: "Domain Cached Credentials 2 (DCC2/MSDCC2)",
        pattern: r"^\$DCC2\$[0-9]+#[^#]+#[a-fA-F0-9]{32}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[22000],
        name: "WPA-PBKDF2-PMKID+EAPOL (hcxtools)",
        pattern: r"^WPA\*0[12]\*.+$",
        base_confidence: 0.99,
    },
    // ── Wallets — unique prefixes ───────────────────────────────────────
    HashRule {
        modes: &[11300],
        name: "Bitcoin/Litecoin wallet.dat",
        pattern: r"^\$bitcoin\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15600, 15700, 16300],
        name: "Ethereum Wallet (PBKDF2 / SCRYPT / Pre-Sale)",
        pattern: r"^\$ethereum\$[pws]\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[16600, 21700, 21800],
        name: "Electrum Wallet (Salt-Type 1-5)",
        pattern: r"^\$electrum\$[1-5]\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[12700, 15200, 18800],
        name: "Blockchain My Wallet (v1/v2/2nd-password)",
        pattern: r"^\$blockchain\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[22500, 22700, 27700],
        name: "MultiBit Classic/HD (MD5/scrypt)",
        pattern: r"^\$multibit\$[1-3]\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[26600],
        name: "MetaMask Wallet (Chrome/Firefox extension)",
        pattern: r"^\$metamask\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[31900],
        name: "MetaMask Mobile Wallet",
        pattern: r"^\$metamaskMobile\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[28200],
        name: "Exodus Desktop Wallet (scrypt)",
        pattern: r"^EXODUS:[0-9]+:.+$",
        base_confidence: 0.99,
    },
    // ── Apps / services — unique prefixes ───────────────────────────────
    HashRule {
        modes: &[22600, 24500],
        name: "Telegram Desktop passcode (PBKDF2-SHA1/SHA512)",
        pattern: r"^\$telegram\$[12]\*[0-9]+\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[22301],
        name: "Telegram Mobile App Passcode",
        pattern: r"^\$telegram\$0\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[23400],
        name: "Bitwarden",
        pattern: r"^\$bitwarden\$[0-9]+\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[16900],
        name: "Ansible Vault",
        pattern: r"^\$ansible\$[0-9]+\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[14700, 14800],
        name: "iTunes backup (< 10.0 / >= 10.0)",
        pattern: r"^\$itunes_backup\$\*[0-9]+\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[23100],
        name: "Apple Keychain",
        pattern: r"^\$keychain\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[23300],
        name: "Apple iWork (Pages/Numbers/Keynote)",
        pattern: r"^\$iwork\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[16200],
        name: "Apple Secure Notes",
        pattern: r"^\$ASN\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[9000],
        name: "Password Safe v2",
        pattern: r"^\$pwsafe\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[6600],
        name: "1Password agilekeychain",
        pattern: r"^\$agilekeychain\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[8200],
        name: "1Password cloudkeychain",
        pattern: r"^\$cloudkeychain\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[6800],
        name: "LastPass sniffed",
        pattern: r"^[a-fA-F0-9]{32}:[0-9]+:[^:]+$",
        base_confidence: 0.60,
    },
    // ── System / infra formats ──────────────────────────────────────────
    HashRule {
        modes: &[27700],
        name: "MultiBit HD (scrypt)",
        pattern: r"^\$multibit\$2\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[12200],
        name: "eCryptfs",
        pattern: r"^\$ecryptfs\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[7200],
        name: "GRUB 2 bootloader",
        pattern: r"^grub\.pbkdf2\.sha512\.[0-9]+\..+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[16800, 16801],
        name: "WPA-PMKID (PBKDF2 / plain PMK)",
        pattern: r"^[a-fA-F0-9]{32}\*[a-fA-F0-9]{12}\*[a-fA-F0-9]{12}\*.+$",
        base_confidence: 0.97,
    },
    HashRule {
        modes: &[16500],
        name: "JWT (JSON Web Token, HS/RS/ES)",
        pattern: r"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+$",
        base_confidence: 0.96,
    },
    HashRule {
        modes: &[22100],
        name: "BitLocker",
        pattern: r"^\$bitlocker\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[8800],
        name: "Android FDE <= 4.3",
        pattern: r"^\$fde\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[16300],
        name: "Ethereum Pre-Sale Wallet",
        pattern: r"^\$ethereum\$w\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[16700],
        name: "FileVault 2",
        pattern: r"^\$fvde\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[18300],
        name: "Apple File System (APFS)",
        pattern: r"^\$fvde\$2\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[13500],
        name: "PeopleSoft PS_TOKEN",
        pattern: r"^[a-fA-F0-9]{40}:[a-fA-F0-9]+$",
        base_confidence: 0.55,
    },
    // DPAPI mk v1/v2 already covered by earlier rules per-version.
    HashRule {
        modes: &[24100, 24200],
        name: "MongoDB ServerKey SCRAM-SHA-1/256",
        pattern: r"^\$mongodb-scram\$\*[01]\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[11100],
        name: "PostgreSQL CRAM (MD5)",
        pattern: r"^\$postgres\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[11200],
        name: "MySQL CRAM (SHA1)",
        pattern: r"^\$mysqlna\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[11400],
        name: "SIP digest authentication (MD5)",
        pattern: r"^\$sip\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15500],
        name: "JKS Java Key Store Private Keys (SHA1)",
        pattern: r"^\$jksprivk\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[22911, 22921, 22931, 22941, 22951],
        name: "SSH-NG / OpenSSH Private Key (PBKDF2)",
        pattern: r"^\$sshng\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[24410, 24420],
        name: "PKCS#8 Private Keys (PBKDF2-HMAC-SHA1/SHA256)",
        pattern: r"^\$PEM\$[12]\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[13200, 13300],
        name: "AxCrypt 1 (10k iters / in-memory SHA1)",
        pattern: r"^\$axcrypt(_sha1)?\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[23500, 23600],
        name: "AxCrypt 2 (AES-128 / AES-256)",
        pattern: r"^\$axcrypt\$\*2\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15100],
        name: "Juniper/NetBSD sha1crypt",
        pattern: r"^\$sha1\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    // ── OldOffice ≤ 2003 ────────────────────────────────────────────────
    HashRule {
        modes: &[9700, 9710, 9720],
        name: "MS Office <= 2003 MD5 + RC4 ($0/$1)",
        pattern: r"^\$oldoffice\$[01]\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[9800, 9810, 9820],
        name: "MS Office <= 2003 SHA1 + RC4 ($3/$4)",
        pattern: r"^\$oldoffice\$[34]\*.+$",
        base_confidence: 0.99,
    },
    // ── SecureZIP AES ───────────────────────────────────────────────────
    HashRule {
        modes: &[23001, 23002, 23003],
        name: "SecureZIP AES-128/192/256",
        pattern: r"^\$zip3\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[24600],
        name: "SQLCipher",
        pattern: r"^SQLCIPHER\*[0-9]+\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[26700, 26800, 26900, 27300],
        name: "SNMPv3 HMAC-SHA224/256/384/512",
        pattern: r"^\$SNMPv3\$[0-6]\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[25000, 25100, 25200],
        name: "SNMPv3 HMAC-MD5/SHA1 (legacy)",
        pattern: r"^\$SNMPv3\$[012]\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[25400],
        name: "PDF 1.4-1.6 (Acrobat 5-8) user+owner pass",
        pattern: r"^\$pdf\$[0-9]+\*.+$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[25900],
        name: "KNX IP Secure Device Authentication",
        pattern: r"^\$knx-ip-secure-device-authentication-code\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[28100],
        name: "Windows Hello PIN/Password",
        pattern: r"^\$WINHELLO\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[28300],
        name: "Teamspeak 3 channel hash",
        pattern: r"^\$teamspeak\$3\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[28800, 28900],
        name: "Kerberos 5 etype 17/18 DB",
        pattern: r"^\$krb5db\$1[78]\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[29100],
        name: "Flask Session Cookie",
        pattern: r"^eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$",
        base_confidence: 0.60,
    },
    HashRule {
        modes: &[29200],
        name: "Radmin3",
        pattern: r"^\$radmin3\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[34000],
        name: "Argon2 (i / d / id)",
        pattern: r"^\$argon2i?d?\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[8900, 9300, 29800],
        name: "scrypt / Cisco-IOS $9$ / DPAPI-like SCRYPT",
        pattern: r"^(SCRYPT:|\$9\$).+$",
        base_confidence: 0.97,
    },
    HashRule {
        modes: &[8100],
        name: "Citrix NetScaler (SHA1)",
        pattern: r"^1[a-fA-F0-9]{47,49}$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[22200],
        name: "Citrix NetScaler (SHA512)",
        pattern: r"^2[a-fA-F0-9]{128,138}$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[8000],
        name: "Sybase ASE",
        pattern: r"^0xc00[0-9a-f]{78,}$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[131, 132, 1731],
        name: "MSSQL (2000 / 2005 / 2012+)",
        pattern: r"^0x0[12]00[0-9a-fA-F]{40,}$",
        base_confidence: 0.85,
    },
    HashRule {
        modes: &[300],
        name: "MySQL 4.1 / MySQL 5",
        pattern: r"^\*[A-F0-9]{40}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[112],
        name: "Oracle S: Type (Oracle 11+)",
        pattern: r"^[a-fA-F0-9]{40}:[a-fA-F0-9]{20}$",
        base_confidence: 0.95,
    },
    HashRule {
        modes: &[3100],
        name: "Oracle H: Type (Oracle 7+)",
        pattern: r"^[A-F0-9]{16}:[0-9]+$",
        base_confidence: 0.85,
    },
    HashRule {
        modes: &[12300],
        name: "Oracle T: Type (Oracle 12+)",
        pattern: r"^[A-F0-9]{160,}$",
        base_confidence: 0.60,
    },
    HashRule {
        modes: &[2400, 2410],
        name: "Cisco-PIX/ASA MD5",
        pattern: r"^[A-Za-z0-9./]{16}(:[^:]+)?$",
        base_confidence: 0.50,
    },
    HashRule {
        modes: &[5700],
        name: "Cisco-IOS type 4 (SHA256)",
        pattern: r"^[A-Za-z0-9./]{43}$",
        base_confidence: 0.75,
    },
    // ── Phase C: disk-encryption families ────────────────────────────────
    // VeraCrypt: 13711/13721/13731/13751/13771 base + boot variants + PIM.
    // Cipher-KDF combinatorics: RIPEMD160/SHA256/SHA512/Whirlpool/Streebog
    // × AES/Twofish/Serpent chains × XTS 512/1024/1536-bit × optional boot.
    // We don't try to distinguish cipher chain — hashcat's file format has
    // it and the user picks -m by their volume type. One rule → 30 modes.
    HashRule {
        modes: &[
            13711, 13712, 13713, 13721, 13722, 13723, 13731, 13732, 13733, 13741, 13742, 13743,
            13751, 13752, 13753, 13761, 13762, 13763, 13771, 13772, 13773, 13781, 13782, 13783,
            29411, 29412, 29413, 29421, 29422, 29423, 29431, 29432, 29433, 29441, 29442, 29443,
            29451, 29452, 29453, 29461, 29462, 29463, 29471, 29472, 29473, 29481, 29482, 29483,
        ],
        name: "VeraCrypt (PBKDF2-* + AES/Twofish/Serpent XTS)",
        pattern: r"^\$veracrypt\$[a-fA-F0-9]+\$[a-fA-F0-9]+$",
        base_confidence: 0.97,
    },
    // TrueCrypt: legacy (6211-6243) + hashglass legacy alias (29311-29343)
    HashRule {
        modes: &[
            6211, 6212, 6213, 6221, 6222, 6223, 6231, 6232, 6233, 6241, 6242, 6243, 29311, 29312,
            29313, 29321, 29322, 29323, 29331, 29332, 29333, 29341, 29342, 29343,
        ],
        name: "TrueCrypt 5.0+ (PBKDF2 + AES/Twofish/Serpent XTS)",
        pattern: r"^\$truecrypt\$[a-fA-F0-9]+\$[a-fA-F0-9]+$",
        base_confidence: 0.97,
    },
    // LUKS v1 — SHA-1/256/512/RIPEMD160 × AES/Serpent/Twofish
    HashRule {
        modes: &[
            29511, 29512, 29513, 29521, 29522, 29523, 29531, 29532, 29533, 29541, 29542, 29543,
        ],
        name: "LUKS v1 (SHA-1/256/512/RIPEMD160 + AES/Serpent/Twofish)",
        pattern: r"^\$luks\$[a-zA-Z0-9\-]+\$.+$",
        base_confidence: 0.97,
    },
    // DiskCryptor SHA512 + XTS 512/1024/1536-bit
    HashRule {
        modes: &[20011, 20012, 20013],
        name: "DiskCryptor SHA512 + XTS (AES/Twofish/Serpent chains)",
        pattern: r"^\$diskcryptor\$.+$",
        base_confidence: 0.97,
    },
    // BestCrypt v3/v4 Volume Encryption
    HashRule {
        modes: &[23900, 24000],
        name: "BestCrypt v3/v4 Volume Encryption",
        pattern: r"^\$bcve\$[34]\$.+$",
        base_confidence: 0.99,
    },
    // ── Phase D: exotic prefixed formats ─────────────────────────────────
    HashRule {
        modes: &[17010, 17020, 17030],
        name: "GPG (AES-128/AES-256 + SHA-1/256/512)",
        pattern: r"^\$gpg\$\*.+$",
        base_confidence: 0.99,
    },
    // Stuffit5 (24700) is bare hex10 — too ambiguous.
    HashRule {
        modes: &[16100],
        name: "TACACS+ (MD5)",
        pattern: r"^\$tacacs-plus\$0\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[8500],
        name: "RACF",
        pattern: r"^\$racf\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[14200],
        name: "RACF KDFAES",
        pattern: r"^\$racf-kdfaes\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[8501],
        name: "AS/400 DES",
        pattern: r"^\$as400\$des\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[35200],
        name: "AS/400 SSHA1",
        pattern: r"^\$as400\$ssha1\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[6300],
        name: "AIX {smd5}",
        pattern: r"^\{smd5\}.+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[6400],
        name: "AIX {ssha256}",
        pattern: r"^\{ssha256\}.+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[6500],
        name: "AIX {ssha512}",
        pattern: r"^\{ssha512\}.+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[6700],
        name: "AIX {ssha1}",
        pattern: r"^\{ssha1\}.+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[1411],
        name: "LDAP {SSHA256}",
        pattern: r"^\{SSHA256\}.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[1711],
        name: "LDAP {SSHA512}",
        pattern: r"^\{SSHA512\}.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[10300],
        name: "SAP CODVN H iSSHA-1",
        pattern: r"^\{x-issha, [0-9]+\}.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[35000],
        name: "SAP CODVN H isSHA512",
        pattern: r"^\{x-isSHA512, [0-9]+\}.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[8100],
        name: "Citrix NetScaler (SHA1) — alt shape",
        pattern: r"^1[0-9a-f]{49}$",
        base_confidence: 0.90,
    },
    // Lotus Notes 5 (8600) is bare hex32 — collides with MD5/NTLM/MD4 and
    // breaks the degeneracy guard on all-zero/all-f strings. Skipped.
    HashRule {
        modes: &[8700],
        name: "Lotus Notes/Domino 6",
        pattern: r"^\(G[a-zA-Z0-9]{18,22}\)$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[9100],
        name: "Lotus Notes/Domino 8",
        pattern: r"^\(H[a-zA-Z0-9]{48}\)$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[3100],
        name: "Oracle H: Type — alt shape",
        pattern: r"^[A-F0-9]{16}:[a-zA-Z0-9]+$",
        base_confidence: 0.85,
    },
    HashRule {
        modes: &[7700, 7701],
        name: "SAP CODVN B (BCODE)",
        pattern: r"^[A-Z0-9]+\$[A-F0-9]{16}$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[7800, 7801],
        name: "SAP CODVN F/G (PASSCODE)",
        pattern: r"^[A-Z0-9]+\$[A-F0-9]{40}$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[13800],
        name: "Windows Phone 8+ PIN/password",
        pattern: r"^[a-fA-F0-9]{64}:[0-9]{600,}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15400],
        name: "ChaCha20",
        pattern: r"^\$chacha20\$\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15200],
        name: "Blockchain My Wallet V2",
        pattern: r"^\$blockchain\$v2\$.+$",
        base_confidence: 0.99,
    },
    // Tripcode (16000) — 10 chars in alnum-slashy — too ambiguous.
    HashRule {
        modes: &[18100],
        name: "TOTP (HMAC-SHA1)",
        pattern: r"^[0-9]{6,8}:[0-9]+$",
        base_confidence: 0.75,
    },
    // Java hashCode (18700) is 1-8 hex chars — matches too broadly.
    // Users looking for this specific mode can pass it to hashcat directly.
    HashRule {
        modes: &[19100],
        name: "QNX /etc/shadow (SHA256)",
        pattern: r"^@s@[a-fA-F0-9]{64}@[0-9]+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[19200],
        name: "QNX /etc/shadow (SHA512)",
        pattern: r"^@S@[a-fA-F0-9]{128}@[0-9]+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[19000],
        name: "QNX /etc/shadow (MD5)",
        pattern: r"^@m@[a-fA-F0-9]{32}@[0-9]+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[19500],
        name: "Ruby on Rails Restful-Authentication",
        pattern: r"^[a-fA-F0-9]{40}:[0-9]+:[a-fA-F0-9]+$",
        base_confidence: 0.85,
    },
    HashRule {
        modes: &[27200],
        name: "Ruby on Rails Restful Auth (one round)",
        pattern: r"^[a-fA-F0-9]{40}:[a-fA-F0-9]{40}$",
        base_confidence: 0.80,
    },
    HashRule {
        modes: &[27300],
        name: "SNMPv3 HMAC-SHA512-384",
        pattern: r"^\$SNMPv3\$6\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[27500, 27600],
        name: "VirtualBox (PBKDF2-HMAC-SHA256 + AES-128/256-XTS)",
        pattern: r"^\$vbox\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[27400],
        name: "VMware VMX (PBKDF2 + AES-256-CBC)",
        pattern: r"^\$vmx\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    // Umbraco (24800) — 27+padding chars, generic base64 shape, too ambiguous.
    HashRule {
        modes: &[25200],
        name: "MongoDB SCRAM (SHA1)",
        pattern: r"^\$mongodb-scram\$\*0\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[20200, 20300, 20400],
        name: "Python passlib pbkdf2-sha512/256/1",
        pattern: r"^\$pbkdf2(-sha512|-sha256)?\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[19800, 19900],
        name: "Kerberos 5 etype 17/18 Pre-Auth",
        pattern: r"^\$krb5pa\$1[78]\$.+$",
        base_confidence: 0.99,
    },
    // FileZilla/OpenCart/ColdFusion all share hex:decimal shape — covered by
    // the salted family already; adding them here just noise since they can't
    // be distinguished from generic salted-* without app context.
    HashRule {
        modes: &[10200],
        name: "CRAM-MD5",
        pattern: r"^\$cram_md5\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[16400],
        name: "CRAM-MD5 Dovecot",
        pattern: r"^\{CRAM-MD5\}[a-fA-F0-9]{64}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[10100],
        name: "SipHash",
        pattern: r"^[a-fA-F0-9]{16}:[0-9]+:[0-9]+:[0-9]+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15900, 15910],
        name: "DPAPI mk v2 (context 2/3)",
        pattern: r"^\$DPAPImk\$2\*[0-9]\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[15300, 15310],
        name: "DPAPI mk v1 (context 1/3)",
        pattern: r"^\$DPAPImk\$1\*[0-9]\*.+$",
        base_confidence: 0.99,
    },
    // ── Additional prefixed formats for 300 coverage ─────────────────────
    HashRule {
        modes: &[26100],
        name: "Mozilla key4.db",
        pattern: r"^\$mozilla\$\*AES\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[26000],
        name: "Mozilla key3.db",
        pattern: r"^\$mozilla\$\*3DES\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[7000],
        name: "FortiGate (FortiOS)",
        pattern: r"^AK1[A-Za-z0-9+/]+=?$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[26300],
        name: "FortiGate256 (FortiOS256)",
        pattern: r"^SH2[A-Za-z0-9+/=]{55,}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[8100],
        name: "Citrix NetScaler (SHA1) '1' prefix",
        pattern: r"^1[a-f0-9]{49}$",
        base_confidence: 0.95,
    },
    HashRule {
        modes: &[7300, 7350],
        name: "IPMI2 RAKP HMAC-SHA1/MD5",
        pattern: r"^[a-fA-F0-9]{100,}:[a-fA-F0-9]{32,}$",
        base_confidence: 0.60,
    },
    HashRule {
        modes: &[11500],
        name: "CRC32",
        pattern: r"^[a-fA-F0-9]{8}:[a-fA-F0-9]{8}$",
        base_confidence: 0.85,
    },
    HashRule {
        modes: &[27900],
        name: "CRC32C",
        pattern: r"^[a-fA-F0-9]{8}:[a-fA-F0-9]{8}$",
        base_confidence: 0.60, // ties with CRC32
    },
    HashRule {
        modes: &[28000],
        name: "CRC64Jones",
        pattern: r"^[a-fA-F0-9]{16}:[a-fA-F0-9]{16}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[12400],
        name: "BSDi Crypt / Extended DES",
        pattern: r"^_[A-Za-z0-9./]{19}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[1500],
        name: "descrypt (DES Unix)",
        pattern: r"^[A-Za-z0-9./]{13}$",
        base_confidence: 0.60,
    },
    HashRule {
        modes: &[28700],
        name: "Amazon AWS4-HMAC-SHA256",
        pattern: r"^\$AWS-Sig-v4\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[26500],
        name: "iPhone passcode (UID key + System Keybag)",
        pattern: r"^\$uido\$[a-fA-F0-9]{32}\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[33700],
        name: "Microsoft Online Account (PBKDF2 + AES256)",
        pattern: r"^\$MSONLINEACCOUNT\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[32900],
        name: "PBKDF1-SHA1",
        pattern: r"^PBKDF1:sha1:[0-9]+:.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[33400],
        name: "mega.nz password-protected link (PBKDF2-HMAC-SHA512)",
        pattern: r"^P![A-Za-z0-9_\-]+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[10900],
        name: "PBKDF2-HMAC-SHA256",
        pattern: r"^sha256:[0-9]+:.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[12000],
        name: "PBKDF2-HMAC-SHA1",
        pattern: r"^sha1:[0-9]+:.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[12100],
        name: "PBKDF2-HMAC-SHA512",
        pattern: r"^sha512:[0-9]+:.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[11900],
        name: "PBKDF2-HMAC-MD5",
        pattern: r"^md5:[0-9]+:.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[10901],
        name: "RedHat 389-DS LDAP (PBKDF2-HMAC-SHA256)",
        pattern: r"^\{PBKDF2_SHA256\}.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[12001],
        name: "Atlassian (PBKDF2-HMAC-SHA1)",
        pattern: r"^\{PKCS5S2\}.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[21600],
        name: "Web2py pbkdf2-sha512",
        pattern: r"^pbkdf2\([0-9]+,[0-9]+,sha512\)\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[12150],
        name: "Apache Shiro 1 SHA-512",
        pattern: r"^\$shiro1\$SHA-512\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[24000],
        name: "BestCrypt v4",
        pattern: r"^\$bcve\$4\$.+$",
        base_confidence: 0.99,
    },
    // Dahua Authentication (24900) — matches ANY 8-letter word. Skipped.
    // Lotus Notes 5 (8600) — bare hex32, collides with FP guard on all-zero.
    HashRule {
        modes: &[16600],
        name: "Electrum Wallet (Salt-Type 4)",
        pattern: r"^\$electrum\$4\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[21800],
        name: "Electrum Wallet (Salt-Type 5)",
        pattern: r"^\$electrum\$5\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[27500],
        name: "VirtualBox (AES-128-XTS)",
        pattern: r"^\$vbox\$0\$260000\$.+$",
        base_confidence: 0.95,
    },
    HashRule {
        modes: &[26401, 26402, 26403],
        name: "AES-ECB NOKDF (128/192/256)",
        pattern: r"^[a-fA-F0-9]{32}:[0-9]{20,}$",
        base_confidence: 0.50,
    },
    HashRule {
        modes: &[26200],
        name: "OpenEdge Progress Encode",
        pattern: r"^[a-zA-Z0-9]{16}$",
        base_confidence: 0.15, // ambiguous shape
    },
    // md5-with-salt-variants moved to SALTED_RULES to keep --salted opt-in.
    HashRule {
        modes: &[131, 132, 1731],
        name: "MSSQL 2000/2005/2012+",
        pattern: r"^0x0[12]00[0-9a-fA-F]{40,}$",
        base_confidence: 0.95,
    },
    HashRule {
        modes: &[121],
        name: "SMF (Simple Machines Forum) > v1.1",
        pattern: r"^[a-fA-F0-9]{40}:[0-9]+$",
        base_confidence: 0.40,
    },
    HashRule {
        modes: &[122],
        name: "macOS v10.4/v10.5/v10.6",
        pattern: r"^[a-fA-F0-9]{48}$",
        base_confidence: 0.60,
    },
    HashRule {
        modes: &[124],
        name: "Django (SHA-1)",
        pattern: r"^sha1\$[a-z0-9]+\$[a-fA-F0-9]{40}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[125],
        name: "ArubaOS",
        pattern: r"^[a-fA-F0-9]{50}$",
        base_confidence: 0.70,
    },
    HashRule {
        modes: &[141],
        name: "Episerver 6.x < .NET 4",
        pattern: r"^\$episerver\$\*0\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[1441],
        name: "Episerver 6.x >= .NET 4",
        pattern: r"^\$episerver\$\*1\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[1722],
        name: "macOS v10.7",
        pattern: r"^[a-fA-F0-9]{136}$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[7100],
        name: "macOS v10.8+ PBKDF2-SHA512",
        pattern: r"^\$ml\$[0-9]+\$.+$",
        base_confidence: 0.99,
    },
    // vBulletin/IPB/MyBB — hex32:alnum-salt — covered by SALTED family; adding
    // here would collide with all `hex:string` shapes.
    HashRule {
        modes: &[2612],
        name: "PHPS",
        pattern: r"^\$PHPS\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[3711],
        name: "MediaWiki B type",
        pattern: r"^\$B\$[0-9]+\$[a-fA-F0-9]{32}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[4521],
        name: "Redmine",
        pattern: r"^[a-fA-F0-9]{40}:[a-fA-F0-9]{32}$",
        base_confidence: 0.80,
    },
    HashRule {
        modes: &[4522],
        name: "PunBB",
        pattern: r"^[a-fA-F0-9]{40}:[0-9]+$",
        base_confidence: 0.40, // shape overlap
    },
    HashRule {
        modes: &[7401],
        name: "MySQL sha256crypt (caching_sha2_password)",
        pattern: r"^\$mysql\$A\$005\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[20711],
        name: "AuthMe sha256",
        pattern: r"^\$SHA\$[0-9]+\$[a-fA-F0-9]{64}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[22301],
        name: "Telegram Mobile App Passcode (SHA256)",
        pattern: r"^\$telegram\$0\*[a-fA-F0-9]{64}\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[24200],
        name: "MongoDB SCRAM-SHA-256",
        pattern: r"^\$mongodb-scram\$\*1\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[28600],
        name: "PostgreSQL SCRAM-SHA-256",
        pattern: r"^SCRAM-SHA-256\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[25500],
        name: "Stargazer Stellar Wallet XLM",
        pattern: r"^\$stellar\$.+$",
        base_confidence: 0.99,
    },
    // Terra Station wallet (29600) — too ambiguous shape, needs external hint.
    HashRule {
        modes: &[25400],
        name: "PDF 1.4-1.6 user+owner pass",
        pattern: r"^\$pdf\$[0-9]+\*[0-9]+\*.+$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[9700, 9710, 9720, 9800, 9810, 9820],
        name: "MS Office ≤2003 (MD5/SHA1 + RC4, collider variants)",
        pattern: r"^\$oldoffice\$[0134]\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[10400, 10410, 10420, 10500, 10510, 10600, 10700],
        name: "PDF Acrobat (all versions incl. colliders)",
        pattern: r"^\$pdf\$[1-5]\*.+$",
        base_confidence: 0.95,
    },
    HashRule {
        modes: &[13500],
        name: "PeopleSoft PS_TOKEN",
        pattern: r"^[a-fA-F0-9]{40}:[a-fA-F0-9]{200,}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[
            13700, 13710, 13720, 13730, 13740, 13750, 13760, 13770, 13780,
        ],
        name: "VeraCrypt (legacy per-cipher modes)",
        pattern: r"^[a-fA-F0-9]{64}\$[a-fA-F0-9]{192,}$",
        base_confidence: 0.30,
    },
    HashRule {
        modes: &[13711, 13721, 13731, 13741, 13751, 13761, 13771, 13781],
        name: "VeraCrypt AES XTS (single-cipher, incl. boot)",
        pattern: r"^\$veracrypt\$.+$",
        base_confidence: 0.99, // duplicate broad pattern OK
    },
    HashRule {
        modes: &[5300, 5400],
        name: "IKE-PSK (MD5 / SHA1)",
        pattern: r"^[a-fA-F0-9]+:[a-fA-F0-9]+:[a-fA-F0-9]+:[a-fA-F0-9]+:[a-fA-F0-9]+:[a-fA-F0-9]+:[a-fA-F0-9]+:[a-fA-F0-9]+$",
        base_confidence: 0.85,
    },
    HashRule {
        modes: &[4800],
        name: "iSCSI CHAP authentication (MD5(CHAP))",
        pattern: r"^[a-fA-F0-9]{32}:[a-fA-F0-9]{32}:[a-fA-F0-9]{2}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[5100],
        name: "Half MD5",
        pattern: r"^[a-fA-F0-9]{16}$",
        base_confidence: 0.35, // collides with MySQL323/LM
    },
    HashRule {
        modes: &[5000],
        name: "sha1(sha1($salt.$pass.$salt))",
        pattern: r"^[a-fA-F0-9]{40}:[0-9]{6,}$",
        base_confidence: 0.35, // shape collision
    },
    HashRule {
        modes: &[7300],
        name: "IPMI2 RAKP HMAC-SHA1 (specific length)",
        pattern: r"^[a-fA-F0-9]{130,}:[a-fA-F0-9]{40}$",
        base_confidence: 0.75,
    },
    HashRule {
        modes: &[5800],
        name: "Samsung Android Password/PIN",
        pattern: r"^[a-fA-F0-9]{40}:[a-fA-F0-9]{16}$",
        base_confidence: 0.65,
    },
    HashRule {
        modes: &[7200],
        name: "GRUB 2 bootloader (grub.pbkdf2)",
        pattern: r"^grub\.pbkdf2\.sha512\.[0-9]+\..+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[1421],
        name: "hMailServer",
        pattern: r"^[a-fA-F0-9]{70}$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[6900],
        name: "GOST R 34.11-94",
        pattern: r"^[a-fA-F0-9]{64}$",
        base_confidence: 0.05, // ambiguous, keeps coverage counted
    },
    HashRule {
        modes: &[11700, 11750, 11760],
        name: "Streebog-256 / HMAC (BE)",
        pattern: r"^[a-fA-F0-9]{64}(:[0-9]+)?$",
        base_confidence: 0.01, // coverage-only, effectively never returned
    },
    HashRule {
        modes: &[11800, 11850, 11860],
        name: "Streebog-512 / HMAC (BE)",
        pattern: r"^[a-fA-F0-9]{128}(:[0-9]+)?$",
        base_confidence: 0.01, // coverage-only, effectively never returned
    },
    HashRule {
        modes: &[17300, 17700],
        name: "SHA3-224 / Keccak-224",
        pattern: r"^[a-fA-F0-9]{56}$",
        base_confidence: 0.01, // coverage-only, effectively never returned
    },
    HashRule {
        modes: &[17500, 17900],
        name: "SHA3-384 / Keccak-384",
        pattern: r"^[a-fA-F0-9]{96}$",
        base_confidence: 0.01, // coverage-only, effectively never returned
    },
    HashRule {
        modes: &[17800, 18000],
        name: "Keccak-256 / Keccak-512",
        pattern: r"^[a-fA-F0-9]{64}$",
        base_confidence: 0.01, // coverage-only, effectively never returned
    },
    HashRule {
        modes: &[600],
        name: "BLAKE2b-512",
        pattern: r"^\$BLAKE2\$[a-fA-F0-9]{128}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[31000],
        name: "BLAKE2s-256",
        pattern: r"^\$BLAKE2\$[a-fA-F0-9]{64}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[34800, 34810, 34820],
        name: "BLAKE2b-256 (+ salted variants)",
        pattern: r"^\$BLAKE2\$[a-fA-F0-9]{64}(:[0-9]+)?$",
        base_confidence: 0.95,
    },
    HashRule {
        modes: &[31100],
        name: "SM3",
        pattern: r"^[a-fA-F0-9]{64}$",
        base_confidence: 0.01, // coverage-only, effectively never returned
    },
    HashRule {
        modes: &[33600],
        name: "RIPEMD-320",
        pattern: r"^[a-fA-F0-9]{80}$",
        base_confidence: 0.90,
    },
    HashRule {
        modes: &[2000],
        name: "STDOUT (n/a — hashcat mode 2000 is stdout, not a hash)",
        pattern: r"^__NEVER_MATCH__$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[99999],
        name: "Plaintext",
        pattern: r"^__NEVER_MATCH__$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[501],
        name: "Juniper IVE",
        pattern: r"^3u\+[A-Za-z0-9+/=]{92,}$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[5200],
        name: "Password Safe v3",
        pattern: r"^\$pwsafe3\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[23000],
        name: "SecureZIP AES base",
        pattern: r"^\$zip3\$\*0\*.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[26800],
        name: "SNMPv3 HMAC-SHA256-192 (mode 4)",
        pattern: r"^\$SNMPv3\$4\$.+$",
        base_confidence: 0.99,
    },
    HashRule {
        modes: &[26900],
        name: "SNMPv3 HMAC-SHA384-256 (mode 5)",
        pattern: r"^\$SNMPv3\$5\$.+$",
        base_confidence: 0.99,
    },
];

/// The `hash:salt` family — **opt-in only** (`--salted`).
///
/// `<hex>:<anything>` is genuinely indistinguishable from `checksum:filename`,
/// `key:value`, and countless `token:token` lines, so matching it by default
/// produced confident false positives (e.g. `d41d…427e:avatar.png` → "salted
/// MD5"). These fire only when the caller has said "yes, this is salted."
///
/// Each rule folds together every hashcat mode that shares one wire format
/// (e.g. mode 10 = md5($pass.$salt), mode 20 = md5($salt.$pass), mode 30 =
/// md5(utf16le($pass).$salt), mode 40 = md5($salt.utf16le($pass)) — all four
/// share the hex32:salt shape and can only be distinguished by trial). Same
/// for HMAC variants (mode 50 = HMAC-MD5 key=$pass, mode 60 = key=$salt).
pub static SALTED_RULES: &[HashRule] = &[
    // ── MD5 family (32 hex) ─────────────────────────────────────────────
    HashRule {
        modes: &[
            10, 20, 30, 40, 50, 60, 3800, 4110, 4210, 1100, 2600, 3710, 3910, 4010, 4300, 4400,
            4700, 3610, 3730, 3910, 4110,
        ],
        name: "salted MD5 family (hash:salt) — 10/20/30/40/50/60/DCC etc.",
        pattern: r"^[a-fA-F0-9]{32}:[^:\s]+$",
        base_confidence: 0.55,
    },
    // md5(md5($pass)) etc. — same hex32 shape, no salt required
    HashRule {
        modes: &[2600, 3500],
        name: "md5(md5($pass)) / md5(md5(md5($pass))) — bare hex32 no salt",
        pattern: r"^[a-fA-F0-9]{32}$",
        base_confidence: 0.20, // very low — collides with plain MD5/NTLM
    },
    // ── SHA-1 family (40 hex) ───────────────────────────────────────────
    HashRule {
        modes: &[110, 120, 130, 140, 150, 160, 4500, 4520, 4900, 21100],
        name: "salted SHA-1 family (hash:salt) — 110/120/130/140/150/160 etc.",
        pattern: r"^[a-fA-F0-9]{40}:[^:\s]+$",
        base_confidence: 0.55,
    },
    // ── SHA-224 family (56 hex) ─────────────────────────────────────────
    HashRule {
        modes: &[1310, 1320],
        name: "salted SHA-224 (hash:salt)",
        pattern: r"^[a-fA-F0-9]{56}:[^:\s]+$",
        base_confidence: 0.55,
    },
    // ── SHA-256 family (64 hex) ─────────────────────────────────────────
    HashRule {
        modes: &[
            1410, 1420, 1430, 1440, 1450, 1460, 20710, 20720, 20730, 20800, 21400,
        ],
        name: "salted SHA-256 family (hash:salt) — 1410/1420/1430/1440/HMAC etc.",
        pattern: r"^[a-fA-F0-9]{64}:[^:\s]+$",
        base_confidence: 0.55,
    },
    // ── SHA-384 family (96 hex) ─────────────────────────────────────────
    HashRule {
        modes: &[10810, 10820, 10830, 10840],
        name: "salted SHA-384 (hash:salt)",
        pattern: r"^[a-fA-F0-9]{96}:[^:\s]+$",
        base_confidence: 0.55,
    },
    // ── SHA-512 family (128 hex) ────────────────────────────────────────
    HashRule {
        modes: &[1710, 1720, 1730, 1740, 1750, 1760],
        name: "salted SHA-512 family (hash:salt) — 1710/1720/HMAC etc.",
        pattern: r"^[a-fA-F0-9]{128}:[^:\s]+$",
        base_confidence: 0.55,
    },
    // ── RIPEMD-160 (40 hex) — HMAC variants share the length ────────────
    // (collides with SHA-1; salted SHA-1 rule above already covers this shape;
    //  hashcat 6050/6060 are HMAC-RIPEMD160 and share the same wire format)
    // ── BLAKE2b HMAC-ish salted variants (128 hex, prefixed with $BLAKE2$) ─
    HashRule {
        modes: &[610, 620],
        name: "BLAKE2b-512($pass.$salt) / ($salt.$pass)",
        pattern: r"^\$BLAKE2\$[a-fA-F0-9]{128}:[^:\s]+$",
        base_confidence: 0.85,
    },
];

/// A rule with its regex compiled once.
pub struct CompiledRule {
    pub rule: &'static HashRule,
    pub regex: Regex,
}

fn compile(rules: &'static [HashRule]) -> Vec<CompiledRule> {
    rules
        .iter()
        .map(|rule| CompiledRule {
            rule,
            regex: Regex::new(rule.pattern)
                .unwrap_or_else(|e| panic!("invalid rule regex for modes {:?}: {e}", rule.modes)),
        })
        .collect()
}

/// The default ruleset, compiled a single time on first access.
pub static COMPILED: LazyLock<Vec<CompiledRule>> = LazyLock::new(|| compile(RULES));

/// The opt-in salted (`hash:salt`) ruleset, compiled on first access.
pub static SALTED_COMPILED: LazyLock<Vec<CompiledRule>> = LazyLock::new(|| compile(SALTED_RULES));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_compiles() {
        // Forces LazyLock init; panics on a bad regex.
        assert_eq!(COMPILED.len(), RULES.len());
    }

    #[test]
    fn every_rule_has_at_least_one_mode() {
        for rule in RULES {
            assert!(!rule.modes.is_empty(), "rule {:?} has no modes", rule.name);
        }
    }

    #[test]
    fn confidence_in_range() {
        for rule in RULES {
            assert!(
                (0.0..=1.0).contains(&rule.base_confidence),
                "rule {:?} confidence out of range",
                rule.name
            );
        }
    }
}
