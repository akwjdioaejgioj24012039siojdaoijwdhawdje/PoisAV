//! Bait templates: the kinds of decoy file and how their fake contents are generated.
//!
//! Every value in a decoy is invented at runtime from the RNG. Nothing here is a real
//! secret, and the generated text deliberately avoids formats that secret scanners
//! look for (cloud access keys, private key headers and so on).

use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

/// The kinds of bait file PoisAV can plant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecoyKind {
    /// A plain list of website logins.
    Passwords,
    /// A spreadsheet of bank accounts.
    BankAccounts,
    /// A note holding a wallet recovery phrase.
    CryptoWalletSeed,
    /// Notes for a tax return.
    TaxReturnNotes,
    /// A note about server access.
    SshKeysBackup,
    /// VPN login details.
    VpnCredentials,
    /// A customer list.
    ClientList,
    /// Two-factor recovery codes.
    RecoveryCodes,
    /// Payroll figures.
    Payroll,
    /// Scanned-ID notes.
    PassportDetails,
}

impl DecoyKind {
    /// Every kind, in a fixed order.
    pub const ALL: [DecoyKind; 10] = [
        DecoyKind::Passwords,
        DecoyKind::BankAccounts,
        DecoyKind::CryptoWalletSeed,
        DecoyKind::TaxReturnNotes,
        DecoyKind::SshKeysBackup,
        DecoyKind::VpnCredentials,
        DecoyKind::ClientList,
        DecoyKind::RecoveryCodes,
        DecoyKind::Payroll,
        DecoyKind::PassportDetails,
    ];

    /// File extension for this kind, without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            DecoyKind::BankAccounts | DecoyKind::ClientList | DecoyKind::Payroll => "csv",
            _ => "txt",
        }
    }

    /// Base names to pick from (without prefix or extension).
    pub fn name_pool(self) -> &'static [&'static str] {
        match self {
            DecoyKind::Passwords => &["passwords", "logins", "my_passwords", "password_list"],
            DecoyKind::BankAccounts => &["bank_accounts", "accounts", "banking_details"],
            DecoyKind::CryptoWalletSeed => &["crypto_wallet_seed", "wallet_backup", "seed_phrase"],
            DecoyKind::TaxReturnNotes => &["tax_return_notes", "taxes", "tax_documents"],
            DecoyKind::SshKeysBackup => &["ssh_keys_backup", "server_access", "ssh_notes"],
            DecoyKind::VpnCredentials => &["vpn_credentials", "vpn_login", "remote_access"],
            DecoyKind::ClientList => &["client_list", "customers", "client_contacts"],
            DecoyKind::RecoveryCodes => &["recovery_codes", "backup_codes", "2fa_codes"],
            DecoyKind::Payroll => &["payroll", "salaries", "payroll_export"],
            DecoyKind::PassportDetails => {
                &["passport_details", "id_documents", "passport_scan_notes"]
            }
        }
    }

    /// Generates fake contents for this kind. `token` is embedded so the file can be
    /// recognised later.
    pub fn render<R: Rng + ?Sized>(self, rng: &mut R, token: &str) -> String {
        match self {
            DecoyKind::Passwords => {
                let mut s = String::from("Website logins - keep private\n\n");
                for site in pick_n(rng, SITES, 6) {
                    s += &format!(
                        "{site}\n  user: {}\n  password: {}\n\n",
                        email(rng),
                        password(rng)
                    );
                }
                s + &format!("ref {token}\n")
            }
            DecoyKind::BankAccounts => {
                let mut s = String::from("bank,account_holder,iban,balance,ref\n");
                for bank in pick_n(rng, BANKS, 4) {
                    s += &format!(
                        "{bank},{},{},{}.{:02},{token}\n",
                        full_name(rng),
                        iban(rng),
                        rng.gen_range(200..90_000),
                        rng.gen_range(0..100)
                    );
                }
                s
            }
            DecoyKind::CryptoWalletSeed => {
                let words: Vec<&str> = (0..12).map(|_| *SEED_WORDS.choose(rng).unwrap()).collect();
                format!(
                    "Wallet backup - DO NOT LOSE\n\nRecovery words:\n{}\n\nWallet PIN: {}\nBackup id: {token}\n",
                    words.join(" "),
                    digits(rng, 6)
                )
            }
            DecoyKind::TaxReturnNotes => format!(
                "Tax return notes\n\nTaxpayer: {}\nTax ID: {}-{}-{}\nGross income: {}\nRefund expected: {}\nPortal password: {}\nFile ref: {token}\n",
                full_name(rng),
                digits(rng, 3),
                digits(rng, 2),
                digits(rng, 4),
                rng.gen_range(30_000..180_000),
                rng.gen_range(100..4_000),
                password(rng)
            ),
            DecoyKind::SshKeysBackup => {
                let mut s = String::from("Server access notes\n\n");
                for host in pick_n(rng, HOSTS, 3) {
                    s += &format!(
                        "host: {host}\n  user: {}\n  key passphrase: {}\n  fingerprint: {}\n\n",
                        username(rng),
                        password(rng),
                        hex_string(rng, 32)
                    );
                }
                s + &format!("notes id {token}\n")
            }
            DecoyKind::VpnCredentials => format!(
                "VPN access\n\nServer: vpn.{}\nUsername: {}\nPassword: {}\nShared secret: {}\nRef: {token}\n",
                pick_n(rng, DOMAINS, 1)[0],
                username(rng),
                password(rng),
                password(rng)
            ),
            DecoyKind::ClientList => {
                let mut s = String::from("name,company,email,phone,contract_value,ref\n");
                for company in pick_n(rng, COMPANIES, 6) {
                    s += &format!(
                        "{},{company},{},+1 555 {} {},{},{token}\n",
                        full_name(rng),
                        email(rng),
                        digits(rng, 3),
                        digits(rng, 4),
                        rng.gen_range(5_000..250_000)
                    );
                }
                s
            }
            DecoyKind::RecoveryCodes => {
                let mut s = format!(
                    "Two-factor recovery codes for {}\nEach code works once.\n\n",
                    email(rng)
                );
                for _ in 0..10 {
                    s += &format!("{}-{}\n", digits(rng, 4), digits(rng, 4));
                }
                s + &format!("\nid {token}\n")
            }
            DecoyKind::Payroll => {
                let mut s = String::from("employee,employee_id,bank_iban,monthly_gross,ref\n");
                for _ in 0..6 {
                    s += &format!(
                        "{},E{},{},{},{token}\n",
                        full_name(rng),
                        digits(rng, 5),
                        iban(rng),
                        rng.gen_range(2_500..12_000)
                    );
                }
                s
            }
            DecoyKind::PassportDetails => format!(
                "ID documents\n\nName: {}\nPassport no: {}{}\nExpiry: 20{}-{:02}-{:02}\nDriver licence: {}\nRef: {token}\n",
                full_name(rng),
                (b'A' + rng.gen_range(0..26)) as char,
                digits(rng, 8),
                rng.gen_range(27..35),
                rng.gen_range(1..13),
                rng.gen_range(1..29),
                digits(rng, 9)
            ),
        }
    }
}

const FIRST: &[&str] = &[
    "alex", "sam", "jordan", "taylor", "morgan", "casey", "riley", "jamie", "chris", "dana",
    "robin", "kim", "lee", "pat", "drew", "quinn",
];
const LAST: &[&str] = &[
    "smith", "garcia", "nguyen", "patel", "kowalski", "muller", "rossi", "tanaka", "silva",
    "okafor", "larsen", "dubois", "novak", "khan", "reyes", "walsh",
];
const MAIL: &[&str] = &[
    "example.com",
    "example.net",
    "example.org",
    "mail.example.com",
];
const DOMAINS: &[&str] = &[
    "example.com",
    "example.net",
    "corp.example.org",
    "office.example.com",
];
const SITES: &[&str] = &[
    "Email",
    "Online banking",
    "Shopping",
    "Streaming",
    "Work portal",
    "Cloud storage",
    "Phone carrier",
    "Utilities",
    "Insurance",
    "Social media",
];
const BANKS: &[&str] = &[
    "First Example Bank",
    "Example Savings",
    "Northwind Credit Union",
    "Contoso Bank",
    "Fabrikam Trust",
    "Sample Federal",
];
const HOSTS: &[&str] = &[
    "build-01.internal",
    "db-main.internal",
    "backup.internal",
    "web-02.internal",
    "files.internal",
    "git.internal",
];
const COMPANIES: &[&str] = &[
    "Contoso Ltd",
    "Fabrikam Inc",
    "Northwind Traders",
    "Adventure Works",
    "Tailspin Toys",
    "Wide World Importers",
    "Litware",
    "Proseware",
    "Woodgrove",
    "Alpine Ski House",
];
const SEED_WORDS: &[&str] = &[
    "orbit", "maple", "candle", "river", "silver", "thunder", "garden", "pilot", "rocket",
    "velvet", "harbor", "copper", "lantern", "meadow", "falcon", "glacier", "pepper", "canyon",
    "violet", "anchor", "summit", "ember", "willow", "marble", "comet", "timber", "crystal",
    "breeze", "saddle", "puzzle", "jungle", "oyster",
];

fn pick_n<'a, R: Rng + ?Sized>(rng: &mut R, pool: &'a [&'a str], n: usize) -> Vec<&'a str> {
    pool.choose_multiple(rng, n).copied().collect()
}

fn digits<R: Rng + ?Sized>(rng: &mut R, n: usize) -> String {
    (0..n)
        .map(|_| char::from(b'0' + rng.gen_range(0..10)))
        .collect()
}

fn hex_string<R: Rng + ?Sized>(rng: &mut R, bytes: usize) -> String {
    let buf: Vec<u8> = (0..bytes).map(|_| rng.gen()).collect();
    hex::encode(buf)
}

fn full_name<R: Rng + ?Sized>(rng: &mut R) -> String {
    format!(
        "{} {}",
        capitalize(FIRST.choose(rng).unwrap()),
        capitalize(LAST.choose(rng).unwrap())
    )
}

fn username<R: Rng + ?Sized>(rng: &mut R) -> String {
    format!(
        "{}.{}{}",
        FIRST.choose(rng).unwrap(),
        LAST.choose(rng).unwrap(),
        rng.gen_range(1..99)
    )
}

fn email<R: Rng + ?Sized>(rng: &mut R) -> String {
    format!("{}@{}", username(rng), MAIL.choose(rng).unwrap())
}

fn password<R: Rng + ?Sized>(rng: &mut R) -> String {
    const CHARS: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%&*?";
    let len = rng.gen_range(10..17);
    (0..len)
        .map(|_| char::from(*CHARS.choose(rng).unwrap()))
        .collect()
}

/// An IBAN-shaped string. The check digits are random, so it is not a valid IBAN.
fn iban<R: Rng + ?Sized>(rng: &mut R) -> String {
    const COUNTRIES: &[&str] = &["DE", "FR", "NL", "ES", "IT", "GB"];
    format!(
        "{}{}{}",
        COUNTRIES.choose(rng).unwrap(),
        digits(rng, 2),
        digits(rng, 18)
    )
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn every_kind_embeds_the_token() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        for kind in DecoyKind::ALL {
            let text = kind.render(&mut rng, "feedfacecafebeef");
            assert!(text.contains("feedfacecafebeef"), "{kind:?} lost the token");
            assert!(!text.contains("BEGIN"), "{kind:?} looks like a key block");
        }
    }
}
