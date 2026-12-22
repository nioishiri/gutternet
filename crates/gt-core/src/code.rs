//! Human-readable pairing codes: `<6 digits>-<8 BIP39 English words>`.

use std::fmt;

use bip39::Language;
use rand::Rng;
use rand::rngs::OsRng;

use crate::{CoreError, Result};

const NAMEPLATE_DIGITS: usize = 6;
const WORD_COUNT: usize = 8;

/// A pairing code consisting of a six-digit nameplate and eight BIP39 words.
///
/// The nameplate may be shared with the relay; the eight words are the secret
/// SPAKE2 password and must never be sent to the relay.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingCode {
    nameplate: String,
    words: Vec<String>,
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the secret words.
        f.debug_struct("PairingCode")
            .field("nameplate", &self.nameplate)
            .field("words", &"<redacted>")
            .finish()
    }
}

/// Generate a fresh random pairing code.
///
/// The nameplate is a random six-digit string (leading zeros allowed) and the
/// words are eight independent draws from the BIP39 English wordlist.
pub fn generate_pairing_code() -> Result<PairingCode> {
    let mut rng = OsRng;
    let value: u32 = rng.gen_range(0..1_000_000);
    let nameplate = format!("{value:0width$}", width = NAMEPLATE_DIGITS);

    let list = Language::English.word_list();
    let words = (0..WORD_COUNT)
        .map(|_| {
            let idx = rng.gen_range(0..list.len());
            list[idx].to_string()
        })
        .collect();

    Ok(PairingCode { nameplate, words })
}

/// Parse and normalize a pairing code.
///
/// Input is lowercased and split on any whitespace or hyphen. The first token
/// must be exactly six ASCII digits followed by exactly eight BIP39 English
/// words.
pub fn parse_pairing_code(input: &str) -> Result<PairingCode> {
    let normalized = input.trim().to_lowercase();
    let tokens: Vec<&str> = normalized
        .split(|c: char| c.is_whitespace() || c == '-')
        .filter(|s| !s.is_empty())
        .collect();

    if tokens.is_empty() {
        return Err(CoreError::InvalidCode("empty pairing code".into()));
    }

    let nameplate = tokens[0];
    if nameplate.len() != NAMEPLATE_DIGITS || !nameplate.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::InvalidCode(
            "nameplate must be exactly 6 digits".into(),
        ));
    }

    let words = &tokens[1..];
    if words.len() != WORD_COUNT {
        return Err(CoreError::InvalidCode(format!(
            "expected {WORD_COUNT} words, got {}",
            words.len()
        )));
    }

    let list = Language::English.word_list();
    for word in words {
        if list.binary_search(word).is_err() {
            return Err(CoreError::InvalidCode(format!(
                "word is not in the BIP39 English wordlist: {word}"
            )));
        }
    }

    Ok(PairingCode {
        nameplate: nameplate.to_string(),
        words: words.iter().map(|w| (*w).to_string()).collect(),
    })
}

impl PairingCode {
    /// The six-digit nameplate (relay slot).
    #[must_use]
    pub fn nameplate(&self) -> &str {
        &self.nameplate
    }

    /// The eight secret BIP39 words.
    #[must_use]
    pub fn words(&self) -> &[String] {
        &self.words
    }

    /// Canonical display form: `NNNNNN-w1-w2-...-w8`.
    #[must_use]
    pub fn display(&self) -> String {
        format!("{}-{}", self.nameplate, self.secret_phrase())
    }

    /// The relay-visible slot (same as the nameplate).
    #[must_use]
    pub fn slot(&self) -> &str {
        &self.nameplate
    }

    /// The secret phrase `w1-w2-...-w8`.
    #[must_use]
    pub fn secret_phrase(&self) -> String {
        self.words.join("-")
    }

    /// SPAKE2 password bytes per protocol section 3.
    #[must_use]
    pub(crate) fn pake_password(&self) -> Vec<u8> {
        format!(
            "gutternet-pake-v1:{}:{}",
            self.nameplate,
            self.secret_phrase()
        )
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_code() {
        let code = generate_pairing_code().unwrap();
        assert_eq!(code.nameplate().len(), 6);
        assert!(code.nameplate().bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(code.words().len(), 8);
        assert_eq!(code.slot(), code.nameplate());
        assert_eq!(code.secret_phrase(), code.words().join("-"));
        assert_eq!(
            code.display(),
            format!("{}-{}", code.nameplate(), code.secret_phrase())
        );
        let reparsed = parse_pairing_code(&code.display()).unwrap();
        assert_eq!(code, reparsed);
    }

    #[test]
    fn accepts_leading_zero_nameplate() {
        let code = parse_pairing_code(
            "000000 abandon abandon abandon abandon abandon abandon abandon abandon",
        )
        .unwrap();
        assert_eq!(code.nameplate(), "000000");
        assert_eq!(code.words().len(), 8);
    }

    #[test]
    fn normalizes_case_and_separators() {
        let a = parse_pairing_code(
            " 123456-AbAnDoN-ability  able   about-above absent absorb abstract ",
        )
        .unwrap();
        let b =
            parse_pairing_code("123456 abandon ability able about above absent absorb abstract")
                .unwrap();
        assert_eq!(a, b);
        assert_eq!(a.nameplate(), "123456");
        assert_eq!(a.words()[0], "abandon");
    }

    #[test]
    fn rejects_invalid_codes() {
        let good_words = "abandon abandon abandon abandon abandon abandon abandon abandon";
        assert!(parse_pairing_code("").is_err());
        assert!(parse_pairing_code("12345").is_err());
        assert!(parse_pairing_code(&format!("123456a {good_words}")).is_err());
        assert!(parse_pairing_code(&format!("12345 {good_words}")).is_err());
        assert!(parse_pairing_code(&format!("1234567 {good_words}")).is_err());
        assert!(parse_pairing_code(&format!("12a456 {good_words}")).is_err());
        assert!(
            parse_pairing_code("123456 abandon abandon abandon abandon abandon abandon abandon")
                .is_err()
        );
        assert!(parse_pairing_code(&format!("123456 {good_words} abandon")).is_err());
        assert!(
            parse_pairing_code(
                "123456 abandon abandon abandon abandon abandon abandon abandon notaword"
            )
            .is_err()
        );
        // BIP39 word in wrong case is normalized, but a non-word fails.
        assert!(
            parse_pairing_code(
                "123456-ZZZZ-abandon-abandon-abandon-abandon-abandon-abandon-abandon"
            )
            .is_err()
        );
    }

    #[test]
    fn debug_redacts_words() {
        let code =
            parse_pairing_code("123456 abandon ability able about above absent absorb abstract")
                .unwrap();
        let debug = format!("{code:?}");
        assert!(debug.contains("123456"));
        assert!(!debug.contains("abandon"));
        assert!(!debug.contains("abstract"));
    }
}
