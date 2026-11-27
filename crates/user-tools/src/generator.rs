use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

const LOWER: &str = "abcdefghijkmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &str = "23456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/";
const AMBIGUOUS_LOWER: &str = "l";
const AMBIGUOUS_UPPER: &str = "IO";
const AMBIGUOUS_DIGITS: &str = "01";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneratorOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: true }
    }
}

/// Generates a password from the OS CSPRNG with at least one character from every
/// selected class, using unbiased sampling.
pub fn generate(opts: &GeneratorOptions) -> String {
    let mut classes: Vec<String> = Vec::new();
    let pick = |base: &str, extra: &str| -> String {
        if opts.avoid_ambiguous {
            base.to_string()
        } else {
            format!("{base}{extra}")
        }
    };
    if opts.lowercase {
        classes.push(pick(LOWER, AMBIGUOUS_LOWER));
    }
    if opts.uppercase {
        classes.push(pick(UPPER, AMBIGUOUS_UPPER));
    }
    if opts.digits {
        classes.push(pick(DIGITS, AMBIGUOUS_DIGITS));
    }
    if opts.symbols {
        classes.push(SYMBOLS.to_string());
    }
    if classes.is_empty() {
        classes.push(LOWER.to_string());
    }
    let length = opts.length.clamp(classes.len().max(8), 256);
    let pool: Vec<char> = classes.iter().flat_map(|c| c.chars()).collect();
    let mut rng = OsRng;
    let mut out: Vec<char> = classes
        .iter()
        .map(|c| {
            let chars: Vec<char> = c.chars().collect();
            chars[rng.gen_range(0..chars.len())]
        })
        .collect();
    while out.len() < length {
        out.push(pool[rng.gen_range(0..pool.len())]);
    }
    out.shuffle(&mut rng);
    out.into_iter().collect()
}

/// Rough strength estimate in bits (length × log2 of the effective alphabet).
pub fn entropy_bits(password: &str) -> f64 {
    let mut alphabet = 0u32;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        alphabet += 26;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        alphabet += 26;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        alphabet += 10;
    }
    if password.chars().any(|c| c.is_ascii_punctuation()) {
        alphabet += 32;
    }
    if !password.is_ascii() {
        alphabet += 100;
    }
    if alphabet == 0 {
        return 0.0;
    }
    password.chars().count() as f64 * f64::from(alphabet).log2()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_every_class() {
        for _ in 0..200 {
            let p = generate(&GeneratorOptions { length: 12, ..Default::default() });
            assert_eq!(p.chars().count(), 12);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| SYMBOLS.contains(c)));
            assert!(!p.contains(['0', 'O', 'I', 'l', '1']));
        }
        assert!(entropy_bits(&generate(&GeneratorOptions::default())) > 140.0);
    }
}
