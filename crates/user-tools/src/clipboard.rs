//! Clipboard hijack heuristics. The OS-specific listener (AddClipboardFormatListener on
//! Windows, polling on X11/Wayland) feeds every new clipboard text into `ClipboardGuard`.

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wallet {
    Bitcoin,
    Ethereum,
    Litecoin,
    Monero,
    Tron,
    Solana,
}

impl Wallet {
    pub fn label(self) -> &'static str {
        match self {
            Wallet::Bitcoin => "Bitcoin",
            Wallet::Ethereum => "Ethereum",
            Wallet::Litecoin => "Litecoin",
            Wallet::Monero => "Monero",
            Wallet::Tron => "Tron",
            Wallet::Solana => "Solana",
        }
    }
}

fn is_base58(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_alphanumeric() && !matches!(c, '0' | 'O' | 'I' | 'l'))
}

fn is_bech32(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_digit() || (c.is_ascii_lowercase() && !matches!(c, 'b' | 'i' | 'o')) || c == '1')
}

pub fn classify_wallet(text: &str) -> Option<Wallet> {
    let t = text.trim();
    if t.contains(char::is_whitespace) || t.len() < 26 || t.len() > 106 {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x") {
        return (hex.len() == 40 && hex.chars().all(|c| c.is_ascii_hexdigit())).then_some(Wallet::Ethereum);
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("bc1") && (42..=62).contains(&t.len()) && is_bech32(&lower[3..]) {
        return Some(Wallet::Bitcoin);
    }
    if lower.starts_with("ltc1") && (43..=63).contains(&t.len()) && is_bech32(&lower[4..]) {
        return Some(Wallet::Litecoin);
    }
    if !is_base58(t) {
        return None;
    }
    let first = t.chars().next()?;
    match (first, t.len()) {
        ('1' | '3', 26..=35) => Some(Wallet::Bitcoin),
        ('L' | 'M', 26..=34) => Some(Wallet::Litecoin),
        ('T', 34) => Some(Wallet::Tron),
        ('4' | '8', 95 | 106) => Some(Wallet::Monero),
        (_, 32..=44) => Some(Wallet::Solana),
        _ => None,
    }
}

/// Looks like a generated secret rather than prose, a path, a URL or code.
pub fn looks_like_password(text: &str) -> bool {
    let t = text.trim();
    let n = t.chars().count();
    if !(8..=128).contains(&n) || t.contains(char::is_whitespace) || t != text {
        return false;
    }
    if t.contains("://") || t.starts_with('/') || t.contains('\\') || t.contains('@') && t.contains('.') {
        return false;
    }
    if classify_wallet(t).is_some() {
        return false;
    }
    let classes = [
        t.chars().any(|c| c.is_ascii_lowercase()),
        t.chars().any(|c| c.is_ascii_uppercase()),
        t.chars().any(|c| c.is_ascii_digit()),
        t.chars().any(|c| c.is_ascii_punctuation()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    classes >= 3
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardAlert {
    /// A wallet address was replaced by a different address of the same currency
    /// almost immediately — the signature of clipper malware.
    AddressSwapped { wallet: Wallet, original: String, replacement: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Alert(ClipboardAlert),
    /// Clear the clipboard at the given instant if it still holds the same text.
    ScheduleClear(Instant),
}

pub struct ClipboardGuard {
    last: Option<(String, Instant)>,
    swap_window: Duration,
    clear_after: Duration,
    auto_clear: bool,
}

impl ClipboardGuard {
    pub fn new(auto_clear: bool) -> Self {
        Self { last: None, swap_window: Duration::from_millis(1500), clear_after: Duration::from_secs(30), auto_clear }
    }

    pub fn set_auto_clear(&mut self, on: bool) {
        self.auto_clear = on;
    }

    pub fn observe(&mut self, text: &str, at: Instant) -> Action {
        let previous = self.last.replace((text.to_string(), at));
        if let Some((prev, when)) = previous {
            if prev != text && at.duration_since(when) <= self.swap_window {
                if let (Some(a), Some(b)) = (classify_wallet(&prev), classify_wallet(text)) {
                    if a == b {
                        return Action::Alert(ClipboardAlert::AddressSwapped {
                            wallet: a,
                            original: prev.trim().to_string(),
                            replacement: text.trim().to_string(),
                        });
                    }
                }
            }
        }
        if self.auto_clear && looks_like_password(text) {
            return Action::ScheduleClear(at + self.clear_after);
        }
        Action::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_wallets() {
        assert_eq!(classify_wallet("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), Some(Wallet::Bitcoin));
        assert_eq!(classify_wallet("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"), Some(Wallet::Bitcoin));
        assert_eq!(classify_wallet("0x52908400098527886E0F7030069857D2E4169EE7"), Some(Wallet::Ethereum));
        assert_eq!(classify_wallet("hello world"), None);
        assert_eq!(classify_wallet("https://example.com/some/long/path/here"), None);
    }

    #[test]
    fn detects_swap_and_passwords() {
        let mut g = ClipboardGuard::new(true);
        let t0 = Instant::now();
        assert_eq!(g.observe("0x52908400098527886E0F7030069857D2E4169EE7", t0), Action::None);
        let swapped = g.observe("0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe", t0 + Duration::from_millis(120));
        assert!(matches!(swapped, Action::Alert(ClipboardAlert::AddressSwapped { wallet: Wallet::Ethereum, .. })));
        let later = g.observe("0x52908400098527886E0F7030069857D2E4169EE7", t0 + Duration::from_secs(10));
        assert_eq!(later, Action::None);

        assert!(looks_like_password("hT7#kq9!Lm2$"));
        assert!(!looks_like_password("just some words"));
        assert!(!looks_like_password("/usr/local/bin"));
        assert!(matches!(g.observe("hT7#kq9!Lm2$", t0 + Duration::from_secs(20)), Action::ScheduleClear(_)));
    }
}
