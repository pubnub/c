//! The price setup of Cursor, which declares no price source.
use harness_core::extensions::{PriceSetup, PriceSource};

/// The price setup of Cursor, which the cost section of an outcome reads.
pub struct Prices;
/// The price setup of Cursor: no price page, so its models are `no-price-source`.
pub static PRICES: Prices = Prices;

impl PriceSetup for Prices {
    fn client(&self) -> &'static str {
        "cursor"
    }
    fn source(&self) -> Option<PriceSource> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_declares_no_source() {
        assert_eq!(PRICES.client(), "cursor");
        // The contrast: Cursor is the one client without a page, not the setups in general.
        assert!(
            harness_client_claude::PRICES.source().is_some(),
            "cursor must have no source: the contrast, the source of claude-code, is missing"
        );
        assert!(
            PRICES.source().is_none(),
            "cursor must have no source: a source was declared"
        );
    }
}
