//! The price source of Claude Code: the Anthropic platform pricing page.
use harness_core::extensions::{Page, PageRow, PriceSetup, PriceSource, Rates};
use harness_core::price::{parse_price_cell, tables, Cell};

/// The price setup of Claude Code, which the cost section of an outcome reads.
pub struct Prices;
/// The price setup of Claude Code.
pub static PRICES: Prices = Prices;

impl PriceSetup for Prices {
    fn client(&self) -> &'static str {
        "claude-code"
    }
    fn source(&self) -> Option<PriceSource> {
        Some(PriceSource {
            provider: "Anthropic platform list prices",
            url: "https://platform.claude.com/docs/en/about-claude/pricing.md",
            parse,
        })
    }
}

/// Read the first table under `## Model pricing` of the Anthropic pricing page by its header
/// names. A page without that table, or without one of the five price columns, is not readable.
/// A row with a cell that is not a price is not valid.
pub(crate) fn parse(page: &str) -> Page {
    let unreadable = Page {
        readable: false,
        rows: Vec::new(),
    };
    let lines: Vec<&str> = page.lines().collect();
    let Some(start) = lines.iter().position(|l| l.trim() == "## Model pricing") else {
        return unreadable;
    };
    let after = &lines[start + 1..];
    let end = after
        .iter()
        .position(|l| l.starts_with("## "))
        .unwrap_or(after.len());
    let found = tables(&after[..end]);
    let Some((header, body)) = found.first().and_then(|table| table.split_first()) else {
        return unreadable;
    };
    let column = |name: &str| header.iter().position(|c| c.eq_ignore_ascii_case(name));
    let (Some(input), Some(short), Some(long), Some(read), Some(output)) = (
        column("Base input tokens"),
        column("5m cache writes"),
        column("1h cache writes"),
        column("Cache hits and refreshes"),
        column("Output tokens"),
    ) else {
        return unreadable;
    };
    let rows = body
        .iter()
        .filter_map(|cells| {
            let name = cells.first()?.clone();
            let cell = |at: usize| cells.get(at).map_or(Cell::Invalid, |c| parse_price_cell(c));
            let all = [
                cell(input),
                cell(output),
                cell(read),
                cell(short),
                cell(long),
            ];
            Some(PageRow {
                name,
                rates: Rates {
                    input: all[0].value(),
                    output: all[1].value(),
                    cache_read: all[2].value(),
                    cache_write_short: all[3].value(),
                    cache_write_long: all[4].value(),
                },
                valid: !all.iter().any(|c| c.is_invalid()),
            })
        })
        .collect();
    Page {
        readable: true,
        rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trimmed copy of the table of the real page, and the section after it.
    const PAGE: &str = "\
# Pricing

Prices are in USD per million tokens (MTok).

## Model pricing

| Model | Base input tokens | 5m cache writes | 1h cache writes | Cache hits and refreshes | Output tokens |
|-------|-------------------|-----------------|-----------------|--------------------------|---------------|
| Claude Sonnet 5.5 | $2.00 / MTok | $2.50 / MTok | $4.00 / MTok | $0.10 / MTok<sup>2</sup> | $10.00 / MTok |
| Claude Haiku 5.5 (for prompts up to 100,000 tokens) | $0.80 / MTok | $1.00 / MTok | $1.60 / MTok | $0.08 / MTok | $4.00 / MTok |
| Claude Haiku 5.5 (for prompts over 100,000 tokens) | $1.60 / MTok | $2.00 / MTok | $3.20 / MTok | $0.16 / MTok | $8.00 / MTok |

## Cloud platform pricing

| Model | Base input tokens | 5m cache writes | 1h cache writes | Cache hits and refreshes | Output tokens |
|-------|-------------------|-----------------|-----------------|--------------------------|---------------|
| Claude Cloud Only 1.0 | $99.00 / MTok | $99.00 / MTok | $99.00 / MTok | $99.00 / MTok | $99.00 / MTok |
";

    /// The same table without the column `Output tokens`.
    const PAGE_WITHOUT_OUTPUT: &str = "\
## Model pricing

| Model | Base input tokens | 5m cache writes | 1h cache writes | Cache hits and refreshes |
|-------|-------------------|-----------------|-----------------|--------------------------|
| Claude Sonnet 5.5 | $2.00 / MTok | $2.50 / MTok | $4.00 / MTok | $0.10 / MTok |
";

    fn first_row(rows: &[PageRow], starts: &str) -> Option<PageRow> {
        rows.iter()
            .find(|row| row.name.starts_with(starts))
            .cloned()
    }

    #[test]
    fn anthropic_table_gives_the_listed_rates() {
        let page = parse(PAGE);
        let sonnet = first_row(&page.rows, "Claude Sonnet 5.5");
        assert_eq!(
            sonnet.map(|row| (row.valid, row.rates)),
            Some((
                true,
                Rates {
                    input: Some(2.0),
                    output: Some(10.0),
                    cache_read: Some(0.10),
                    cache_write_short: Some(2.50),
                    cache_write_long: Some(4.0),
                }
            )),
            "anthropic rate missing for Claude Sonnet 5.5"
        );
        let haiku = first_row(&page.rows, "Claude Haiku 5.5");
        assert_eq!(
            haiku.map(|row| (row.name, row.rates.input)),
            Some((
                "Claude Haiku 5.5 (for prompts up to 100,000 tokens)".to_owned(),
                Some(0.80)
            )),
            "anthropic rate missing: the first Haiku row must come first"
        );
        assert!(
            first_row(&page.rows, "Claude Cloud Only").is_none(),
            "anthropic rate missing: a row of the section after the table was read"
        );
    }

    #[test]
    fn missing_column_makes_the_page_unreadable() {
        assert!(
            !parse(PAGE_WITHOUT_OUTPUT).readable,
            "missing column accepted: the page has no `Output tokens` column"
        );
        assert!(
            parse(PAGE).readable,
            "missing column accepted: control page with every column was refused"
        );
    }

    #[test]
    fn claude_declares_the_anthropic_source() {
        assert_eq!(PRICES.client(), "claude-code");
        assert_eq!(
            PRICES.source().map(|source| source.url),
            Some("https://platform.claude.com/docs/en/about-claude/pricing.md"),
            "anthropic source missing"
        );
    }
}
