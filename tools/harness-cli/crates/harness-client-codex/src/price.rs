//! The price source of Codex: the OpenAI platform pricing page.
use harness_core::extensions::{Page, PageRow, PriceSetup, PriceSource, Rates};
use harness_core::price::{parse_price_cell, tables, Cell};

/// The price setup of Codex, which the cost section of an outcome reads.
pub struct Prices;
/// The price setup of Codex.
pub static PRICES: Prices = Prices;

impl PriceSetup for Prices {
    fn client(&self) -> &'static str {
        "codex"
    }
    fn source(&self) -> Option<PriceSource> {
        Some(PriceSource {
            provider: "OpenAI platform list prices",
            url: "https://platform.openai.com/docs/pricing.md",
            parse,
        })
    }
}

/// Read every table under `### Standard pricing data` of the OpenAI pricing page by its header
/// names, up to the next `### ` heading. A table with the `Short context` price columns gives the
/// short rates; a table with `Input`, `Output` and `Cached input` gives those three; another table
/// is ignored. A row with a cell that is not a price is not valid. A page without the heading is
/// not readable.
pub(crate) fn parse(page: &str) -> Page {
    let lines: Vec<&str> = page.lines().collect();
    let Some(start) = lines
        .iter()
        .position(|l| l.trim() == "### Standard pricing data")
    else {
        return Page {
            readable: false,
            rows: Vec::new(),
        };
    };
    let after = &lines[start + 1..];
    let end = after
        .iter()
        .position(|l| l.starts_with("### "))
        .unwrap_or(after.len());
    let mut rows = Vec::new();
    for table in tables(&after[..end]) {
        let Some((header, body)) = table.split_first() else {
            continue;
        };
        let column = |name: &str| header.iter().position(|c| c.eq_ignore_ascii_case(name));
        let (input, output, read, short, long) = if let (Some(i), Some(o), Some(r)) = (
            column("Short context input"),
            column("Short context output"),
            column("Short context cached input"),
        ) {
            (
                i,
                o,
                r,
                column("Short context 30m write"),
                column("Short context 12h write"),
            )
        } else if let (Some(i), Some(o), Some(r)) =
            (column("Input"), column("Output"), column("Cached input"))
        {
            (i, o, r, None, None)
        } else {
            continue;
        };
        for cells in body {
            let Some(name) = cells.first() else {
                continue;
            };
            let cell = |at: usize| cells.get(at).map_or(Cell::Invalid, |c| parse_price_cell(c));
            let optional = |at: Option<usize>| at.map_or(Cell::None, cell);
            let all = [
                cell(input),
                cell(output),
                cell(read),
                optional(short),
                optional(long),
            ];
            rows.push(PageRow {
                name: name.clone(),
                rates: Rates {
                    input: all[0].value(),
                    output: all[1].value(),
                    cache_read: all[2].value(),
                    cache_write_short: all[3].value(),
                    cache_write_long: all[4].value(),
                },
                valid: !all.iter().any(|c| c.is_invalid()),
            });
        }
    }
    Page {
        readable: true,
        rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trimmed copy of the standard tables of the real page, and the fast tables after them.
    const PAGE: &str = "\
## Pricing

### Standard pricing data

| Model | Short context input | Short context output | Short context cached input | Short context 30m write | Short context 12h write | Long context input | Long context output | Long context cached input | Long context 30m write | Long context 12h write |
|---|---|---|---|---|---|---|---|---|---|---|
| gpt-6.2-sol | $2.00 | $10.00 | $0.10 | $2.50 | $5.00 | $4.00 | $20.00 | $0.20 | $5.00 | $10.00 |
| gpt-5.5 (<272K context length) | $1.25 | $10.00 | $0.125 | - | - | $2.50 | $15.00 | $0.25 | - | - |

| Model | Input | Output | Cached input |
|---|---|---|---|
| gpt-5.4-mini | $0.75 | $4.50 | $0.075 |

### Fast pricing data

| Model | Input | Output | Cached input |
|---|---|---|---|
| gpt-fast-only | $9.00 | $9.00 | $9.00 |
";

    /// A table with hostile cells between two valid rows.
    const HOSTILE: &str = "\
### Standard pricing data

| Model | Short context input | Short context output | Short context cached input |
|---|---|---|---|
| gpt-before | $1.00 | $2.00 | $0.10 |
| gpt-negative | $-1 | $2.00 | $0.10 |
| gpt-huge | $1.00 | $1e9 | $0.10 |
| gpt-word | $1.00 | $2.00 | abc |
| gpt-nan | $NaN | $2.00 | $0.10 |
| gpt-after | $1.00 | $2.00 | $0.10 |
";

    fn row(rows: &[PageRow], name: &str) -> Option<PageRow> {
        rows.iter().find(|row| row.name == name).cloned()
    }

    #[test]
    fn hostile_cells_make_their_row_invalid() {
        let page = parse(HOSTILE);
        for name in ["gpt-negative", "gpt-huge", "gpt-word", "gpt-nan"] {
            assert!(
                row(&page.rows, name).is_some_and(|row| !row.valid),
                "hostile cell accepted in the row {name}"
            );
        }
        for name in ["gpt-before", "gpt-after"] {
            assert!(
                row(&page.rows, name).is_some_and(|row| row.valid),
                "hostile cell accepted: the neighbour row {name} is not valid"
            );
        }
    }

    #[test]
    fn openai_standard_tables_give_short_rates() {
        let page = parse(PAGE);
        assert_eq!(
            row(&page.rows, "gpt-6.2-sol").map(|row| row.rates),
            Some(Rates {
                input: Some(2.0),
                output: Some(10.0),
                cache_read: Some(0.10),
                cache_write_short: Some(2.50),
                cache_write_long: Some(5.0),
            }),
            "openai rate missing for gpt-6.2-sol"
        );
        assert_eq!(
            row(&page.rows, "gpt-5.4-mini").map(|row| row.rates),
            Some(Rates {
                input: Some(0.75),
                output: Some(4.50),
                cache_read: Some(0.075),
                cache_write_short: None,
                cache_write_long: None,
            }),
            "openai rate missing for gpt-5.4-mini"
        );
        assert!(
            row(&page.rows, "gpt-5.5 (<272K context length)").is_some(),
            "openai rate missing for the row with a note"
        );
        assert!(
            row(&page.rows, "gpt-fast-only").is_none(),
            "openai rate missing: a row of the fast tables was read"
        );
    }
}
