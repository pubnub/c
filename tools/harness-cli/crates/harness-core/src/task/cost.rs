//! The estimated cost of a task: the cost record that the archive stores, and the `## Cost`
//! section of the outcome.
//!
//! A price that cannot be fetched, read or matched never stops a report: the affected cost is
//! `not computed` with a reason id.
use crate::extensions::{PageRow, PriceSetup, Rates};
use crate::price::{cost_of, normalize, Counters, PAGE_UNREADABLE};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Fetch of a price page: the page text or the reason id of the failure.
pub(super) type Fetch<'a> = &'a dyn Fn(&str) -> Result<String, &'static str>;

/// The cost record of the tokens in `usage`, with prices read through `fetch` at `now_ms`.
///
/// Each client with a price source is fetched once. Never panics and never fails.
pub(super) fn estimate(
    usage: &Value,
    now_ms: u64,
    setups: &[&dyn PriceSetup],
    fetch: Fetch<'_>,
) -> Value {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        build(usage, now_ms, setups, fetch)
    }))
    .unwrap_or_else(|_| internal(usage, now_ms))
}

/// The elements of `usage.by_model_client`.
fn elements(usage: &Value) -> &[Value] {
    usage["by_model_client"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
}

fn text_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or("")
}

fn counters_of(value: &Value) -> Counters {
    let count = |key: &str| value[key].as_u64().unwrap_or(0);
    Counters {
        input: count("input_tokens"),
        output: count("output_tokens"),
        cache_read: count("cache_read_input_tokens"),
        cache_write: count("cache_creation_input_tokens"),
        cache_write_5m: count("cache_creation_5m_input_tokens"),
        cache_write_1h: count("cache_creation_1h_input_tokens"),
    }
}

fn rates_of(value: &Value) -> Rates {
    Rates {
        input: value["input"].as_f64(),
        output: value["output"].as_f64(),
        cache_read: value["cache_read"].as_f64(),
        cache_write_short: value["cache_write_short"].as_f64(),
        cache_write_long: value["cache_write_long"].as_f64(),
    }
}

/// One model of the cost record that has no price.
fn unpriced(client: &str, model: &str, reason: &str) -> Value {
    json!({"client": client, "model": model, "matched_name": null, "tier": null,
        "rates": null, "status": reason})
}

/// The record after a panic: every model is `not computed` with the reason `internal`.
fn internal(usage: &Value, now_ms: u64) -> Value {
    let models: Vec<Value> = elements(usage)
        .iter()
        .map(|e| unpriced(text_of(e, "client"), text_of(e, "model"), "internal"))
        .collect();
    json!({"computed_at_ms": now_ms, "sources": [], "models": models, "totals": null})
}

/// What reading the page of one client gave.
enum Read {
    /// The client has no price source.
    NoSource,
    /// The page could not be fetched or read: the reason id.
    Failed(&'static str),
    /// The rows of the page.
    Page(Vec<PageRow>),
}

fn build(usage: &Value, now_ms: u64, setups: &[&dyn PriceSetup], fetch: Fetch<'_>) -> Value {
    let mut reads: Vec<(String, Read)> = Vec::new();
    let mut sources: Vec<Value> = Vec::new();
    for element in elements(usage) {
        let client = text_of(element, "client");
        if reads.iter().any(|(known, _)| known == client) {
            continue;
        }
        let source = setups
            .iter()
            .find(|setup| setup.client() == client)
            .and_then(|setup| setup.source());
        let Some(source) = source else {
            reads.push((client.to_owned(), Read::NoSource));
            continue;
        };
        let (read, bytes, digest, status) = match fetch(source.url) {
            Ok(text) => {
                let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
                let page = (source.parse)(&text);
                if page.readable {
                    (Read::Page(page.rows), text.len(), digest, "read")
                } else {
                    (
                        Read::Failed(PAGE_UNREADABLE),
                        text.len(),
                        digest,
                        PAGE_UNREADABLE,
                    )
                }
            }
            Err(reason) => (Read::Failed(reason), 0, String::new(), reason),
        };
        sources.push(
            json!({"client": client, "provider": source.provider, "url": source.url,
            "read_at_ms": now_ms, "bytes": bytes, "sha256": digest, "status": status}),
        );
        reads.push((client.to_owned(), read));
    }
    let mut models: Vec<Value> = Vec::new();
    let (mut low, mut high, mut any) = (0.0, 0.0, false);
    for element in elements(usage) {
        let (client, model) = (text_of(element, "client"), text_of(element, "model"));
        let read = reads
            .iter()
            .find(|(known, _)| known == client)
            .map(|r| &r.1);
        let rows = match read {
            Some(Read::Page(rows)) => rows,
            Some(Read::Failed(reason)) => {
                models.push(unpriced(client, model, reason));
                continue;
            }
            Some(Read::NoSource) | None => {
                models.push(unpriced(client, model, "no-price-source"));
                continue;
            }
        };
        let wanted = normalize(model);
        let row = rows
            .iter()
            .find(|row| !wanted.is_empty() && normalize(&row.name) == wanted);
        let Some(row) = row else {
            models.push(unpriced(client, model, "model-not-listed"));
            continue;
        };
        if !row.valid {
            models.push(unpriced(client, model, "price-out-of-bounds"));
            continue;
        }
        let cost = cost_of(&counters_of(element), &row.rates);
        low += cost.total_low;
        high += cost.total_high;
        any = true;
        // The exact part is priced by lifetime; the range part is the tokens without a lifetime.
        let range_rate = |rate: Option<f64>| rate.or(row.rates.input).unwrap_or(0.0);
        let rest = cost.cache_write_range_tokens as f64 / 1_000_000.0;
        let (short, long) = (
            rest * range_rate(row.rates.cache_write_short),
            rest * range_rate(row.rates.cache_write_long),
        );
        models.push(
            json!({"client": client, "model": model, "matched_name": row.name,
            "tier": "standard-short",
            "rates": {"input": row.rates.input, "output": row.rates.output,
                "cache_read": row.rates.cache_read,
                "cache_write_short": row.rates.cache_write_short,
                "cache_write_long": row.rates.cache_write_long},
            "cache_write": {"exact_tokens": cost.cache_write_exact_tokens,
                "exact_usd": cost.cache_write_exact,
                "range_tokens": cost.cache_write_range_tokens,
                "range_low_usd": short.min(long),
                "range_high_usd": short.max(long)},
            "status": "priced"}),
        );
    }
    let totals = if any {
        json!({"low_usd": low, "high_usd": high})
    } else {
        Value::Null
    };
    json!({"computed_at_ms": now_ms, "sources": sources, "models": models, "totals": totals})
}

/// `ms` since the Unix epoch as an ISO 8601 UTC time with seconds.
fn iso_utc(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (proleptic Gregorian calendar).
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = if month_part < 10 {
        month_part + 3
    } else {
        month_part - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Two amounts in USD as one number when they read the same, else as `A to B`.
pub(super) fn range(low: f64, high: f64) -> String {
    let (low, high) = (format!("${low:.2}"), format!("${high:.2}"));
    if low == high {
        low
    } else {
        format!("{low} to {high}")
    }
}

/// The record's priced model of `client` and `model`, as its rates.
fn rates_for(cost: &Value, client: &str, model: &str) -> Option<Rates> {
    cost["models"]
        .as_array()?
        .iter()
        .find(|m| {
            m["status"] == "priced"
                && text_of(m, "client") == client
                && text_of(m, "model") == model
        })
        .map(|m| rates_of(&m["rates"]))
}

/// The cost range `(low, high)` in USD of the four counters of a split `element`, with every
/// cache-write token priced as a range between the short and the long rate.
pub(super) fn split_cost(element: &Value, rates: &Rates) -> (f64, f64) {
    let cost = cost_of(&counters_of(element), rates);
    (cost.total_low, cost.total_high)
}

/// The rates of the one priced model of one client that `usage` holds, when its tokens belong to
/// exactly one model of one client and the record `cost` prices it; else none.
pub(super) fn single_rates(cost: &Value, usage: &Value) -> Option<Rates> {
    match elements(usage) {
        [only] => rates_for(cost, text_of(only, "client"), text_of(only, "model")),
        _ => None,
    }
}

/// The `## Cost` section for the cost record `cost` and the token usage `usage` it was made from.
///
/// Empty when the record has no model. It starts with the heading and ends with a newline.
pub(super) fn section(cost: &Value, usage: &Value) -> String {
    let models = cost["models"].as_array().map_or(&[][..], Vec::as_slice);
    if models.is_empty() {
        return String::new();
    }
    let mut out = String::from("## Cost\n\n");
    let sources = cost["sources"].as_array().map_or(&[][..], Vec::as_slice);
    for source in sources.iter().filter(|s| s["status"] == "read") {
        let time = iso_utc(source["read_at_ms"].as_u64().unwrap_or(0));
        out.push_str(&format!(
            "Estimate from list prices ({}, read {time}); the bill of your provider may differ.\n",
            text_of(source, "provider")
        ));
    }
    out.push('\n');
    let mut openai = false;
    // Cache-write tokens priced by lifetime and priced as a range, over the priced models.
    let (mut exact_tokens, mut range_tokens) = (0u64, 0u64);
    for model in models {
        let (client, name) = (text_of(model, "client"), text_of(model, "model"));
        let counters = elements(usage)
            .iter()
            .find(|e| text_of(e, "client") == client && text_of(e, "model") == name)
            .map(counters_of);
        match (rates_for(cost, client, name), counters) {
            (Some(rates), Some(counters)) => {
                let priced = cost_of(&counters, &rates);
                exact_tokens = exact_tokens.saturating_add(priced.cache_write_exact_tokens);
                range_tokens = range_tokens.saturating_add(priced.cache_write_range_tokens);
                out.push_str(&format!(
                    "- {name} ({client}): input ${:.2}, output ${:.2}, cache read ${:.2}, cache write {}; total {}\n",
                    priced.input,
                    priced.output,
                    priced.cache_read,
                    range(priced.cache_write_low, priced.cache_write_high),
                    range(priced.total_low, priced.total_high)
                ));
                openai |= sources.iter().any(|s| {
                    text_of(s, "client") == client && text_of(s, "provider").contains("OpenAI")
                });
            }
            _ => out.push_str(&format!(
                "- {name} ({client}): cost not computed ({})\n",
                match text_of(model, "status") {
                    "" | "priced" => "internal",
                    reason => reason,
                }
            )),
        }
    }
    match (
        cost["totals"]["low_usd"].as_f64(),
        cost["totals"]["high_usd"].as_f64(),
    ) {
        (Some(low), Some(high)) => out.push_str(&format!("- Total: {}\n", range(low, high))),
        _ => out.push_str("- Total: cost not computed\n"),
    }
    if exact_tokens > 0 && range_tokens == 0 {
        out.push_str(&format!(
            "Cache writes: all {exact_tokens} tokens priced by lifetime.\n"
        ));
    } else if exact_tokens > 0 {
        out.push_str(&format!(
            "Cache writes: {exact_tokens} tokens priced by lifetime, {range_tokens} tokens as a range between the short and the long price.\n"
        ));
    }
    // Agent and stage rows are priced only when the tokens belong to one model of one client.
    let pairs = elements(usage);
    let single = match pairs {
        [only] => rates_for(cost, text_of(only, "client"), text_of(only, "model")),
        _ => None,
    };
    match single {
        Some(rates) => {
            let row = |label: String, counters: &Value| {
                let priced = cost_of(&counters_of(counters), &rates);
                format!(
                    "- {label}: {}\n",
                    range(priced.total_low, priced.total_high)
                )
            };
            for agent in usage["by_agent"].as_array().into_iter().flatten() {
                out.push_str(&row(text_of(agent, "agent").to_owned(), agent));
            }
            for stage in usage["by_stage"].as_array().into_iter().flatten() {
                out.push_str(&row(format!("stage {}", text_of(stage, "stage")), stage));
            }
        }
        None => out.push_str("- agents and stages: not split\n"),
    }
    if openai {
        out.push_str("\nRates used: standard tier, short context.\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::{Page, PageRow, PriceSource, Rates};
    use std::cell::Cell;

    const ANTHROPIC_URL: &str = "https://fixture.invalid/anthropic.md";
    const OPENAI_URL: &str = "https://fixture.invalid/openai.md";
    /// 2026-12-31T12:00:00Z.
    const READ_AT_MS: u64 = 1_798_718_400_000;

    /// A parser that finds the same two rows in every page text.
    fn parse_fixture(_text: &str) -> Page {
        let rates = Rates {
            input: Some(2.0),
            output: Some(10.0),
            cache_read: Some(0.10),
            cache_write_short: Some(2.50),
            cache_write_long: Some(4.0),
        };
        Page {
            readable: true,
            rows: vec![
                PageRow {
                    name: "Claude Sonnet 5.5".to_owned(),
                    rates,
                    valid: true,
                },
                PageRow {
                    name: "gpt-5.5 (<272K context length)".to_owned(),
                    rates,
                    valid: true,
                },
            ],
        }
    }

    struct Setup {
        client: &'static str,
        source: Option<PriceSource>,
    }
    impl PriceSetup for Setup {
        fn client(&self) -> &'static str {
            self.client
        }
        fn source(&self) -> Option<PriceSource> {
            self.source
        }
    }
    fn anthropic() -> Setup {
        Setup {
            client: "claude-code",
            source: Some(PriceSource {
                provider: "Anthropic platform list prices",
                url: ANTHROPIC_URL,
                parse: parse_fixture,
            }),
        }
    }
    fn openai() -> Setup {
        Setup {
            client: "codex",
            source: Some(PriceSource {
                provider: "OpenAI platform list prices",
                url: OPENAI_URL,
                parse: parse_fixture,
            }),
        }
    }

    /// One element of `usage.by_model_client`.
    fn element(client: &str, model: &str, counters: [u64; 4]) -> Value {
        json!({
            "client": client, "model": model, "input_tokens": counters[0],
            "output_tokens": counters[1], "cache_read_input_tokens": counters[2],
            "cache_creation_input_tokens": counters[3],
        })
    }

    /// A usage object whose `by_model_client` holds `elements`, with one agent and one stage that
    /// hold `counters`.
    fn usage_of(elements: &[Value], counters: [u64; 4]) -> Value {
        json!({
            "available": true,
            "totals": element("", "", counters),
            "by_stage": [{"stage": "implementation", "input_tokens": counters[0],
                "output_tokens": counters[1], "cache_read_input_tokens": counters[2],
                "cache_creation_input_tokens": counters[3]}],
            "by_agent": [{"agent": "main", "input_tokens": counters[0],
                "output_tokens": counters[1], "cache_read_input_tokens": counters[2],
                "cache_creation_input_tokens": counters[3]}],
            "by_model": [],
            "by_model_client": elements,
            "coverage": {"clients": [], "sessions": 1, "subagents": false},
        })
    }

    const SMALL: [u64; 4] = [1_000_000, 100_000, 0, 0];
    const LARGE: [u64; 4] = [1_000_000, 100_000, 50_000_000, 2_000_000];

    fn text(section: &str) -> Vec<&str> {
        section.lines().collect()
    }

    #[test]
    fn usage_is_split_by_client_and_model_and_failure_is_not_computed() {
        let usage = usage_of(
            &[
                element("claude-code", "claude-sonnet-5-5", SMALL),
                element("codex", "gpt-5.5", SMALL),
            ],
            [2_000_000, 200_000, 0, 0],
        );
        let (claude, codex) = (anthropic(), openai());
        let setups: [&dyn PriceSetup; 2] = [&claude, &codex];
        let calls = Cell::new(0);
        let page = |_: &str| {
            calls.set(calls.get() + 1);
            Ok("page text".to_owned())
        };
        let record = estimate(&usage, READ_AT_MS, &setups, &page);
        let models = record["models"].as_array().cloned().unwrap_or_default();
        assert_eq!(models.len(), 2, "client split missing: {record}");
        assert_eq!(
            (models[0]["client"].as_str(), models[0]["model"].as_str()),
            (Some("claude-code"), Some("claude-sonnet-5-5")),
            "client split missing: {record}"
        );
        assert_eq!(
            (models[1]["client"].as_str(), models[1]["model"].as_str()),
            (Some("codex"), Some("gpt-5.5")),
            "client split missing: {record}"
        );
        assert_eq!(
            models[0]["status"], "priced",
            "client split missing: the claude-code model is not priced: {record}"
        );
        assert_eq!(
            models[1]["status"], "priced",
            "client split missing: the codex model is not priced: {record}"
        );
        assert_eq!(
            calls.get(),
            2,
            "client split missing: one page per client is read"
        );

        let failing = |_: &str| Err("no-network");
        let record = estimate(&usage, READ_AT_MS, &setups, &failing);
        let models = record["models"].as_array().cloned().unwrap_or_default();
        assert_eq!(models.len(), 2, "client split missing: {record}");
        for model in &models {
            assert_eq!(
                model["status"], "no-network",
                "client split missing: a failed fetch must not price a model: {record}"
            );
        }
        assert!(
            record["totals"].is_null(),
            "client split missing: a failed fetch gave totals: {record}"
        );
    }

    #[test]
    fn rows_are_split_only_for_one_model() {
        let (claude, codex) = (anthropic(), openai());
        let setups: [&dyn PriceSetup; 2] = [&claude, &codex];
        let page = |_: &str| Ok("page text".to_owned());

        let one = usage_of(&[element("claude-code", "claude-sonnet-5-5", SMALL)], SMALL);
        let record = estimate(&one, READ_AT_MS, &setups, &page);
        let lines = text(&section(&record, &one)).join("\n");
        assert!(
            lines.contains("- main: $3.00") && lines.contains("- stage implementation: $3.00"),
            "split rule wrong: one model must give agent and stage costs:\n{lines}"
        );

        let two = usage_of(
            &[
                element("claude-code", "claude-sonnet-5-5", SMALL),
                element("codex", "gpt-5.5", SMALL),
            ],
            [2_000_000, 200_000, 0, 0],
        );
        let record = estimate(&two, READ_AT_MS, &setups, &page);
        let lines = text(&section(&record, &two)).join("\n");
        assert!(
            lines.contains("- agents and stages: not split"),
            "split rule wrong: two models must read `not split`:\n{lines}"
        );
        assert!(
            !lines.contains("- main:") && !lines.contains("- stage implementation:"),
            "split rule wrong: two models must not split rows:\n{lines}"
        );
    }

    /// A priced model of the cost record.
    fn priced(client: &str, model: &str, matched: &str) -> Value {
        json!({
            "client": client, "model": model, "matched_name": matched, "tier": "standard-short",
            "rates": {"input": 2.0, "output": 10.0, "cache_read": 0.10,
                "cache_write_short": 2.50, "cache_write_long": 4.0},
            "status": "priced",
        })
    }
    fn unpriced(client: &str, model: &str, reason: &str) -> Value {
        json!({"client": client, "model": model, "matched_name": null, "tier": null,
            "rates": null, "status": reason})
    }
    fn source(client: &str, provider: &str, status: &str) -> Value {
        json!({"client": client, "provider": provider, "url": ANTHROPIC_URL,
            "read_at_ms": READ_AT_MS, "bytes": 100, "sha256": "ab", "status": status})
    }

    #[test]
    fn cost_section_has_the_exact_lines() {
        // One priced model, one unpriced model and a total.
        let usage = usage_of(
            &[
                element("claude-code", "claude-sonnet-5-5", LARGE),
                element("codex", "gpt-5.5", SMALL),
            ],
            LARGE,
        );
        let cost = json!({
            "computed_at_ms": READ_AT_MS,
            "sources": [
                source("claude-code", "Anthropic platform list prices", "read"),
                source("codex", "OpenAI platform list prices", "no-network"),
            ],
            "models": [
                priced("claude-code", "claude-sonnet-5-5", "Claude Sonnet 5.5"),
                unpriced("codex", "gpt-5.5", "no-network"),
            ],
            "totals": {"low_usd": 13.0, "high_usd": 16.0},
        });
        let out = section(&cost, &usage);
        let lines = text(&out);
        for want in [
            "Estimate from list prices (Anthropic platform list prices, read 2026-12-31T12:00:00Z); the bill of your provider may differ.",
            "- claude-sonnet-5-5 (claude-code): input $2.00, output $1.00, cache read $5.00, cache write $5.00 to $8.00; total $13.00 to $16.00",
            "- gpt-5.5 (codex): cost not computed (no-network)",
            "- Total: $13.00 to $16.00",
            "- agents and stages: not split",
        ] {
            assert!(
                lines.contains(&want),
                "section line missing: {want}\n{out}"
            );
        }
        assert_eq!(
            lines.first().copied(),
            Some("## Cost"),
            "section line missing: the heading `## Cost` must come first\n{out}"
        );
        assert!(
            !out.contains("OpenAI platform list prices, read"),
            "section line missing: a source that was not read has no estimate line\n{out}"
        );
        assert!(
            !out.contains("Rates used"),
            "section line missing: no model was priced from the OpenAI source\n{out}"
        );

        // One model priced from the OpenAI source: agent and stage rows and the tier sentence.
        let usage = usage_of(&[element("codex", "gpt-5.5", SMALL)], SMALL);
        let cost = json!({
            "computed_at_ms": READ_AT_MS,
            "sources": [source("codex", "OpenAI platform list prices", "read")],
            "models": [priced("codex", "gpt-5.5", "gpt-5.5 (<272K context length)")],
            "totals": {"low_usd": 3.0, "high_usd": 3.0},
        });
        let out = section(&cost, &usage);
        let lines = text(&out);
        for want in [
            "Estimate from list prices (OpenAI platform list prices, read 2026-12-31T12:00:00Z); the bill of your provider may differ.",
            "- gpt-5.5 (codex): input $2.00, output $1.00, cache read $0.00, cache write $0.00; total $3.00",
            "- Total: $3.00",
            "- main: $3.00",
            "- stage implementation: $3.00",
            "Rates used: standard tier, short context.",
        ] {
            assert!(
                lines.contains(&want),
                "section line missing: {want}\n{out}"
            );
        }

        // No priced model.
        let usage = usage_of(&[element("claude-code", "claude-sonnet-5-5", SMALL)], SMALL);
        let cost = json!({
            "computed_at_ms": READ_AT_MS,
            "sources": [source("claude-code", "Anthropic platform list prices", "no-network")],
            "models": [unpriced("claude-code", "claude-sonnet-5-5", "no-network")],
            "totals": null,
        });
        let out = section(&cost, &usage);
        assert!(
            text(&out).contains(&"- Total: cost not computed"),
            "section line missing: - Total: cost not computed\n{out}"
        );
    }

    /// An element of `by_model_client` with `creation` cache-write tokens, of which `lifetime`
    /// (5 minutes, 1 hour) is stored when it is given.
    fn life_element(
        client: &str,
        model: &str,
        creation: u64,
        lifetime: Option<(u64, u64)>,
    ) -> Value {
        let mut value = element(client, model, [0, 0, 0, creation]);
        if let Some((five, hour)) = lifetime {
            value["cache_creation_5m_input_tokens"] = json!(five);
            value["cache_creation_1h_input_tokens"] = json!(hour);
        }
        value
    }

    /// The cost record and the section of `elements`, all priced from the fixture page.
    fn recorded(elements: &[Value], total: u64) -> (Value, Value, String) {
        let (claude, codex) = (anthropic(), openai());
        let setups: [&dyn PriceSetup; 2] = [&claude, &codex];
        let page = |_: &str| Ok("page text".to_owned());
        let usage = usage_of(elements, [0, 0, 0, total]);
        let cost = estimate(&usage, READ_AT_MS, &setups, &page);
        let out = section(&cost, &usage);
        (cost, usage, out)
    }

    const EXACT_ONLY: &str = "Cache writes: all 2000000 tokens priced by lifetime.";
    const WITH_RANGE: &str = "Cache writes: 2000000 tokens priced by lifetime, 1000000 tokens as a range between the short and the long price.";

    #[test]
    fn section_states_the_exact_and_the_range_cache_writes() {
        let sonnet = "claude-sonnet-5-5";
        let (_, _, out) = recorded(
            &[life_element(
                "claude-code",
                sonnet,
                2_000_000,
                Some((1_000_000, 1_000_000)),
            )],
            2_000_000,
        );
        assert!(
            text(&out).contains(&EXACT_ONLY) && out.contains("cache write $6.50;"),
            "cache write line wrong: all exact\n{out}"
        );
        let (_, _, out) = recorded(
            &[life_element(
                "claude-code",
                sonnet,
                3_000_000,
                Some((1_000_000, 1_000_000)),
            )],
            3_000_000,
        );
        let lines = text(&out);
        assert!(
            lines.contains(&WITH_RANGE) && out.contains("cache write $9.00 to $10.50;"),
            "cache write line wrong: with a range\n{out}"
        );
        let at = |want: &str| lines.iter().position(|line| line.starts_with(want));
        let (total, writes, agent) = (at("- Total:"), at("Cache writes:"), at("- main:"));
        assert!(
            matches!((total, writes, agent), (Some(t), Some(w), Some(a)) if t < w && w < a),
            "cache write line wrong: the line is not between the total and the agent rows\n{out}"
        );
    }

    #[test]
    fn section_counts_old_and_new_models_and_keeps_the_old_text() {
        let mixed = [
            life_element(
                "claude-code",
                "claude-sonnet-5-5",
                3_000_000,
                Some((1_000_000, 1_000_000)),
            ),
            life_element("codex", "gpt-5.5", 1_000_000, None),
        ];
        let (_, _, out) = recorded(&mixed, 4_000_000);
        assert!(
            text(&out).contains(
                &"Cache writes: 2000000 tokens priced by lifetime, 2000000 tokens as a range between the short and the long price."
            ),
            "mixed section wrong: counts\n{out}"
        );
        assert!(
            out.contains("- gpt-5.5 (codex): input $0.00, output $0.00, cache read $0.00, cache write $2.50 to $4.00;"),
            "mixed section wrong: old model line\n{out}"
        );
        let old = [life_element("codex", "gpt-5.5", 1_000_000, None)];
        let (_, _, out) = recorded(&old, 1_000_000);
        assert!(
            !out.contains("Cache writes:"),
            "mixed section wrong: old data has a line\n{out}"
        );
        assert!(
            out.contains("- gpt-5.5 (codex): input $0.00, output $0.00, cache read $0.00, cache write $2.50 to $4.00; total $2.50 to $4.00\n"),
            "mixed section wrong: old text changed\n{out}"
        );
    }

    #[test]
    fn cost_record_keeps_the_exact_and_the_range_part_apart() {
        let mixed = [life_element(
            "claude-code",
            "claude-sonnet-5-5",
            3_000_000,
            Some((1_000_000, 1_000_000)),
        )];
        let (cost, _, _) = recorded(&mixed, 3_000_000);
        let write = &cost["models"][0]["cache_write"];
        assert!(
            write["exact_tokens"] == 2_000_000
                && write["exact_usd"] == 6.5
                && write["range_tokens"] == 1_000_000
                && write["range_low_usd"] == 2.5
                && write["range_high_usd"] == 4.0,
            "cache write record missing: {cost}"
        );
        let (claude, codex) = (anthropic(), openai());
        let setups: [&dyn PriceSetup; 2] = [&claude, &codex];
        let failing = |_: &str| Err("no-network");
        let usage = usage_of(&mixed, [0, 0, 0, 3_000_000]);
        let cost = estimate(&usage, READ_AT_MS, &setups, &failing);
        assert!(
            cost["models"][0].get("cache_write").is_none() && write.is_object(),
            "cache write record missing: an unpriced model has the key or a priced one lacks it: {cost}"
        );
    }
}
