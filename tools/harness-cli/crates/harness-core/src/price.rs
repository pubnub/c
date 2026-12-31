//! List prices of models: the matching rule for model names, the reading of a price cell, the fetch
//! of a price page with `curl`, and the cost of token counts at given rates.
//!
//! Nothing here panics on data from a page or from the child process. A failure is a reason id
//! from the fixed list of the cost record; the callers turn it into `not computed`.
use crate::extensions::Rates;
use std::path::Path;

/// Reason id of a page that could not be fetched or read.
pub const PAGE_UNREADABLE: &str = "page-unreadable";
/// Reason id of a fetch that failed for a reason of the network.
pub const NO_NETWORK: &str = "no-network";

/// What a price cell of a page holds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cell {
    /// The page gives no price: the cell is `-`.
    None,
    /// A price in USD per million tokens, between 0 and 1000.
    Price(f64),
    /// The cell is not a price; its row is not used.
    Invalid,
}

impl Cell {
    /// The price of the cell; none for `-` and for an invalid cell.
    pub fn value(self) -> Option<f64> {
        match self {
            Cell::Price(price) => Some(price),
            Cell::None | Cell::Invalid => None,
        }
    }
    /// Whether the cell is not a price and not `-`.
    pub fn is_invalid(self) -> bool {
        self == Cell::Invalid
    }
}

/// The cells of one Markdown table line, trimmed; none when the line is not a table line.
pub fn table_cells(line: &str) -> Option<Vec<String>> {
    let line = line.trim();
    let inner = line.strip_prefix('|')?;
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    Some(
        inner
            .split('|')
            .map(|cell| cell.trim().to_owned())
            .collect(),
    )
}

/// The Markdown tables of `lines` in order. A table is a run of lines that start with `|`; each
/// table is its rows of cells, the header first, without the separator row.
pub fn tables(lines: &[&str]) -> Vec<Vec<Vec<String>>> {
    let mut found: Vec<Vec<Vec<String>>> = Vec::new();
    let mut open = false;
    for line in lines {
        match table_cells(line) {
            Some(cells) => {
                if !open {
                    found.push(Vec::new());
                    open = true;
                }
                let separator = cells
                    .iter()
                    .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'));
                if !separator {
                    if let Some(table) = found.last_mut() {
                        table.push(cells);
                    }
                }
            }
            None => open = false,
        }
    }
    found
}

/// Token counts of one model, as the ledger counts them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    /// Cache-write tokens known to live 5 minutes; 0 when the lifetime is unknown.
    pub cache_write_5m: u64,
    /// Cache-write tokens known to live 1 hour; 0 when the lifetime is unknown.
    pub cache_write_1h: u64,
}

/// The cost in USD of some [`Counters`]. Cache-write tokens of a known lifetime are priced
/// exactly; the rest is a range, because the ledger does not say whether they live 5 minutes or
/// 1 hour.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Cost {
    pub input: f64,
    pub output: f64,
    pub cache_read: f64,
    pub cache_write_low: f64,
    pub cache_write_high: f64,
    /// Cache-write tokens priced by their lifetime.
    pub cache_write_exact_tokens: u64,
    /// Cache-write tokens priced as a range between the short and the long rate.
    pub cache_write_range_tokens: u64,
    /// USD of the cache-write tokens priced by their lifetime.
    pub cache_write_exact: f64,
    pub total_low: f64,
    pub total_high: f64,
}

/// The form of a model name that two names are compared by.
///
/// Lower-case; cut at the first ` (`; remove a trailing `[1m]` and a trailing `-` with eight
/// digits; keep only `a` to `z` and `0` to `9`. Two names match when the results are equal and
/// not empty. There is no prefix match and no list of model names.
pub fn normalize(text: &str) -> String {
    let lower = text.to_lowercase();
    let head = lower.split(" (").next().unwrap_or("").trim();
    let head = head.strip_suffix("[1m]").unwrap_or(head);
    let head = match head
        .len()
        .checked_sub(9)
        .and_then(|at| head.split_at_checked(at))
    {
        Some((rest, tail))
            if tail.starts_with('-') && tail[1..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            rest
        }
        _ => head,
    };
    head.chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        .collect()
}

/// Highest price a cell may hold, in USD per million tokens.
const MAX_PRICE: f64 = 1000.0;

/// Read one cell of a price table: `-` is no price; `$` and a plain decimal number between 0 and
/// 1000, with an optional `/ MTok` and a `<sup>` note, is a price; anything else is invalid.
pub fn parse_price_cell(cell: &str) -> Cell {
    let text = cell.split("<sup>").next().unwrap_or("").trim();
    if text == "-" {
        return Cell::None;
    }
    let Some(rest) = text.strip_prefix('$') else {
        return Cell::Invalid;
    };
    let rest = rest.trim();
    let number = match rest.strip_suffix("MTok") {
        Some(before) => before.trim_end().trim_end_matches('/').trim_end(),
        None => rest,
    };
    let plain = !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && number.bytes().filter(|b| *b == b'.').count() <= 1
        && number.bytes().any(|b| b.is_ascii_digit());
    if !plain {
        return Cell::Invalid;
    }
    match number.parse::<f64>() {
        Ok(price) if price.is_finite() && (0.0..=MAX_PRICE).contains(&price) => Cell::Price(price),
        _ => Cell::Invalid,
    }
}

/// Most bytes of a page that are read.
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
/// `curl` exit codes of a failure of the network: host, connect, timeout, TLS and receive.
const NETWORK_EXIT_CODES: [i32; 5] = [6, 7, 28, 35, 56];

/// Fetch `url` with the program `curl`, at most `limit_secs` seconds.
///
/// Returns the page text, or the reason id of the failure: `no-network` for the exit codes of a
/// failure of the network and for a child that the watchdog ended after the limit plus one second,
/// `page-unreadable` for every other failure, including a page that is empty, longer than 2 MiB
/// or not UTF-8. Never panics.
pub fn fetch_within(curl: &Path, url: &str, limit_secs: u64) -> Result<String, &'static str> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let mut child = Command::new(curl)
        .args(["--proto", "=https", "--tlsv1.2", "-fsSL", "--max-time"])
        .arg(limit_secs.to_string())
        .args(["--max-filesize", "2097152"])
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| PAGE_UNREADABLE)?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PAGE_UNREADABLE);
    };
    // The reader stops one byte after the limit, so a page of any size costs bounded memory.
    let (send, receive) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().spawn(move || {
        let mut page = Vec::new();
        let _ = stdout
            .take(MAX_PAGE_BYTES as u64 + 1)
            .read_to_end(&mut page);
        let _ = send.send(page);
    });
    if spawned.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PAGE_UNREADABLE);
    }
    let deadline = Instant::now() + Duration::from_secs(limit_secs.saturating_add(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let Some(status) = status else {
        return Err(NO_NETWORK);
    };
    match status.code() {
        Some(0) => {}
        Some(code) if NETWORK_EXIT_CODES.contains(&code) => return Err(NO_NETWORK),
        _ => return Err(PAGE_UNREADABLE),
    }
    // A grandchild that keeps the pipe open must not hold the command: wait for the reader briefly.
    let page = receive
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| PAGE_UNREADABLE)?;
    if page.is_empty() || page.len() > MAX_PAGE_BYTES {
        return Err(PAGE_UNREADABLE);
    }
    String::from_utf8(page).map_err(|_| PAGE_UNREADABLE)
}

/// Fetch `url` with the program `curl` under the fixed limit of 15 seconds.
pub fn fetch_with(curl: &Path, url: &str) -> Result<String, &'static str> {
    fetch_within(curl, url, 15)
}

/// Fetch `url` with the `curl` that the search path finds.
pub fn fetch(url: &str) -> Result<String, &'static str> {
    fetch_with(Path::new("curl"), url)
}

/// The cost of `counters` at `rates`.
///
/// Per token kind, tokens divided by one million times the rate. A missing read rate means the
/// input rate. Cache-write tokens of a known lifetime are priced exactly: the 5-minute part at the
/// short rate and the 1-hour part at the long rate, each part cut to the cache-write total with
/// the 5-minute part first. The remaining tokens are priced at the short and at the long rate,
/// each falling back to the input rate, and the cache-write cost and the total are ranges only by
/// those tokens.
pub fn cost_of(counters: &Counters, rates: &Rates) -> Cost {
    let per = |tokens: u64, rate: f64| tokens as f64 / 1_000_000.0 * rate;
    let input_rate = rates.input.unwrap_or(0.0);
    let input = per(counters.input, input_rate);
    let output = per(counters.output, rates.output.unwrap_or(0.0));
    let cache_read = per(counters.cache_read, rates.cache_read.unwrap_or(input_rate));
    let short_rate = rates.cache_write_short.unwrap_or(input_rate);
    let long_rate = rates.cache_write_long.unwrap_or(input_rate);
    // The 5-minute part comes first; a part above the total is cut, so no count is negative.
    let five = counters.cache_write_5m.min(counters.cache_write);
    let hour = counters.cache_write_1h.min(counters.cache_write - five);
    let rest = counters.cache_write - five - hour;
    let exact = per(five, short_rate) + per(hour, long_rate);
    let (rest_short, rest_long) = (per(rest, short_rate), per(rest, long_rate));
    let (low, high) = (
        exact + rest_short.min(rest_long),
        exact + rest_short.max(rest_long),
    );
    let base = input + output + cache_read;
    Cost {
        input,
        output,
        cache_read,
        cache_write_low: low,
        cache_write_high: high,
        cache_write_exact_tokens: five + hour,
        cache_write_range_tokens: rest,
        cache_write_exact: exact,
        total_low: base + low,
        total_high: base + high,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const URL: &str = "https://example.invalid/pricing.md";

    #[test]
    fn normalize_matches_names_by_one_general_rule() {
        assert_eq!(
            normalize("claude-sonnet-5-5"),
            "claudesonnet55",
            "normalized form differs for the ledger name"
        );
        assert_eq!(
            normalize("Claude Sonnet 5.5"),
            "claudesonnet55",
            "normalized form differs for the page name"
        );
        assert_eq!(
            normalize("gpt-5.5"),
            "gpt55",
            "normalized form differs for gpt-5.5"
        );
        assert_eq!(
            normalize("gpt-5.5 (<272K context length)"),
            "gpt55",
            "normalized form differs for the noted name"
        );
        assert_eq!(
            normalize("claude-sonnet-5"),
            "claudesonnet5",
            "normalized form differs for the short name"
        );
        assert_ne!(
            normalize("claude-sonnet-5"),
            normalize("Claude Sonnet 5.5"),
            "normalized form differs: a prefix must not match"
        );
        assert_eq!(
            normalize("gpt-9.9-new"),
            normalize("gpt-9.9-new"),
            "normalized form differs for a name nobody listed"
        );
    }

    #[test]
    fn normalize_handles_dates_notes_and_markers() {
        assert_eq!(
            normalize("claude-haiku-4-5-20251001"),
            "claudehaiku45",
            "date or marker not removed: eight digit date"
        );
        assert_eq!(
            normalize("claude-opus-5-6[1m]"),
            "claudeopus56",
            "date or marker not removed: [1m] marker"
        );
        assert_eq!(
            normalize("Claude Haiku 5.5 (for prompts up to 100,000 tokens)"),
            "claudehaiku55",
            "date or marker not removed: note in parentheses"
        );
    }

    /// A folder with a program named `curl` that runs `body`, and the path of that program.
    #[cfg(unix)]
    fn fake_curl(body: &str) -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("curl");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, path)
    }

    #[test]
    fn missing_curl_is_page_unreadable() {
        let missing = PathBuf::from("/this/folder/does/not/exist/curl");
        let result = fetch_with(&missing, URL);
        assert_eq!(
            result,
            Err(PAGE_UNREADABLE),
            "missing curl reason wrong: {result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn curl_failures_map_to_reason_ids() {
        let (_keep, network) = fake_curl("exit 6");
        let result = fetch_with(&network, URL);
        assert_eq!(
            result,
            Err(NO_NETWORK),
            "curl reason id wrong for exit 6: {result:?}"
        );
        let (_keep, refused) = fake_curl("exit 22");
        let result = fetch_with(&refused, URL);
        assert_eq!(
            result,
            Err(PAGE_UNREADABLE),
            "curl reason id wrong for exit 22: {result:?}"
        );
        let (_keep, page) = fake_curl("printf 'one page\\n'");
        let result = fetch_with(&page, URL);
        assert_eq!(
            result.as_deref(),
            Ok("one page\n"),
            "curl reason id wrong: a page that curl printed was not returned"
        );
    }

    #[cfg(unix)]
    #[test]
    fn slow_or_oversized_pages_are_refused_in_time() {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        // `exec`, so that ending the child ends the sleep and the pipe closes with it.
        let (_keep, slow) = fake_curl("exec sleep 60");
        let result = fetch_within(&slow, URL, 1);
        assert!(
            result.is_err(),
            "slow page not refused: the page that never ends was returned: {result:?}"
        );
        let (_keep, big) = fake_curl("yes aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | head -c 3145728");
        let result = fetch_within(&big, URL, 5);
        assert_eq!(
            result,
            Err(PAGE_UNREADABLE),
            "slow page not refused: a 3 MiB page was not refused as unreadable: {result:?}"
        );
        let (_keep, bytes) = fake_curl("printf '\\377\\376abc'");
        let result = fetch_within(&bytes, URL, 5);
        assert_eq!(
            result,
            Err(PAGE_UNREADABLE),
            "slow page not refused: bytes that are not UTF-8 were returned: {result:?}"
        );
        // The control: the same call reads a small page, so the refusals above are not a stub.
        let (_keep, page) = fake_curl("printf 'small page'");
        let result = fetch_within(&page, URL, 5);
        assert_eq!(
            result.as_deref(),
            Ok("small page"),
            "slow page not refused: the control page was not read"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "slow page not refused in time: {:?}",
            started.elapsed()
        );
    }

    fn near(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    #[test]
    fn cost_formula_matches_a_hand_calculation() {
        let counters = Counters {
            input: 1_000_000,
            output: 100_000,
            cache_read: 50_000_000,
            cache_write: 2_000_000,
            ..Default::default()
        };
        let rates = Rates {
            input: Some(2.0),
            output: Some(10.0),
            cache_read: Some(0.10),
            cache_write_short: Some(2.50),
            cache_write_long: Some(4.0),
        };
        let cost = cost_of(&counters, &rates);
        assert!(
            near(cost.input, 2.0)
                && near(cost.output, 1.0)
                && near(cost.cache_read, 5.0)
                && near(cost.cache_write_low, 5.0)
                && near(cost.cache_write_high, 8.0)
                && near(cost.total_low, 13.0)
                && near(cost.total_high, 16.0),
            "cost formula wrong: {cost:?}"
        );
        let bare = Rates {
            input: Some(2.0),
            output: Some(10.0),
            cache_read: Some(0.10),
            cache_write_short: None,
            cache_write_long: None,
        };
        let cost = cost_of(&counters, &bare);
        assert!(
            near(cost.cache_write_low, 4.0)
                && near(cost.cache_write_high, 4.0)
                && near(cost.total_low, 12.0)
                && near(cost.total_high, 12.0),
            "cost formula wrong without cache-write rates: {cost:?}"
        );
    }

    fn life_rates() -> Rates {
        Rates {
            input: Some(2.0),
            output: Some(10.0),
            cache_read: Some(0.10),
            cache_write_short: Some(2.50),
            cache_write_long: Some(4.0),
        }
    }

    fn written(total: u64, five: u64, hour: u64) -> Cost {
        let counters = Counters {
            cache_write: total,
            cache_write_5m: five,
            cache_write_1h: hour,
            ..Default::default()
        };
        cost_of(&counters, &life_rates())
    }

    #[test]
    fn cache_write_with_a_known_lifetime_is_priced_exactly() {
        let want = 100.0 / 1e6 * 2.50 + 40.0 / 1e6 * 4.00;
        let cost = written(140, 100, 40);
        assert!(
            near(cost.cache_write_low, want)
                && near(cost.cache_write_high, want)
                && near(cost.cache_write_exact, want)
                && cost.cache_write_exact_tokens == 140
                && cost.cache_write_range_tokens == 0
                && near(cost.total_low, want)
                && near(cost.total_high, want),
            "exact price wrong: {cost:?}"
        );
    }

    #[test]
    fn cache_write_without_lifetime_stays_a_range_and_never_goes_negative() {
        let short = |tokens: f64| tokens / 1e6 * 2.50;
        let long = |tokens: f64| tokens / 1e6 * 4.00;
        // (a) part of the tokens known.
        let cost = written(150, 100, 0);
        assert!(
            cost.cache_write_exact_tokens == 100
                && cost.cache_write_range_tokens == 50
                && near(cost.cache_write_low, short(100.0) + short(50.0))
                && near(cost.cache_write_high, short(100.0) + long(50.0)),
            "range part wrong: (a) {cost:?}"
        );
        // (b) nothing known.
        let cost = written(100, 0, 0);
        assert!(
            cost.cache_write_exact_tokens == 0
                && cost.cache_write_range_tokens == 100
                && near(cost.cache_write_low, short(100.0))
                && near(cost.cache_write_high, long(100.0)),
            "range part wrong: (b) {cost:?}"
        );
        // (c) parts above the total are cut, the 5-minute part first.
        let cost = written(150, 100, 80);
        assert!(
            cost.cache_write_exact_tokens == 150
                && cost.cache_write_range_tokens == 0
                && near(cost.cache_write_low, short(100.0) + long(50.0))
                && near(cost.cache_write_high, short(100.0) + long(50.0)),
            "range part wrong: (c) {cost:?}"
        );
        // (d) a part above the whole total.
        let cost = written(50, 100, 0);
        assert!(
            cost.cache_write_exact_tokens == 50 && cost.cache_write_range_tokens == 0,
            "range part wrong: (d) {cost:?}"
        );
        for cost in [
            written(150, 100, 0),
            written(100, 0, 0),
            written(150, 100, 80),
            written(50, 100, 0),
        ] {
            assert!(
                cost.cache_write_low >= 0.0
                    && cost.cache_write_high >= cost.cache_write_low
                    && cost.cache_write_exact >= 0.0,
                "range part wrong: negative value {cost:?}"
            );
        }
    }
}
