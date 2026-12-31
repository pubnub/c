//! The `## Where tokens went` section of the outcome: the splits of `usage.splits` as text.
//!
//! Estimates: the client reports tokens per request, not per tool, so every row names the method
//! that made it. Numbers and names only; the rows come from `usage.splits`.
use super::cost::{range, single_rates, split_cost};
use crate::extensions::Rates;
use crate::measure::COUNTERS;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// What the numbers of the section are.
const ESTIMATE: &str = "Estimate by method: output is split equally among the calls of a request, new input by result size; cached input read again is not attributed.";

/// Most rows of one split that the section lists; the rest are summed in one row.
const SHOWN: usize = 10;

/// The splits of `usage.splits` in the order of the section, with their headings.
const SPLITS: [(&str, &str); 4] = [
    ("by_tool", "By tool:"),
    ("by_harness_command", "By harness command:"),
    ("by_skill", "By skill:"),
    ("by_instruction", "By instruction file:"),
];

fn count(element: &Value, key: &str) -> u64 {
    element[key].as_u64().unwrap_or(0)
}

/// The four counters of a split element, summed.
fn tokens(element: &Value) -> u64 {
    COUNTERS
        .iter()
        .fold(0u64, |sum, key| sum.saturating_add(count(element, key)))
}

fn name_of(element: &Value) -> &str {
    element["name"].as_str().unwrap_or("")
}

/// The methods of a split element, sorted.
fn methods_of(element: &Value) -> BTreeSet<&str> {
    element["methods"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// One element that sums `elements`: calls, errors (null when none has a count), the four counters
/// and the union of the methods.
fn summed(elements: &[&Value]) -> Value {
    let mut value = json!({"name": "others", "calls": 0, "errors": null, "methods": []});
    let mut calls = 0u64;
    let mut errors: Option<u64> = None;
    let mut methods: BTreeSet<&str> = BTreeSet::new();
    for element in elements {
        calls = calls.saturating_add(count(element, "calls"));
        if let Some(more) = element["errors"].as_u64() {
            errors = Some(errors.unwrap_or(0).saturating_add(more));
        }
        methods.extend(methods_of(element));
    }
    for key in COUNTERS {
        let sum = elements
            .iter()
            .fold(0u64, |sum, element| sum.saturating_add(count(element, key)));
        value[key] = json!(sum);
    }
    value["calls"] = json!(calls);
    value["errors"] = json!(errors);
    value["methods"] = json!(methods);
    value
}

/// The bullet of one split element, with its cost range when `rates` is known.
fn bullet(name: &str, element: &Value, rates: Option<&Rates>) -> String {
    let mut line = format!("- {name}: {} calls", count(element, "calls"));
    if let Some(errors) = element["errors"].as_u64() {
        line.push_str(&format!(", {errors} errors"));
    }
    line.push_str(&format!(
        ", tokens in {}, out {}, cache read {}, cache write {}",
        count(element, "input_tokens"),
        count(element, "output_tokens"),
        count(element, "cache_read_input_tokens"),
        count(element, "cache_creation_input_tokens"),
    ));
    let methods: Vec<&str> = methods_of(element).into_iter().collect();
    let methods = if methods.is_empty() {
        "none".to_owned()
    } else {
        methods.join(", ")
    };
    line.push_str(&format!(" ({methods})"));
    if let Some(rates) = rates {
        let (low, high) = split_cost(element, rates);
        line.push_str(&format!(", cost {}", range(low, high)));
    }
    line.push('\n');
    line
}

/// The section for the token usage `usage` and the cost record `cost` it was priced with.
///
/// The heading, the estimate sentence and, per split with a row, its heading and its ten largest
/// rows by tokens, then one row `others` that sums the rest. A row has a cost range only when the
/// task's tokens belong to one priced model of one client. A usage without splits gives the one
/// line `Where tokens went: not recorded (REASON).`. It ends with a newline.
pub(super) fn section(usage: &Value, cost: &Value) -> String {
    let splits = &usage["splits"];
    if splits["available"] != true {
        let reason = splits["reason"].as_str().unwrap_or("no split was recorded");
        return format!("Where tokens went: not recorded ({reason}).\n");
    }
    let rates = single_rates(cost, usage);
    let mut out = format!("## Where tokens went\n\n{ESTIMATE}\n");
    for (key, heading) in SPLITS {
        let mut elements: Vec<&Value> = splits[key].as_array().into_iter().flatten().collect();
        if elements.is_empty() {
            continue;
        }
        elements.sort_by(|left, right| {
            tokens(right)
                .cmp(&tokens(left))
                .then_with(|| name_of(left).cmp(name_of(right)))
        });
        out.push_str(&format!("\n{heading}\n"));
        for element in elements.iter().take(SHOWN) {
            out.push_str(&bullet(name_of(element), element, rates.as_ref()));
        }
        if let Some(rest) = elements.get(SHOWN..).filter(|rest| !rest.is_empty()) {
            out.push_str(&bullet("others", &summed(rest), rates.as_ref()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// An element of a split: `calls`, `errors`, the four counters and one method.
    fn element(name: &str, calls: u64, errors: Value, counters: [u64; 4]) -> Value {
        json!({
            "name": name, "calls": calls, "errors": errors, "result_bytes": null,
            "duration_ms": null, "input_tokens": counters[0], "output_tokens": counters[1],
            "cache_read_input_tokens": counters[2], "cache_creation_input_tokens": counters[3],
            "methods": ["equal-split"],
        })
    }

    /// Twelve tools `t12` to `t1`, the tokens of `tN` growing with N; only `t12` has errors.
    fn twelve() -> Vec<Value> {
        (1..=12u64)
            .rev()
            .map(|n| {
                let errors = if n == 12 { json!(2) } else { Value::Null };
                element(&format!("t{n}"), n, errors, [n, 0, 0, n * 1_000_000])
            })
            .collect()
    }

    fn usage_of(by_tool: Vec<Value>, models: &[(&str, &str)]) -> Value {
        let by_model_client: Vec<Value> = models
            .iter()
            .map(|(client, model)| json!({"client": client, "model": model, "input_tokens": 1}))
            .collect();
        json!({
            "available": true,
            "by_model_client": by_model_client,
            "splits": {"available": true, "by_tool": by_tool, "by_harness_command": [],
                "by_skill": [], "by_instruction": []},
        })
    }

    fn priced(client: &str, model: &str) -> Value {
        json!({"client": client, "model": model, "matched_name": model, "tier": "standard-short",
            "rates": {"input": 2.0, "output": 10.0, "cache_read": 0.10,
                "cache_write_short": 2.50, "cache_write_long": 4.0},
            "status": "priced"})
    }

    #[test]
    fn the_section_lists_ten_rows_cost_and_not_recorded() {
        let one = [("claude-code", "claude-sonnet-5-5")];
        let cost = json!({"models": [priced("claude-code", "claude-sonnet-5-5")]});
        let out = section(&usage_of(twelve(), &one), &cost);
        let lines: Vec<&str> = out.lines().collect();
        let at = |want: &str| lines.iter().position(|line| *line == want);
        assert_eq!(
            lines.first().copied(),
            Some("## Where tokens went"),
            "tokens section wrong: heading\n{out}"
        );
        assert!(
            at("Estimate by method: output is split equally among the calls of a request, new input by result size; cached input read again is not attributed.").is_some(),
            "tokens section wrong: the estimate sentence\n{out}"
        );
        let Some(head) = at("By tool:") else {
            panic!("tokens section wrong: no `By tool:` line\n{out}");
        };
        let bullets: Vec<&str> = lines[head + 1..]
            .iter()
            .take_while(|line| line.starts_with("- "))
            .copied()
            .collect();
        assert_eq!(bullets.len(), 11, "tokens section wrong: bullets\n{out}");
        let names: Vec<&str> = bullets
            .iter()
            .filter_map(|line| line.strip_prefix("- ")?.split(':').next())
            .collect();
        assert_eq!(
            names,
            ["t12", "t11", "t10", "t9", "t8", "t7", "t6", "t5", "t4", "t3", "others"],
            "tokens section wrong: order\n{out}"
        );
        assert_eq!(
            bullets[0],
            "- t12: 12 calls, 2 errors, tokens in 12, out 0, cache read 0, cache write 12000000 (equal-split), cost $30.00 to $48.00",
            "tokens section wrong: first bullet\n{out}"
        );
        assert_eq!(
            bullets[1],
            "- t11: 11 calls, tokens in 11, out 0, cache read 0, cache write 11000000 (equal-split), cost $27.50 to $44.00",
            "tokens section wrong: errors of null\n{out}"
        );
        assert_eq!(
            bullets[10],
            "- others: 3 calls, tokens in 3, out 0, cache read 0, cache write 3000000 (equal-split), cost $7.50 to $12.00",
            "tokens section wrong: others bullet\n{out}"
        );

        // Two models: no cost on any bullet.
        let two = [("claude-code", "claude-sonnet-5-5"), ("codex", "gpt-5.5")];
        let out = section(&usage_of(twelve(), &two), &cost);
        assert!(
            out.contains("- t12: 12 calls") && !out.contains("cost $"),
            "tokens section wrong: cost with two models\n{out}"
        );

        // No split: one line with the reason.
        let mut none = usage_of(twelve(), &one);
        none["splits"] =
            json!({"available": false, "reason": "no tool rows inside the task's time window"});
        assert_eq!(
            section(&none, &cost),
            "Where tokens went: not recorded (no tool rows inside the task's time window).\n",
            "tokens section wrong: not recorded"
        );
    }
}
