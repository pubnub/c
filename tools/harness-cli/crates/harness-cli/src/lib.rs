//! Application assembly only: the single executable installs adapters around the shared engine.
mod language;
/// The project hooks files that `doctor` reports and repairs: Cursor and Codex.
static HOOKS_SETUPS: [&dyn harness_core::extensions::HooksSetup; 2] =
    [&harness_client_cursor::HOOKS, &harness_client_codex::HOOKS];
/// The price source of every client, which the cost section of an outcome reads.
static PRICE_SETUPS: [&dyn harness_core::extensions::PriceSetup; 3] = [
    &harness_client_claude::PRICES,
    &harness_client_codex::PRICES,
    &harness_client_cursor::PRICES,
];
/// Assemble the shared engine, built-in languages, client adapter and optional project extension.
pub fn entry() {
    let client: &'static dyn harness_core::extensions::ClientAdapter =
        match std::env::var("HARNESS_CLIENT").as_deref() {
            Ok("none") => harness_core::extensions::no_client(),
            Ok("claude") | Err(_) => &harness_client_claude::CLAUDE,
            Ok("codex") => &harness_client_codex::CODEX,
            Ok("cursor") => &harness_client_cursor::CURSOR,
            Ok(other) => {
                eprintln!(
                    "BLOCKED: unknown HARNESS_CLIENT {other}; use claude, codex, cursor or none"
                );
                std::process::exit(2);
            }
        };
    let setup = harness_core::extensions::install(harness_core::extensions::Services {
        languages: &language::LANGUAGES,
        client,
        hooks: &HOOKS_SETUPS,
        prices: &PRICE_SETUPS,
    });
    if let Err(e) = setup {
        eprintln!("BLOCKED: {e}");
        std::process::exit(2);
    }
    match harness_core::cli::main_inner() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            let words: Vec<String> = std::env::args().filter(|a| a != "--json").collect();
            if words.iter().rev().take(2).collect::<Vec<_>>() == ["stop", "hook"] {
                println!(
                    "{}",
                    serde_json::json!({"systemMessage":format!("Harness Stop adapter unavailable: {e}. No verification success is established; use explicit verification/complete for implementation work.")})
                );
                std::process::exit(0);
            }
            if std::env::args().any(|a| a == "--json") {
                println!("{}", harness_core::blocked::envelope(&*e));
            }
            eprintln!("{}", harness_core::blocked::text(&*e));
            std::process::exit(2);
        }
    }
}
