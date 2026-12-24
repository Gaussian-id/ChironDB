//! The session settings the server acts on. Every other name in a `SET` or in
//! the startup options is accepted and ignored, as before.
use std::{collections::HashMap, time::Duration};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Values {
    /// Milliseconds; zero is no limit, as in PostgreSQL.
    statement_timeout: u32,
    /// `default_transaction_read_only`.
    read_only: bool,
}

impl Values {
    /// `None` when the server does not act on `name`.
    fn assign(&mut self, name: &str, value: &str, default: Self) -> Option<Result<(), String>> {
        let to_default = value.eq_ignore_ascii_case("default");
        let known = match name.to_ascii_lowercase().as_str() {
            "statement_timeout" => if to_default {
                Some(default.statement_timeout)
            } else {
                milliseconds(value)
            }
            .map(|value| self.statement_timeout = value),
            "default_transaction_read_only" => if to_default {
                Some(default.read_only)
            } else {
                boolean(value)
            }
            .map(|value| self.read_only = value),
            _ => return None,
        };
        Some(known.ok_or_else(|| format!("invalid value for parameter \"{name}\"")))
    }
}

/// An open transaction.
#[derive(Clone, Copy, Debug)]
struct Transaction {
    /// The session values and what `SET LOCAL` put over them.
    current: Values,
    /// What a rollback restores.
    before: Values,
    read_only: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Settings {
    /// From the startup options; `SET … TO DEFAULT` returns to it.
    default: Values,
    session: Values,
    transaction: Option<Transaction>,
}

impl Settings {
    /// The startup parameters: settings by name, and `-c name=value` or
    /// `--name=value` in `options`. An error is SQLSTATE 22023, as for `set`.
    pub(super) fn startup(params: &HashMap<String, String>) -> Result<Self, String> {
        let mut settings = Self::default();
        for (name, value) in params {
            if name == "options" {
                settings.options(value)?;
            } else {
                settings.set(name, value, false)?;
            }
        }
        settings.default = settings.session;
        Ok(settings)
    }

    fn options(&mut self, options: &str) -> Result<(), String> {
        let mut words = options.split_ascii_whitespace();
        while let Some(word) = words.next() {
            let setting = match word.strip_prefix("--").or_else(|| word.strip_prefix("-c")) {
                Some("") => words.next().unwrap_or_default(),
                Some(setting) => setting,
                None => continue,
            };
            if let Some((name, value)) = setting.split_once('=') {
                self.set(&name.replace('-', "_"), value, false)?;
            }
        }
        Ok(())
    }

    pub(crate) fn set(&mut self, name: &str, value: &str, local: bool) -> Result<(), String> {
        match name.to_ascii_lowercase().as_str() {
            // `RESET ALL`
            "all" => {
                self.session = self.default;
                if let Some(transaction) = &mut self.transaction {
                    transaction.current = self.default;
                }
                return Ok(());
            }
            // `SET TRANSACTION …`; without a transaction it has nothing to act on.
            "transaction" => {
                if let (Some(transaction), Some(mode)) = (&mut self.transaction, access_mode(value))
                {
                    transaction.read_only = mode;
                }
                return Ok(());
            }
            "transaction_read_only" => {
                let mode = if value.eq_ignore_ascii_case("default") {
                    self.current().read_only
                } else {
                    boolean(value)
                        .ok_or_else(|| format!("invalid value for parameter \"{name}\""))?
                };
                if let Some(transaction) = &mut self.transaction {
                    transaction.read_only = mode;
                }
                return Ok(());
            }
            // `SET SESSION CHARACTERISTICS AS TRANSACTION …`
            "characteristics" => {
                return match access_mode(value) {
                    Some(true) => self.set("default_transaction_read_only", "on", false),
                    Some(false) => self.set("default_transaction_read_only", "off", false),
                    None => Ok(()),
                };
            }
            _ => {}
        }
        let default = self.default;
        let mut session = self.session;
        let Some(result) = session.assign(name, value, default) else {
            return Ok(());
        };
        result?;
        if let Some(transaction) = &mut self.transaction {
            transaction
                .current
                .assign(name, value, default)
                .transpose()?;
        }
        // Outside a transaction PostgreSQL only warns that SET LOCAL has no effect.
        if !local {
            self.session = session;
        }
        Ok(())
    }

    pub(crate) fn show(&self, name: &str) -> Option<String> {
        let on = |value| if value { "on" } else { "off" }.to_string();
        Some(match name.to_ascii_lowercase().as_str() {
            "statement_timeout" => duration(self.current().statement_timeout),
            "default_transaction_read_only" => on(self.current().read_only),
            "transaction_read_only" => on(self.read_only()),
            _ => return None,
        })
    }

    /// Whether the statement that runs now may only read.
    pub(super) fn read_only(&self) -> bool {
        self.transaction
            .map_or(self.session.read_only, |open| open.read_only)
    }

    pub(super) fn statement_timeout(&self) -> Option<Duration> {
        let milliseconds = self.current().statement_timeout;
        (milliseconds > 0).then(|| Duration::from_millis(milliseconds.into()))
    }

    /// `read_only` is what BEGIN asked for, if it did.
    pub(super) fn begin(&mut self, read_only: Option<bool>) {
        self.transaction = Some(Transaction {
            current: self.session,
            before: self.session,
            read_only: read_only.unwrap_or(self.session.read_only),
        });
    }

    pub(super) fn end(&mut self, committed: bool) {
        if let Some(open) = self.transaction.take()
            && !committed
        {
            self.session = open.before;
        }
    }

    fn current(&self) -> Values {
        self.transaction.map_or(self.session, |open| open.current)
    }
}

/// Reads a normalized (trimmed, lower case) BEGIN or START TRANSACTION:
/// `None` for any other statement, else the access mode it asks for.
pub(super) fn begin(sql: &str) -> Option<Option<bool>> {
    let modes = ["begin transaction", "begin", "start transaction"]
        .iter()
        .find_map(|start| sql.strip_prefix(start))?;
    match modes {
        "" => Some(None),
        " read only" => Some(Some(true)),
        " read write" => Some(Some(false)),
        _ => None,
    }
}

/// The access mode among the modes of a `SET TRANSACTION`; the last one counts.
fn access_mode(modes: &str) -> Option<bool> {
    let modes = modes.to_ascii_lowercase();
    match (modes.rfind("read only"), modes.rfind("read write")) {
        (None, None) => None,
        (only, write) => Some(only > write),
    }
}

fn boolean(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Some(true),
        "off" | "false" | "no" | "0" => Some(false),
        _ => None,
    }
}

const UNITS: [(&str, u64); 5] = [
    ("d", 86_400_000),
    ("h", 3_600_000),
    ("min", 60_000),
    ("s", 1_000),
    ("ms", 1),
];

/// A whole number of milliseconds, or a whole number with a PostgreSQL unit.
fn milliseconds(value: &str) -> Option<u32> {
    let value = value.trim();
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = value.split_at(digits);
    let unit = match unit.trim() {
        "" => 1,
        unit => UNITS.iter().find(|(name, _)| *name == unit)?.1,
    };
    let total = number.parse::<u64>().ok()?.checked_mul(unit)?;
    // PostgreSQL's largest value.
    u32::try_from(total)
        .ok()
        .filter(|total| i32::try_from(*total).is_ok())
}

/// PostgreSQL shows the largest unit that divides the value.
fn duration(milliseconds: u32) -> String {
    UNITS
        .iter()
        .find(|(_, size)| milliseconds > 0 && u64::from(milliseconds) % size == 0)
        .map_or_else(
            || "0".into(),
            |(name, size)| format!("{}{name}", u64::from(milliseconds) / size),
        )
}
