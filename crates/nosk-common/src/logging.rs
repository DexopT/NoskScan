//! Tracing subscriber setup.

use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::fmt;

use crate::error::{Error, Result};

/// Initialise the global tracing subscriber.
///
/// Verbosity maps to `warn` (0), `info` (1), `debug` (2) and `trace` (3+)
/// unless `RUST_LOG` is set, which always wins. `quiet` forces `error`.
pub fn init(verbosity: u8, quiet: bool, no_color: bool) -> Result<()> {
    let default_level = if quiet {
        "error"
    } else {
        match verbosity {
            0 => "warn",
            1 => "info",
            2 => "debug",
            _ => "trace",
        }
    };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("nosk={default_level},{default_level}")));
    let builder = fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(!no_color);
    builder
        .try_init()
        .map_err(|err| Error::Other(format!("failed to initialise logging: {err}")))
}
