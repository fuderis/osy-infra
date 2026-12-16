//! Agent configuration module.
//!
//! * [`Config`] — the agent's own `config.toml` (currently empty).
//! * [`Proxy`]  — the portable proxy configuration `proxy.toml`: the server profile written by
//!   `install`, the client settings and the routing lists. It is an `atoman` config like [`Config`]
//!   (the library reads and writes the file), so the `proxy` skill never touches the file system
//!   itself. Edit the file by hand and call the `refresh` tool to apply it.

pub mod proxy;
pub use proxy::*;

use crate::prelude::*;
use atoman::Config;

/// Agent configuration.
#[derive(Default, Clone, Debug, Serialize, Deserialize, Config)]
pub struct Config {}
