pub mod infra;
pub mod tunnel;

use crate::prelude::*;

use anylm::Tool;
use osy_skill::Skill;

/// System agent skills.
///
/// * The doc comment of a variant is the skill description that the orchestrator sees.
/// * `#[skill(prompt = "...")]` adds instructions for the skill's own LLM (its domain rules).
///   `#[skill(facts = true)]` would also give it the long-term memory tools.
/// * `#[tool(name = "x", ...)]` needs the module `test` (the snake_case variant name) with
///   `XAction` (a `Deserialize + Schema` struct) and `handle_x(tx, ToolQuery<XAction>)`.
#[derive(Skill, Clone, Copy, Debug, Display, Serialize, Deserialize, Eq, PartialEq, Hash)]
#[serde(rename_all = "snake_case")]
#[display(rename_all = "snake_case")]
pub enum SkillKind {
    /// Remote VPS infrastructure management (diagnostics, users, rsync file transfer, config sync).
    #[tool(
        name = "connect",
        description = "Opens an interactive SSH session to a remote VPS in a new terminal window."
    )]
    #[tool(
        name = "info",
        description = "Fetches diagnostics, CPU/RAM usage, active services, and OS stats from a remote VPS."
    )]
    #[tool(
        name = "user",
        description = "Comprehensive user and SSH key lifecycle management on target Linux VPS."
    )]
    #[tool(
        name = "transfer",
        description = "Uploads or downloads files/directories over SSH."
    )]
    #[tool(
        name = "sync",
        description = "Synchronizes editor configurations (Helix, Neovim, Vim) between local machine and VPS."
    )]
    #[tool(
        name = "ping",
        description = "Measures round-trip latency to a target host using ICMP echo requests."
    )]
    #[tool(
        name = "trace",
        description = "Traces the layer-3 network path/hops to a remote host."
    )]
    #[tool(
        name = "route",
        description = "Performs continuous network route quality analysis using MTR."
    )]
    Infra,

    /// Manages persistent SOCKS5 SSH proxy tunnels.
    #[tool(
        name = "start",
        description = "Starts a persistent SOCKS5 SSH proxy tunnel on a local port.",
        action = "tunnel::TunnelAction"
    )]
    #[tool(
        name = "stop",
        description = "Stops an active SOCKS5 proxy tunnel on a specified local port.",
        action = "tunnel::TunnelAction"
    )]
    #[tool(
        name = "restart",
        description = "Restarts an active SOCKS5 proxy tunnel on a local port.",
        action = "tunnel::TunnelAction"
    )]
    #[tool(
        name = "status",
        description = "Checks the active status and availability of a SOCKS5 proxy tunnel on a local port.",
        action = "tunnel::TunnelAction"
    )]
    Tunnel,
}
