pub mod infra;
pub mod tunnel;
pub mod proxy;

use crate::prelude::*;

use anylm::Tool;
use osy_skill::Skill;

/// System agent skills.
///
/// * The doc comment of a variant is the skill description that the orchestrator sees.
/// * `#[skill(prompt = "...")]` adds instructions for the skill's own LLM (its domain rules).
///   `#[skill(facts = true)]` would also give it the long-term memory tools.
/// * `#[tool(name = "x", ...)]` needs the module named after the variant in snake_case (e.g. `infra`) with
///   `XAction` (a `Deserialize + Schema` struct) and `handle_x(tx, ToolQuery<XAction>)`.
#[derive(Skill, Clone, Copy, Debug, Display, Serialize, Deserialize, Eq, PartialEq, Hash)]
#[serde(rename_all = "snake_case")]
#[display(rename_all = "snake_case")]
pub enum SkillKind {
    /// Remote VPS infrastructure management (diagnostics, users, SSH hardening, file transfer, running bash scripts on the server).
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
        description = "Uploads or downloads files/directories over SSH (streamed, directories are packed with tar)."
    )]
    #[tool(
        name = "bash",
        description = "Runs a bash script on the remote VPS (as the login user, root by default) and returns its output and exit code."
    )]
    #[tool(
        name = "setup",
        description = "Hardens SSH on the VPS: disables password login and keeps key-only authentication (verifies key login first, rolls back on failure)."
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

    /// Proxy (Xray: VLESS + REALITY + XTLS-Vision over raw TCP by default, XHTTP as an alternative, no domain or certificate): installs and repairs the VPS server and the local TUN client in one step, and manages the list of domains/processes that go through the VPS.
    #[skill(
        prompt = "The default transport is raw TCP (VLESS + Vision, the fastest). If the user says that connections get cut or banned after a while (long TCP sessions are banned), or asks for XHTTP, run `install` with `transport=xhttp` (slower, but reliable); `transport=tcp` switches back. A plain `install` keeps the transport the server already has.\n\
        To set everything up call `install` (VPS server + local client in one go). If the VPS already runs Xray, `install` joins it without touching it, so the same call sets up a second machine. If anything is broken, call `status`, then `restart` or `install` again: both repair the setup by themselves.\n\
        All settings live in one portable TOML file (`~/.config/osy-infra/proxy.toml`: [server], [settings], [routing] lists proxy/direct/block). Manage the lists with `add_rule` / `remove_rule` (domains, IPs, `process:<name>`), show them with `rules`, pick the default route with `set_default`. When the user edits the file by hand, call `refresh`: it rebuilds the client config and restarts only the local client, much faster than `restart`.\n\
        Never edit Xray config files or systemd units, never run xray commands by hand, never read or write files yourself and never create an empty config: the tools do all of it.\n\
        If you ever have to run a shell command that needs root (systemctl, writing under /etc or /usr, installing packages), write it with `sudo` from the very first attempt, e.g. `sudo systemctl status osy-proxy`. Never try it without `sudo` first: the CLI asks the user for the password only for commands that start with `sudo`, and a bare command just fails with `permission denied`.\n\
        `uninstall` also removes Xray from the VPS: confirm with the user first unless they clearly asked for it.\n\
        Never print private keys. The share link (`link`) comes back as a ```qrcode block that the client renders as a QR code for a phone: show it to the user exactly as returned, without changing or unwrapping it."
    )]
    #[tool(
        name = "install",
        description = "Sets up everything in one call: Xray (VLESS + REALITY + Vision over raw TCP by default, `transport=xhttp` for XHTTP) on the VPS over SSH and the local TUN client. If the VPS already runs a working Xray it is only joined (keys and UUID are reused, the server is not restarted), so this also sets up a second machine; a copied proxy.toml with a [server] section works too. Otherwise the server is installed or repaired. Idempotent. Remembers the VPS in proxy.toml, so `host` is needed only the first time. Use `only` to do just the server or just the client.",
        action = "proxy::InstallAction"
    )]
    #[tool(
        name = "status",
        description = "Shows the state of the local client and the VPS server, detects problems (empty or invalid config, unit pointing to the wrong config, port not listening) and says what to do next.",
        action = "proxy::ScopeAction"
    )]
    #[tool(
        name = "restart",
        description = "Restarts the client and the server, re-checking the config and systemd unit first (self-repair). Rebuilds the client config from the current proxy.toml first.",
        action = "proxy::ScopeAction"
    )]
    #[tool(
        name = "refresh",
        description = "Fast way to apply a hand edit of proxy.toml: rebuilds the client config from the file, validates it and restarts ONLY the local client (the VPS server is not touched).",
        action = "proxy::NoArgs"
    )]
    #[tool(
        name = "logs",
        description = "Shows recent log lines of the local client and of the VPS server.",
        action = "proxy::ScopeAction"
    )]
    #[tool(
        name = "start",
        description = "Starts the local Xray client (TUN) with the current rules.",
        action = "proxy::NoArgs"
    )]
    #[tool(
        name = "stop",
        description = "Stops the local Xray client: all traffic goes directly again.",
        action = "proxy::NoArgs"
    )]
    #[tool(
        name = "rotate",
        description = "Issues a new UUID, REALITY keys and shortId on the server and reconfigures the local client. Old share links stop working.",
        action = "proxy::InstallAction"
    )]
    #[tool(
        name = "link",
        description = "Shows the vless:// share link of the saved server as a QR code (a ```qrcode block) to scan with a phone.",
        action = "proxy::NoArgs"
    )]
    #[tool(
        name = "uninstall",
        description = "Removes the local client service and Xray from the VPS (removes the [server] section of proxy.toml; the routing lists are kept). Destructive: use `only` to remove one side.",
        action = "proxy::ScopeAction"
    )]
    #[tool(
        name = "rules",
        description = "Shows the routing lists from proxy.toml (and its path): which domains, IPs and processes go through the VPS (proxy), bypass it (direct) or are blocked, plus the default for unmatched traffic.",
        action = "proxy::ListRulesAction"
    )]
    #[tool(
        name = "add_rule",
        description = "Adds domains, IPs or `process:<name>` entries to the routing list (proxy by default, or direct/block). Applied live.",
        action = "proxy::AddRuleAction"
    )]
    #[tool(
        name = "remove_rule",
        description = "Removes entries from the routing list. Applied live.",
        action = "proxy::RemoveRuleAction"
    )]
    #[tool(
        name = "set_default",
        description = "Chooses what happens to traffic that matches no rule: `direct` (only listed traffic uses the VPS) or `proxy` (everything does). Applied live.",
        action = "proxy::SetDefaultAction"
    )]
    Proxy,
}
