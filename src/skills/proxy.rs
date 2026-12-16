//! Proxy skill: VLESS + REALITY + XTLS-Vision over raw TCP (default) or XHTTP, no domain, no certificate.
//!
//! Raw TCP is the default (the fastest). `transport=xhttp` is the alternative for networks where
//! long TCP sessions get banned quickly: slower, but reliable. A plain `install` never switches a
//! server that already works; only an explicit `transport` does.
//!
//! Flat tools that adapt to the current state (no `server`/`client` choice for the caller):
//!
//! * `install`, `rotate`  — set up / re-key the VPS server over SSH **and** the local TUN client.
//!   `install` joins an already working server without touching it, so it also configures a
//!   second machine. `transport=xhttp|tcp` re-deploys the server with that transport.
//! * `status`, `restart`, `logs`, `uninstall` — act on both sides, auto-detecting what exists.
//! * `start`, `stop`, `link` — local client on/off, share link (as a QR code) for phones.
//! * `refresh` — fast path after hand-editing `proxy.toml`: reloads the file, rebuilds the client
//!   config and restarts only the local client (the server is not touched).
//! * `rules`, `add_rule`, `remove_rule`, `set_default` — the routing lists.
//!
//! Everything lives in one portable TOML file (`~/.config/osy-infra/proxy.toml`), the [`Proxy`]
//! config in `config.rs`: the `[server]` profile written by `install`, `[settings]` and the
//! `[routing]` lists. The `atoman` config machinery reads and writes it, this module never
//! touches the file system.
//!
//! The agent never spawns processes itself and never reads or writes files: the user and the
//! kernel may be on different machines and the agent is isolated. Everything that touches the
//! user's computer (systemd, `/etc`, the `xray` binary) is a shell script sent to the client with
//! `event!(Dialog::silent_script(..))`, see `utils::client`. Scripts that need root start with
//! `sudo`, so the CLI asks for the password itself. The VPS is managed over SSH.

use crate::{
    prelude::*,
    utils::{self, ExecOutput, SshConnection},
};

use crate::config::{self, Bucket, Rules, Server, Transport};

use std::{net::IpAddr, sync::LazyLock};

const SERVER_SCRIPT: &str = include_str!("../../scripts/proxy_server.sh");

const UNIT_NAME: &str = "osy-proxy";
const ETC_DIR: &str = "/etc/osy-proxy";
/// Names used before the skill was renamed; removed on install/uninstall.
const LEGACY_UNIT_NAME: &str = "osy-xray";
const LEGACY_ETC_DIR: &str = "/etc/osy-xray";
const TUN_NAME: &str = "osy0";

/// Serializes config applications.
static APPLY_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

// ---------------------------------------------------------------------------
// Tool payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Schema)]
pub struct InstallAction {
    /// VPS to set up, e.g. 'root@203.0.113.7'. Omit to reuse the server saved by a previous
    /// install, or DEFAULT_VPS_HOST.
    pub host: Option<String>,
    /// Path to private SSH key file. Defaults to the saved one, then ~/.ssh/id_ed25519.
    pub ssh_file: Option<String>,
    /// Port Xray listens on (default: 443, or the port from a previous install).
    pub port: Option<u16>,
    /// REALITY camouflage host (a TLS 1.3 + h2 site). Omit to auto-pick the fastest vetted one.
    pub sni: Option<String>,
    /// Transport: `tcp` (default: raw VLESS + Vision, the fastest) or `xhttp` (slower, but long
    /// TCP sessions get banned quickly; pick it where raw TCP gets banned).
    pub transport: Option<String>,
    /// Pin an Xray release (e.g. 'v26.6.27'). Omit for the latest.
    pub version: Option<String>,
    /// Limit the work to one side: `server` (VPS only) or `client` (local TUN client only, needs a
    /// saved profile). Omit to set up both.
    pub only: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct ScopeAction {
    /// Limit to one side: `server` (the VPS) or `client` (this computer). Omit for both.
    pub only: Option<String>,
    /// VPS host (e.g. 'root@203.0.113.7'). Omit to use the saved server or DEFAULT_VPS_HOST.
    pub host: Option<String>,
    /// Path to private SSH key file. Defaults to the saved one, then ~/.ssh/id_ed25519.
    pub ssh_file: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct NoArgs {
    /// Not used, leave empty.
    pub unused: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct ListRulesAction {
    /// Show only one section: `proxy`, `direct` or `block`. Omit to show all.
    pub section: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct AddRuleAction {
    /// Entries separated by commas, spaces or new lines. Domains: `youtube.com`, `full:a.b.com`,
    /// `keyword:foo`, `regexp:...`, `geosite:openai`. IPs: `1.2.3.0/24`, `geoip:telegram`.
    /// Processes: `process:telegram-desktop` or `process:/usr/bin/curl`.
    pub entries: String,
    /// Where to add: `proxy` (through the VPS, default), `direct` (bypass the VPS) or `block`.
    pub section: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct RemoveRuleAction {
    /// Entries to remove, in the same format as `add_rule`.
    pub entries: String,
    /// Section to remove from. Omit to remove from every section.
    pub section: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct SetDefaultAction {
    /// What happens to traffic that matches no rule: `direct` (only listed traffic uses the VPS)
    /// or `proxy` (everything does).
    pub value: String,
}

/// Internal request of the shared rules editor.
#[derive(Debug)]
struct RulesAction {
    action: &'static str,
    entries: Option<String>,
    section: Option<String>,
    value: Option<String>,
}

// ---------------------------------------------------------------------------
// Config (proxy.toml): server profile + settings + routing, see `config.rs`
// ---------------------------------------------------------------------------

/// Where the portable config lives (`~/.config/osy-infra/proxy.toml`).
fn config_path() -> PathBuf {
    Proxy::path()
}

/// The parts of `proxy.toml` the tools work with.
struct Loaded {
    server: Option<Server>,
    rules: Rules,
}

/// Current in-memory `proxy.toml` (`refresh` re-reads the file).
async fn load_config() -> Result<Loaded> {
    let cfg = Proxy::get();
    let cfg = Proxy::clone(&cfg);
    let rules = cfg.rules();
    Ok(Loaded {
        server: cfg.server,
        rules,
    })
}

/// Re-reads `proxy.toml` from disk (after a hand edit). A broken file is reported with its line
/// and the previous in-memory config stays in use.
async fn reload_config() -> Result<()> {
    let fresh = Proxy::read().await.map_err(|e| {
        Error::Custom(format!(
            "`{}` could not be read: {e}",
            config_path().display()
        ))
    })?;
    let mut guard = Proxy::lock().await;
    *guard = fresh;
    Ok(())
}

/// Edits `proxy.toml` on a copy and saves it; the closure's error leaves everything untouched.
async fn edit_config<R>(f: impl FnOnce(&mut Proxy) -> StdResult<R, String>) -> Result<R> {
    let mut guard = Proxy::lock().await;
    let mut draft: Proxy = Proxy::clone(&guard);
    let out = f(&mut draft).map_err(Error::Custom)?;
    *guard = draft;
    guard.save().await?;
    Ok(out)
}

fn no_server_error() -> Error {
    Error::Custom(format!(
        "No server is configured yet. Run the `install` tool (with the VPS `host`), or copy a \
         `proxy.toml` that has a [server] section to `{}`, call `refresh` and run `install`.",
        config_path().display()
    ))
}

/// Splits a loaded config into the server profile and the routing rules.
fn split_config(cfg: Loaded) -> Result<(Server, Rules)> {
    let server = cfg.server.ok_or_else(no_server_error)?;
    Ok((server, cfg.rules))
}

async fn load_profile() -> Result<Server> {
    Ok(load_config().await?.server.ok_or_else(no_server_error)?)
}

async fn save_profile(profile: &Server) -> Result<()> {
    edit_config(|p| {
        p.server = Some(profile.clone());
        Ok(())
    })
    .await
}

/// Drops the `[server]` section (the routing and settings stay).
async fn clear_profile() -> Result<()> {
    edit_config(|p| {
        p.server = None;
        Ok(())
    })
    .await
}

/// A process name longer than 15 bytes can show up truncated (kernel `comm`), so match both.
fn process_variants(name: &str) -> Vec<String> {
    let mut out = vec![name.to_string()];
    if !name.contains('/') && name.len() > 15 {
        let short: String = name.chars().take(15).collect();
        if short != name {
            out.push(short);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Client config generation
// ---------------------------------------------------------------------------

fn bucket_rules(
    tag: &str,
    bucket: &Bucket,
    geosite: bool,
    geoip: bool,
    warnings: &mut Vec<String>,
) -> Vec<JsonValue> {
    let mut out = Vec::new();

    // entries that need a geo file the machine doesn't have would make Xray refuse to start
    let domains: Vec<&String> = bucket
        .domains
        .iter()
        .filter(|d| {
            let needs_geosite = d.starts_with("geosite:") || d.starts_with("ext:");
            if needs_geosite && !geosite {
                warnings.push(format!("`{d}` skipped: geosite.dat was not found"));
                return false;
            }
            true
        })
        .collect();
    let ips: Vec<&String> = bucket
        .ips
        .iter()
        .filter(|i| {
            if i.starts_with("geoip:") && !geoip {
                warnings.push(format!("`{i}` skipped: geoip.dat was not found"));
                return false;
            }
            true
        })
        .collect();

    if !domains.is_empty() {
        out.push(json!({ "type": "field", "domain": domains, "outboundTag": tag }));
    }
    if !ips.is_empty() {
        out.push(json!({ "type": "field", "ip": ips, "outboundTag": tag }));
    }
    if !bucket.processes.is_empty() {
        let procs: Vec<String> = bucket
            .processes
            .iter()
            .flat_map(|p| process_variants(p))
            .collect();
        out.push(json!({ "type": "field", "process": procs, "outboundTag": tag }));
    }
    out
}

/// Builds the full Xray client config: a TUN inbound, the VLESS+REALITY outbound and the rules.
/// `geosite` / `geoip` tell whether the client machine has `geosite.dat` / `geoip.dat` (entries
/// that need a missing file are skipped, otherwise Xray would refuse to start).
fn build_client_config(
    profile: &Server,
    rules: &Rules,
    geosite: bool,
    geoip: bool,
) -> (JsonValue, Vec<String>) {
    let mut warnings = rules.warnings.clone();

    let mut routing: Vec<JsonValue> = Vec::new();

    // never route the connection to the VPS itself back into the tunnel
    if profile.host.parse::<IpAddr>().is_ok() {
        routing.push(json!({ "type": "field", "ip": [profile.host], "outboundTag": "direct" }));
    }

    routing.extend(bucket_rules(
        "block",
        &rules.block,
        geosite,
        geoip,
        &mut warnings,
    ));
    routing.extend(bucket_rules(
        "direct",
        &rules.direct,
        geosite,
        geoip,
        &mut warnings,
    ));

    // LAN and loopback always stay local
    routing.push(json!({
        "type": "field",
        "ip": [
            "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
            "100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"
        ],
        "outboundTag": "direct"
    }));

    routing.extend(bucket_rules(
        "proxy",
        &rules.proxy,
        geosite,
        geoip,
        &mut warnings,
    ));

    // everything else
    let default_tag = if rules.default_proxy {
        "proxy"
    } else {
        "direct"
    };
    routing.push(json!({ "type": "field", "network": "tcp,udp", "outboundTag": default_tag }));

    let mut gateway = vec!["198.18.0.1/30"];
    let mut system_routes = vec!["0.0.0.0/0"];
    if rules.ipv6 {
        gateway.push("fc00:198:18::1/64");
        system_routes.push("::/0");
    }

    let mut reality = json!({
        "fingerprint": rules.fingerprint,
        "serverName": profile.sni,
        // `password` is the current name, `publicKey` the pre-2025 one: send both
        "password": profile.public_key,
        "publicKey": profile.public_key,
        "shortId": profile.short_id,
        "spiderX": "/"
    });
    // XHTTP carries the VLESS stream itself: the Vision flow exists only for raw TCP
    let (user, stream) = match profile.transport {
        Transport::Tcp => (
            json!({ "id": profile.uuid, "encryption": "none", "flow": "xtls-rprx-vision" }),
            json!({ "network": "tcp", "security": "reality", "realitySettings": reality.take() }),
        ),
        Transport::Xhttp => (
            json!({ "id": profile.uuid, "encryption": "none" }),
            json!({
                "network": "xhttp",
                "security": "reality",
                "realitySettings": reality.take(),
                "xhttpSettings": { "path": profile.path, "mode": rules.xhttp_mode }
            }),
        ),
    };

    let config = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "tun-in",
            "port": 0,
            "protocol": "tun",
            "settings": {
                "name": TUN_NAME,
                "mtu": 1500,
                "gateway": gateway,
                "autoSystemRoutingTable": system_routes,
                // binds Xray's own sockets to the physical NIC, so nothing loops back into the TUN
                "autoOutboundsInterface": "auto"
            },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"],
                "routeOnly": !rules.sniff_override
            }
        }],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": { "vnext": [{
                    "address": profile.host,
                    "port": profile.port,
                    "users": [user]
                }] },
                "streamSettings": stream
            },
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
        ],
        "routing": { "domainStrategy": "AsIs", "rules": routing }
    });

    (config, warnings)
}

// ---------------------------------------------------------------------------
// Local client management (runs on the USER's machine, through the CLI)
// ---------------------------------------------------------------------------

/// What the client machine looks like right now (collected by one cheap unprivileged script).
#[derive(Debug, Default, Clone)]
struct ClientState {
    /// `systemctl` exists (the service is a systemd unit, so Linux only).
    systemd: bool,
    /// Path of the `xray` binary, if installed.
    xray: Option<String>,
    geosite: bool,
    geoip: bool,
    /// The `osy-xray` unit file exists.
    unit: bool,
    /// The unit is running.
    active: bool,
    /// The TUN interface is up.
    tun: bool,
}

fn probe_script() -> String {
    r#"export PATH="$PATH:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin"
x=$(command -v xray 2>/dev/null || true)
if [ -z "$x" ]; then for p in /usr/local/bin/xray /usr/bin/xray; do [ -x "$p" ] && { x=$p; break; }; done; fi
echo "xray=$x"
geo() { for d in "${XRAY_LOCATION_ASSET:-}" /usr/local/share/xray /usr/share/xray /usr/lib/xray /opt/xray; do [ -n "$d" ] && [ -f "$d/$1" ] && return 0; done; return 1; }
geo geosite.dat && echo geosite=1 || echo geosite=0
geo geoip.dat && echo geoip=1 || echo geoip=0
command -v systemctl >/dev/null 2>&1 && echo systemd=1 || echo systemd=0
[ -f /etc/systemd/system/@UNIT@.service ] && echo unit=1 || echo unit=0
systemctl is-active --quiet @UNIT@ 2>/dev/null && echo active=1 || echo active=0
[ -e /sys/class/net/@TUN@ ] && echo tun=1 || echo tun=0
"#
    .replace("@UNIT@", UNIT_NAME)
    .replace("@TUN@", TUN_NAME)
}

async fn client_state(tx: &Sender<Bytes>) -> Result<ClientState> {
    let out = utils::run_client(tx, &probe_script(), utils::QUICK).await?;
    if !out.success() {
        return Err(Error::Custom(format!(
            "Cannot inspect the client machine ({}). The Xray client needs Linux with systemd.",
            failure_text(&out)
        ))
        .into());
    }

    let mut st = ClientState::default();
    for line in out.stdout.lines() {
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let on = value.trim() == "1";
        match key {
            "xray" => st.xray = non_empty(Some(value)),
            "geosite" => st.geosite = on,
            "geoip" => st.geoip = on,
            "systemd" => st.systemd = on,
            "unit" => st.unit = on,
            "active" => st.active = on,
            "tun" => st.tun = on,
            _ => {}
        }
    }
    Ok(st)
}

/// Last `n` lines of a text.
fn tail_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

/// What went wrong, for an error message: stderr first, then the tail of stdout. Never empty.
fn failure_text(out: &ExecOutput) -> String {
    let err = tail_lines(out.stderr.trim(), 40);
    let std_out = tail_lines(&visible_output(&out.stdout), 15);
    match (err.is_empty(), std_out.is_empty()) {
        (true, true) => format!(
            "the command printed nothing (exit status {})",
            out.code.map_or("unknown".to_string(), |c| c.to_string())
        ),
        (false, true) => err,
        (true, false) => std_out,
        (false, false) => format!("{err}\n--- stdout ---\n{std_out}"),
    }
}

/// Installs the Xray binary on the client if it's missing. Returns true if it was installed now.
async fn ensure_xray_installed(tx: &Sender<Bytes>, state: &ClientState) -> Result<bool> {
    if state.xray.is_some() {
        return Ok(false);
    }

    event!(Thinking("Xray is not installed locally, installing..."))?;
    // starts with `sudo`: the CLI asks the user for the password
    let script = utils::sudo_bash(
        r#"set -e
if command -v pacman >/dev/null 2>&1; then
  pacman -S --needed --noconfirm xray
else
  tmp=$(mktemp)
  curl -fsSL --retry 3 -o "$tmp" https://github.com/XTLS/Xray-install/raw/main/install-release.sh
  bash "$tmp" install
  rm -f "$tmp"
fi
# the stock service would run with an empty config (or a foreign one), we use our own unit
systemctl disable --now xray >/dev/null 2>&1 || true
command -v xray >/dev/null"#,
    );
    let out = utils::run_client(tx, &script, utils::LONG).await?;
    if !out.success() {
        return Err(Error::Custom(format!(
            "Failed to install Xray locally: {}",
            failure_text(&out)
        ))
        .into());
    }
    Ok(true)
}

/// Result of `apply_config`.
struct Applied {
    message: String,
    /// The client config on the machine was replaced (a running client must be restarted).
    changed: bool,
}

/// Regenerates the client config from `proxy.toml`, validates it **on the client** and installs it
/// into `/etc/osy-xray`. It does not restart anything: the caller decides (`service_control`).
/// `force` rewrites the file even if it is identical to the installed one.
async fn apply_config(tx: &Sender<Bytes>, state: &ClientState, force: bool) -> Result<Applied> {
    let _guard = APPLY_LOCK.lock().await;

    let (profile, rules) = split_config(load_config().await?)?;
    let (config, warnings) = build_client_config(&profile, &rules, state.geosite, state.geoip);
    let rendered = json::to_string_pretty(&config)?;

    let mut notes = String::new();
    for w in &warnings {
        notes.push_str(&format!("\n⚠️ {w}"));
    }

    // The config travels inside the script (the agent has no access to the client's files) and the
    // comparison with the installed one happens on the client too. It is validated in a scratch
    // file first: a broken rule must never replace the working one.
    let script = utils::sudo_bash(
        &r#"tmp=$(mktemp /tmp/osy-proxy.XXXXXX.json)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<'OSY_CLIENT_JSON_EOF'
@JSON@
OSY_CLIENT_JSON_EOF
if [ "@FORCE@" != 1 ] && [ -f @ETC@/client.json ] && cmp -s "$tmp" @ETC@/client.json; then
  echo OSY_UNCHANGED
  exit 0
fi
xray_bin=$(command -v xray) || { echo "xray is not installed" >&2; exit 21; }
if ! test_out=$("$xray_bin" run -test -c "$tmp" 2>&1); then
  printf '%s\n' "$test_out" >&2
  exit 22
fi
install -d -m 755 @ETC@
install -m 600 -o root -g root "$tmp" @ETC@/client.json
echo OSY_APPLIED"#
            .replace("@ETC@", ETC_DIR)
            .replace("@FORCE@", if force { "1" } else { "0" })
            .replace("@JSON@", &rendered),
    );
    let out = utils::run_client(tx, &script, utils::LONG).await?;
    match out.code {
        Some(0) => {}
        Some(21) => {
            return Err(Error::Custom(
                "Xray is not installed locally. Run the `install` tool.".into(),
            )
            .into());
        }
        Some(22) => {
            return Err(Error::Custom(format!(
                "Xray rejected the generated config, the working config was left untouched:\n{}",
                failure_text(&out)
            ))
            .into());
        }
        _ => {
            return Err(Error::Custom(format!(
                "Failed to install the client config: {}",
                failure_text(&out)
            ))
            .into());
        }
    }

    if out.stdout.contains("OSY_UNCHANGED") {
        return Ok(Applied {
            message: format!("Client config is already up to date.{notes}"),
            changed: false,
        });
    }

    Ok(Applied {
        message: format!(
            "Client config updated ({}, {} proxy, {} direct, {} block entries; default: {}).{notes}",
            profile.transport.as_str(),
            rules.proxy.len(),
            rules.direct.len(),
            rules.block.len(),
            if rules.default_proxy {
                "proxy"
            } else {
                "direct"
            },
        ),
        changed: true,
    })
}

async fn install_client(tx: &Sender<Bytes>) -> Result<()> {
    load_profile().await?;

    let mut state = client_state(tx).await?;
    if !state.systemd {
        return Err(Error::Custom(
            "The local client runs as a systemd service, but `systemctl` was not found on this computer."
                .into(),
        )
        .into());
    }

    let installed_now = ensure_xray_installed(tx, &state).await?;
    if installed_now {
        // the package may have brought geosite.dat / geoip.dat with it
        state = client_state(tx).await?;
    }
    let xray = state
        .xray
        .clone()
        .ok_or_else(|| Error::Custom("Xray binary not found after installation.".into()))?;

    event!(Thinking("Generating the client config..."))?;
    let applied = apply_config(tx, &state, true).await?;

    event!(Thinking("Installing and starting the systemd service..."))?;
    let script = utils::sudo_bash(
        &r#"# the skill used to be called xray: stop the old unit, it would hold the TUN interface
systemctl disable --now @LEGACY@ >/dev/null 2>&1 || true
rm -f /etc/systemd/system/@LEGACY@.service
rm -rf @LEGACY_ETC@
cat > /etc/systemd/system/@UNIT@.service <<'OSYUNIT'
[Unit]
Description=Osy proxy client (TUN, VLESS + REALITY)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=@XRAY@ run -c @ETC@/client.json
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
OSYUNIT
systemctl daemon-reload
systemctl enable @UNIT@ >/dev/null 2>&1
systemctl restart @UNIT@
sleep 2
if systemctl is-active --quiet @UNIT@; then echo OSY_STATE=active; else echo OSY_STATE=inactive; journalctl -u @UNIT@ -n 25 --no-pager 2>&1 || true; fi"#
            .replace("@LEGACY_ETC@", LEGACY_ETC_DIR)
            .replace("@LEGACY@", LEGACY_UNIT_NAME)
            .replace("@UNIT@", UNIT_NAME)
            .replace("@XRAY@", &xray)
            .replace("@ETC@", ETC_DIR),
    );
    let out = utils::run_client(tx, &script, utils::LONG).await?;
    if !out.success() {
        return Err(Error::Custom(format!(
            "Failed to set up the service: {}",
            failure_text(&out)
        ))
        .into());
    }
    let svc = parse_service_state(&out.stdout);
    if !svc.active {
        return Err(Error::Custom(format!(
            "The `{UNIT_NAME}` service failed to start. Last log lines:\n{}",
            svc.logs
        ))
        .into());
    }

    event!(Answer(
        "✅ Xray client is running{}.\n\n{}\n\nTraffic matching `{}` goes through the VPS. \
             Edit that file (or use the `add_rule` / `remove_rule` tools), then run `refresh` \
             to apply a hand edit.",
        if installed_now {
            " (Xray was installed)"
        } else {
            ""
        },
        applied.message,
        config_path().display()
    ))?;
    Ok(())
}

/// True if the client's systemd unit is installed (false also if the machine cannot be inspected).
async fn client_unit_present(tx: &Sender<Bytes>) -> bool {
    client_state(tx).await.is_ok_and(|s| s.unit)
}

/// State of the service after a `service_control` call.
struct ServiceState {
    active: bool,
    /// Journal lines printed by the script when the unit is not running.
    logs: String,
}

fn parse_service_state(stdout: &str) -> ServiceState {
    let mut active = false;
    let mut logs = Vec::new();
    let mut after_state = false;
    for line in stdout.lines() {
        if let Some(v) = line.trim().strip_prefix("OSY_STATE=") {
            active = v.trim() == "active";
            after_state = true;
        } else if after_state {
            logs.push(line);
        }
    }
    ServiceState {
        active,
        logs: logs.join("\n").trim().to_string(),
    }
}

/// `systemctl <verb> osy-xray` on the client (root rights: the CLI asks for the password).
/// Waits a moment and reports whether the unit really runs; the journal comes along if it doesn't.
async fn service_control(tx: &Sender<Bytes>, verb: &str) -> Result<ServiceState> {
    let wait = if verb == "stop" { 1 } else { 2 };
    let script = utils::sudo_bash(
        &r#"if ! systemctl @VERB@ @UNIT@; then
  echo "systemctl @VERB@ @UNIT@ failed" >&2
  journalctl -u @UNIT@ -n 25 --no-pager >&2 || true
  exit 31
fi
sleep @WAIT@
if systemctl is-active --quiet @UNIT@; then echo OSY_STATE=active; else echo OSY_STATE=inactive; journalctl -u @UNIT@ -n 25 --no-pager 2>&1 || true; fi"#
            .replace("@VERB@", verb)
            .replace("@UNIT@", UNIT_NAME)
            .replace("@WAIT@", &wait.to_string()),
    );
    let out = utils::run_client(tx, &script, utils::LONG).await?;
    if !out.success() {
        return Err(Error::Custom(format!(
            "`systemctl {verb} {UNIT_NAME}` failed: {}",
            failure_text(&out)
        ))
        .into());
    }
    Ok(parse_service_state(&out.stdout))
}

/// Recent journal lines of the client service.
async fn recent_logs(tx: &Sender<Bytes>, lines: usize) -> String {
    let script = utils::sudo_bash(&format!(
        "journalctl -u {UNIT_NAME} -n {lines} --no-pager 2>&1"
    ));
    match utils::run_client(tx, &script, utils::LONG).await {
        Ok(out) => out.stdout.trim().to_string(),
        Err(e) => format!("(cannot read the journal: {e})"),
    }
}

// ---------------------------------------------------------------------------
// Shared core: scope, SSH target, server script runner
// ---------------------------------------------------------------------------

/// Which side(s) a tool acts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    Both,
    Server,
    Client,
}

fn parse_scope(only: Option<&str>) -> Result<Scope> {
    match only.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("both") | Some("all") => Ok(Scope::Both),
        Some("server") => Ok(Scope::Server),
        Some("client") => Ok(Scope::Client),
        Some(other) => Err(Error::Custom(format!(
            "`only` must be `server` or `client`, got `{other}`."
        ))
        .into()),
    }
}

fn non_empty(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Picks the VPS to talk to: explicit `host`, else the one saved in the profile, else DEFAULT_VPS_HOST.
/// The SSH key follows the same order (explicit, saved, default key).
async fn server_target(
    host: Option<&str>,
    ssh_file: Option<&str>,
) -> Result<(String, Option<String>)> {
    let profile = load_profile().await.ok();
    let target = match non_empty(host) {
        Some(h) => h,
        None => match profile.as_ref().and_then(|p| p.ssh_target.clone()) {
            Some(h) => h,
            None => utils::resolve_host(None)?,
        },
    };
    let key = non_empty(ssh_file).or_else(|| profile.and_then(|p| p.ssh_file));
    Ok((target, key))
}

/// True if there is any way to know which VPS to talk to (so server steps make sense).
async fn server_known(host: Option<&str>) -> bool {
    non_empty(host).is_some()
        || load_profile().await.is_ok_and(|p| p.ssh_target.is_some())
        || std::env::var("DEFAULT_VPS_HOST").is_ok_and(|v| !v.trim().is_empty())
}

#[derive(Debug, Deserialize)]
struct ServerResult {
    uuid: String,
    public_key: String,
    short_id: String,
    sni: String,
    port: u16,
    version: String,
    #[serde(default)]
    transport: String,
    #[serde(default)]
    path: String,
}

/// Finds the machine-readable `OSY_RESULT {json}` line printed by the server script.
fn parse_server_result(stdout: &str) -> Option<ServerResult> {
    stdout
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("OSY_RESULT "))
        .and_then(|j| json::from_str(j).ok())
}

/// Server script output without the machine-readable line.
fn visible_output(stdout: &str) -> String {
    stdout
        .lines()
        .filter(|l| !l.starts_with("OSY_RESULT "))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

struct ServerRun {
    conn: SshConnection,
    target: String,
    key: Option<String>,
    out: ExecOutput,
}

/// Connects to the VPS and runs the server script with `XRAY_ACTION=action`.
async fn run_server_script(
    tx: &Sender<Bytes>,
    action: &str,
    mut env: Vec<(&'static str, String)>,
    host: Option<&str>,
    ssh_file: Option<&str>,
) -> Result<ServerRun> {
    env.insert(0, ("XRAY_ACTION", action.to_string()));

    let (target, key) = server_target(host, ssh_file).await?;
    event!(Thinking("Connecting to `{target}` via SSH..."))?;
    let mut conn = SshConnection::connect(tx, &target, key.as_deref()).await?;
    let out = conn
        .run_script(SERVER_SCRIPT, &env, tx, Some(Duration::from_secs(900)))
        .await?;
    Ok(ServerRun {
        conn,
        target,
        key,
        out,
    })
}

/// Same as `run_server_script`, but a non-zero exit becomes an error carrying the script's message.
async fn run_server_script_ok(
    tx: &Sender<Bytes>,
    action: &str,
    env: Vec<(&'static str, String)>,
    host: Option<&str>,
    ssh_file: Option<&str>,
) -> Result<ServerRun> {
    let run = run_server_script(tx, action, env, host, ssh_file).await?;
    if !run.out.success() {
        return Err(Error::Custom(format!(
            "Xray `{action}` failed on `{}` (exit {}):\n{}\n(the full step log stays on the server in /var/log/osy-xray.log)",
            run.target,
            run.out.code.map_or("?".to_string(), |c| c.to_string()),
            failure_text(&run.out)
        ))
        .into());
    }
    Ok(run)
}

/// Validates the install/rotate parameters and turns them into script environment variables.
fn install_env(p: &InstallAction) -> Result<Vec<(&'static str, String)>> {
    let mut env: Vec<(&'static str, String)> = Vec::new();
    if let Some(port) = p.port {
        if port == 0 {
            return Err(Error::Custom("Port must be between 1 and 65535.".into()).into());
        }
        env.push(("XRAY_PORT", port.to_string()));
    }
    if let Some(t) = non_empty(p.transport.as_deref()) {
        let t = t.to_ascii_lowercase();
        if t != "xhttp" && t != "tcp" {
            return Err(
                Error::Custom(format!("`transport` must be `xhttp` or `tcp`, got `{t}`.")).into(),
            );
        }
        env.push(("XRAY_TRANSPORT", t));
    }
    if let Some(sni) = non_empty(p.sni.as_deref()) {
        let valid = sni.contains('.')
            && sni
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        if !valid {
            return Err(
                Error::Custom(format!("`{sni}` is not a valid host name for `sni`.")).into(),
            );
        }
        env.push(("XRAY_SNI", sni));
    }
    if let Some(v) = non_empty(p.version.as_deref()) {
        if !v
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == 'v')
        {
            return Err(Error::Custom(format!("`{v}` is not a valid Xray version.")).into());
        }
        env.push(("XRAY_VERSION", v));
    }
    Ok(env)
}

// ---------------------------------------------------------------------------
// Server side
// ---------------------------------------------------------------------------

fn profile_from(r: ServerResult, run: &ServerRun) -> (Server, String) {
    let profile = Server {
        host: run.conn.host().to_string(),
        port: r.port,
        uuid: r.uuid,
        public_key: r.public_key,
        short_id: r.short_id,
        sni: r.sni,
        transport: if r.transport == "xhttp" {
            Transport::Xhttp
        } else {
            Transport::Tcp
        },
        path: r.path,
        ssh_target: Some(run.target.clone()),
        ssh_file: run.key.clone(),
    };
    (profile, r.version)
}

/// Saves the server's profile into `proxy.toml` and shows the details and the share link.
async fn finish_server(
    tx: &Sender<Bytes>,
    run: &ServerRun,
    r: ServerResult,
    joined: bool,
) -> Result<Server> {
    let (profile, version) = profile_from(r, run);
    save_profile(&profile).await?;

    let rules = load_config().await?.rules;
    let link = profile.share_link(&rules.fingerprint, &rules.xhttp_mode);
    let headline = if joined {
        format!(
            "✅ Joined the existing Xray {version} on `{}`:{}. The server was not touched, so other devices keep working.",
            profile.host, profile.port
        )
    } else {
        format!(
            "✅ Xray {version} is ready on `{}`:{}.",
            profile.host, profile.port
        )
    };
    let protocol = match profile.transport {
        Transport::Xhttp => "VLESS + REALITY + XHTTP (no domain, no certificate)",
        Transport::Tcp => "VLESS + REALITY + XTLS-Vision over raw TCP (no domain, no certificate)",
    };
    event!(Answer(
        "{headline}\n\n\
             | Parameter | Value |\n|:--|:--|\n\
             | Protocol | {protocol} |\n\
             | Camouflage (SNI) | `{}` |\n\
             | UUID | `{}` |\n\
             | Short ID | `{}` |\n\
             | Config file | `{}` (copy it to another machine to use the same server) |\n\n\
             Share link for phones and other clients (keep it private):\n```\n{link}\n```\n",
        profile.sni,
        profile.uuid,
        profile.short_id,
        config_path().display()
    ))?;
    Ok(profile)
}

/// Installs / re-keys Xray on the VPS (idempotent, keeps existing keys unless `rotate`).
async fn deploy_server(tx: &Sender<Bytes>, p: &InstallAction, action: &str) -> Result<Server> {
    let env = install_env(p)?;
    let run =
        run_server_script_ok(tx, action, env, p.host.as_deref(), p.ssh_file.as_deref()).await?;

    let r = parse_server_result(&run.out.stdout).ok_or_else(|| {
        Error::Custom(format!(
            "The server script finished without a result:\n{}",
            visible_output(&run.out.stdout)
        ))
    })?;

    let profile = finish_server(tx, &run, r, false).await?;
    info!("Xray server `{action}` completed on '{}'.", run.target);
    Ok(profile)
}

enum Probe {
    /// Xray is installed, configured and listening: nothing to do but read its parameters.
    Healthy(ServerResult, ServerRun),
    /// Anything else (not installed, empty config, wrong unit, not listening...) with the reason.
    Unhealthy(String),
}

/// Read-only health check of the VPS. `Err` means the server could not be reached at all.
async fn probe_server(tx: &Sender<Bytes>, p: &InstallAction) -> Result<Probe> {
    let run = run_server_script(
        tx,
        "probe",
        vec![],
        p.host.as_deref(),
        p.ssh_file.as_deref(),
    )
    .await?;
    if run.out.success() {
        if let Some(r) = parse_server_result(&run.out.stdout) {
            return Ok(Probe::Healthy(r, run));
        }
    }
    Ok(Probe::Unhealthy(failure_text(&run.out)))
}

/// Status text of the VPS (what the script reports, including detected problems).
async fn server_status_text(
    tx: &Sender<Bytes>,
    host: Option<&str>,
    ssh_file: Option<&str>,
) -> Result<String> {
    let run = run_server_script_ok(tx, "status", vec![], host, ssh_file).await?;
    let text = visible_output(&run.out.stdout);
    let mut out = format!(
        "## Xray server (`{}`)\n\n```text\n{text}\n```\n",
        run.target
    );
    if text.contains("PROBLEM") {
        out.push_str("\n⚠️ Problems found: run `restart` to try a self-repair, or `install` to rebuild the config.\n");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------

async fn client_status_text(tx: &Sender<Bytes>) -> String {
    let (profile, rules, config_error) = match load_config().await {
        Ok(cfg) => (cfg.server, cfg.rules, None),
        Err(e) => (None, Rules::default(), Some(e.to_string())),
    };
    let state = match client_state(tx).await {
        Ok(s) => s,
        Err(e) => return format!("## Xray client\n\n⚠️ Could not inspect this computer: {e}"),
    };

    let mut text = format!(
        "## Xray client\n\n\
         | Parameter | Value |\n|:--|:--|\n\
         | Service `{UNIT_NAME}` | {} |\n\
         | TUN interface `{TUN_NAME}` | {} |\n\
         | Transport | {} |\n\
         | Server | {} |\n\
         | Default route | {} |\n\
         | Via VPS | {} domains/IPs, {} processes |\n\
         | Direct | {} entries |\n\
         | Config file | `{}` |\n",
        if state.active {
            "running"
        } else if state.unit {
            "stopped"
        } else {
            "not installed"
        },
        if state.tun { "up" } else { "down" },
        profile.as_ref().map_or("-", |p| p.transport.as_str()),
        profile
            .as_ref()
            .map_or("not configured".to_string(), |p| format!(
                "{}:{} (SNI {})",
                p.host, p.port, p.sni
            )),
        if rules.default_proxy {
            "everything via VPS"
        } else {
            "direct"
        },
        rules.proxy.domains.len() + rules.proxy.ips.len(),
        rules.proxy.processes.len(),
        rules.direct.len(),
        config_path().display(),
    );
    if let Some(e) = &config_error {
        text.push_str(&format!("\n❌ {e}"));
    }
    for w in &rules.warnings {
        text.push_str(&format!("\n⚠️ {w}"));
    }

    let hint = if profile.is_none() {
        Some("Nothing is set up yet: run `install`.")
    } else if !state.unit {
        Some("The client service is missing: run `install` (it reuses the saved server).")
    } else if !state.active {
        Some("The client is stopped: run `start` (or `restart`).")
    } else if !state.tun {
        Some("The service runs but the TUN interface is down: check `logs`.")
    } else {
        None
    };
    if let Some(h) = hint {
        text.push_str(&format!("\n➡️ {h}"));
    }
    text
}

/// (Re)starts the client from the current rules. Fails with a clear next step if it isn't set up.
/// `force` rewrites the client config even if the rules did not change (`refresh`).
async fn restart_client(tx: &Sender<Bytes>, verb: &str, force: bool) -> Result<String> {
    if load_profile().await.is_err() {
        return Err(Error::Custom("Nothing is set up yet: run `install` first.".into()).into());
    }
    let state = client_state(tx).await?;
    if !state.unit {
        return Err(Error::Custom(
            "The client service is not installed: run `install` (it reuses the saved server)."
                .into(),
        )
        .into());
    }

    // make sure the config matches the current rules before (re)starting
    apply_config(tx, &state, force).await?;

    let svc = service_control(tx, verb).await?;
    if svc.active {
        Ok("running".into())
    } else {
        Err(Error::Custom(format!(
            "the service did not stay up. Last log lines:\n{}",
            svc.logs
        ))
        .into())
    }
}

async fn uninstall_client(tx: &Sender<Bytes>) -> Result<()> {
    let script = utils::sudo_bash(&format!(
        "systemctl disable --now {UNIT_NAME} {LEGACY_UNIT_NAME} >/dev/null 2>&1 || true\n\
         rm -f /etc/systemd/system/{UNIT_NAME}.service /etc/systemd/system/{LEGACY_UNIT_NAME}.service\n\
         rm -rf {ETC_DIR} {LEGACY_ETC_DIR}\n\
         systemctl daemon-reload"
    ));
    let out = utils::run_client(tx, &script, utils::LONG).await?;
    if !out.success() {
        return Err(Error::Custom(format!("Uninstall failed: {}", failure_text(&out))).into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tools: install / rotate
// ---------------------------------------------------------------------------

async fn run_install(tx: &Sender<Bytes>, p: InstallAction, action: &str) -> Result<()> {
    let scope = parse_scope(p.only.as_deref())?;
    if action == "rotate" && scope == Scope::Client {
        return Err(Error::Custom(
            "`rotate` re-keys the server, so it cannot be limited to the client.".into(),
        )
        .into());
    }
    let local = load_profile().await.ok();

    if scope == Scope::Client {
        // client only: the server must already be described in proxy.toml
        local.as_ref().ok_or_else(no_server_error)?;
    } else {
        let forced = action == "rotate"
            || p.port.is_some()
            || p.sni.is_some()
            || p.transport.is_some()
            || p.version.is_some();

        if !server_known(p.host.as_deref()).await {
            // no SSH info anywhere: fine if proxy.toml already describes a server and the client is wanted
            if scope == Scope::Both && local.is_some() {
                event!(Answer(
                    "ℹ️ No SSH access to the server is known, so the [server] section of `{}` is used as is.",
                    config_path().display()
                ))?;
            } else {
                return Err(Error::Custom(
                    "Which VPS? Pass `host` (e.g. `root@203.0.113.7`) or set DEFAULT_VPS_HOST."
                        .into(),
                )
                .into());
            }
        } else if forced {
            deploy_server(tx, &p, action).await?;
        } else {
            // join a working server without touching it; repair or install only when needed
            match probe_server(tx, &p).await {
                Ok(Probe::Healthy(r, run)) => {
                    finish_server(tx, &run, r, true).await?;
                }
                Ok(Probe::Unhealthy(reason)) => {
                    event!(Thinking("The server needs setup ({reason}). Installing..."))?;
                    deploy_server(tx, &p, action).await?;
                }
                Err(e) if scope == Scope::Both && local.is_some() => {
                    event!(Answer(
                        "⚠️ Could not reach the server over SSH ({e}). Continuing with the [server] \
                             section of `{}`; run `install` again with SSH access to verify or repair the server.",
                        config_path().display()
                    ))?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    if scope != Scope::Server {
        event!(Thinking("Configuring the local client..."))?;
        if let Err(e) = install_client(tx).await {
            let note = if scope == Scope::Both {
                "The server is ready, but the"
            } else {
                "The"
            };
            event!(Answer(
                "⚠️ {note} local client setup failed: {e}\n\
                     Fix the cause and run `install` again with only=client."
            ))?;
            if scope == Scope::Client {
                return Err(e);
            }
        }
    }
    Ok(())
}

#[log()]
pub async fn handle_install(tx: Sender<Bytes>, query: ToolQuery<InstallAction>) -> Result<()> {
    run_install(&tx, query.payload, "install").await
}

#[log()]
pub async fn handle_rotate(tx: Sender<Bytes>, query: ToolQuery<InstallAction>) -> Result<()> {
    run_install(&tx, query.payload, "rotate").await
}

// ---------------------------------------------------------------------------
// Tools: status / restart / logs / uninstall
// ---------------------------------------------------------------------------

#[log()]
pub async fn handle_status(tx: Sender<Bytes>, query: ToolQuery<ScopeAction>) -> Result<()> {
    let p = query.payload;
    let scope = parse_scope(p.only.as_deref())?;

    let has_profile = load_profile().await.is_ok();
    if scope == Scope::Both
        && !has_profile
        && !server_known(p.host.as_deref()).await
        && !client_unit_present(&tx).await
    {
        event!(Answer(
            "Xray is not set up yet. Run `install` (with the VPS `host`, e.g. `root@203.0.113.7`)."
        ))?;
        return Ok(());
    }

    let mut text = String::new();
    if scope != Scope::Server {
        text.push_str(&client_status_text(&tx).await);
    }
    if scope != Scope::Client {
        if !text.is_empty() {
            text.push_str("\n\n");
        }
        if scope == Scope::Both && !server_known(p.host.as_deref()).await {
            text.push_str("## Xray server\n\n⚠️ Unknown VPS: pass `host` or run `install`.");
        } else {
            match server_status_text(&tx, p.host.as_deref(), p.ssh_file.as_deref()).await {
                Ok(t) => text.push_str(&t),
                Err(e) => text.push_str(&format!(
                    "## Xray server\n\n⚠️ Could not check the server: {e}"
                )),
            }
        }
    }
    event!(Answer(text))?;
    Ok(())
}

#[log()]
pub async fn handle_restart(tx: Sender<Bytes>, query: ToolQuery<ScopeAction>) -> Result<()> {
    let p = query.payload;
    let scope = parse_scope(p.only.as_deref())?;
    let mut lines: Vec<String> = Vec::new();
    let mut failed = false;

    if scope != Scope::Client {
        if scope == Scope::Both && !server_known(p.host.as_deref()).await {
            lines.push("⏭️ Server: skipped (unknown VPS, pass `host` or run `install`).".into());
        } else {
            match run_server_script_ok(
                &tx,
                "restart",
                vec![],
                p.host.as_deref(),
                p.ssh_file.as_deref(),
            )
            .await
            {
                Ok(_) => lines.push("✅ Server: restarted (unit and config re-checked).".into()),
                Err(e) => {
                    failed = true;
                    lines.push(format!("❌ Server: {e}"));
                }
            }
        }
    }
    if scope != Scope::Server {
        match restart_client(&tx, "restart", false).await {
            Ok(state) => lines.push(format!("✅ Client: {state}.")),
            Err(e) => {
                failed = true;
                lines.push(format!("❌ Client: {e}"));
            }
        }
    }

    event!(Answer(lines.join("\n")))?;
    if failed {
        warn!("Xray restart finished with errors.");
    }
    Ok(())
}

#[log()]
pub async fn handle_logs(tx: Sender<Bytes>, query: ToolQuery<ScopeAction>) -> Result<()> {
    let p = query.payload;
    let scope = parse_scope(p.only.as_deref())?;
    let mut out = String::new();

    if scope != Scope::Server {
        out.push_str(&format!(
            "## Client log\n\n```text\n{}\n```\n",
            recent_logs(&tx, 60).await
        ));
    }
    if scope != Scope::Client && (scope == Scope::Server || server_known(p.host.as_deref()).await) {
        match run_server_script_ok(
            &tx,
            "logs",
            vec![],
            p.host.as_deref(),
            p.ssh_file.as_deref(),
        )
        .await
        {
            Ok(run) => out.push_str(&format!(
                "\n## Server log (`{}`)\n\n```text\n{}\n```\n",
                run.target,
                visible_output(&run.out.stdout)
            )),
            Err(e) => out.push_str(&format!("\n## Server log\n\n⚠️ {e}\n")),
        }
    }
    event!(Answer(out))?;
    Ok(())
}

#[log()]
pub async fn handle_uninstall(tx: Sender<Bytes>, query: ToolQuery<ScopeAction>) -> Result<()> {
    let p = query.payload;
    let scope = parse_scope(p.only.as_deref())?;
    let mut lines: Vec<String> = Vec::new();

    // client first: once the TUN is gone nothing can interfere with the SSH session
    if scope != Scope::Server {
        match uninstall_client(&tx).await {
            Ok(()) => lines.push(
                "✅ Client: service removed (the Xray binary and `proxy.toml` were kept).".into(),
            ),
            Err(e) => lines.push(format!("❌ Client: {e}")),
        }
    }
    if scope != Scope::Client {
        if scope == Scope::Both && !server_known(p.host.as_deref()).await {
            lines.push("⏭️ Server: skipped (unknown VPS).".into());
        } else {
            match run_server_script_ok(
                &tx,
                "uninstall",
                vec![],
                p.host.as_deref(),
                p.ssh_file.as_deref(),
            )
            .await
            {
                Ok(run) => {
                    let _ = clear_profile().await;
                    lines.push(format!(
                        "✅ Server `{}`: Xray removed, the [server] section was removed from the config.",
                        run.target
                    ));
                }
                Err(e) => lines.push(format!("❌ Server: {e}")),
            }
        }
    }

    event!(Answer(lines.join("\n")))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tools: start / stop / link (local client)
// ---------------------------------------------------------------------------

#[log()]
pub async fn handle_start(tx: Sender<Bytes>, _query: ToolQuery<NoArgs>) -> Result<()> {
    let state = restart_client(&tx, "start", false).await?;
    event!(Answer(format!("Xray client: **{state}**.")))?;
    Ok(())
}

#[log()]
pub async fn handle_stop(tx: Sender<Bytes>, _query: ToolQuery<NoArgs>) -> Result<()> {
    let state = client_state(&tx).await?;
    if !state.unit {
        return Err(
            Error::Custom("The client service is not installed, nothing to stop.".into()).into(),
        );
    }
    let svc = service_control(&tx, "stop").await?;
    let state = if svc.active {
        "still running"
    } else {
        "stopped"
    };
    event!(Answer(
        "Xray client: **{state}**. All traffic goes directly now."
    ))?;
    Ok(())
}

/// Quick path after hand-editing `proxy.toml`: rebuild the client config, validate it and restart
/// ONLY the local client. The server (and every other device using it) is not touched.
#[log()]
pub async fn handle_refresh(tx: Sender<Bytes>, _query: ToolQuery<NoArgs>) -> Result<()> {
    event!(Thinking(
        "Rebuilding the client config from `{}`...",
        config_path().display()
    ))?;

    // a broken proxy.toml fails right here with the TOML error and its line
    reload_config().await?;
    let (profile, rules) = split_config(load_config().await?)?;
    let state = restart_client(&tx, "restart", true).await?;

    event!(Answer(
        "🔄 Client refreshed: **{state}**. The config was rebuilt from `{}` ({} proxy, {} direct, {} block entries; \
         default: {}) and only the local client was restarted; the server `{}` was not touched.",
        config_path().display(),
        rules.proxy.len(),
        rules.direct.len(),
        rules.block.len(),
        if rules.default_proxy {
            "proxy"
        } else {
            "direct"
        },
        profile.host
    ))?;

    Ok(())
}

/// The share link as a ```qrcode block: the client renders everything inside it as a QR code,
/// handy for scanning with a phone.
#[log()]
pub async fn handle_link(tx: Sender<Bytes>, _query: ToolQuery<NoArgs>) -> Result<()> {
    let (profile, rules) = split_config(load_config().await?)?;
    let share_link = profile.share_link(&rules.fingerprint, &rules.xhttp_mode);
    event!(Answer(
        "Scan this QR code with your phone (the link inside is private, do not share it):\n\
        ```qrcode\n\
        {share_link}\n\
        ```\n\
        > {share_link}",
    ))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tools: rules, add_rule, remove_rule, set_default
// ---------------------------------------------------------------------------

/// Applies the new rules right away if the client is running (rewrites the config, restarts the client).
async fn reload_if_running(tx: &Sender<Bytes>) -> String {
    let state = match client_state(tx).await {
        Ok(s) => s,
        Err(e) => {
            return format!("⚠️ Rules were saved, but the client could not be inspected: {e}");
        }
    };
    if !state.active {
        return "The client is not running; the rules will be used on its next start.".to_string();
    }

    let applied = match apply_config(tx, &state, false).await {
        Ok(a) => a,
        Err(e) => return format!("⚠️ Rules were saved, but applying them failed: {e}"),
    };
    if !applied.changed {
        return applied.message;
    }
    match service_control(tx, "restart").await {
        Ok(svc) if svc.active => format!("{} The client was restarted.", applied.message),
        Ok(svc) => format!(
            "⚠️ {} The client did not come back up. Last log lines:\n{}",
            applied.message, svc.logs
        ),
        Err(e) => format!("⚠️ {} Restarting the client failed: {e}", applied.message),
    }
}

fn describe_bucket(name: &str, b: &Bucket) -> String {
    if b.len() == 0 {
        return format!("**[{name}]** (empty)\n");
    }
    let mut s = format!("**[{name}]**\n");
    for d in &b.domains {
        s.push_str(&format!("- `{d}`\n"));
    }
    for i in &b.ips {
        s.push_str(&format!("- `{i}`\n"));
    }
    for p in &b.processes {
        s.push_str(&format!("- `process:{p}`\n"));
    }
    s
}

/// Shared rules editor behind the `rules`, `add_rule`, `remove_rule` and `set_default` tools.
/// Edits `proxy.toml` and saves it.
async fn rules_op(tx: &Sender<Bytes>, payload: RulesAction) -> Result<()> {
    let section = payload
        .section
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(s) = section.as_deref() {
        if !config::SECTIONS.contains(&s) {
            return Err(Error::Custom(format!(
                "Unknown section `{s}` (use proxy, direct or block)."
            ))
            .into());
        }
    }
    let entries = config::split_entries(payload.entries.as_deref().unwrap_or(""));

    match payload.action {
        "list" => {
            let rules = load_config().await?.rules;
            let mut out = format!(
                "## Xray routing (`{}`)\n\nDefault for unmatched traffic: **{}**, IPv6: {}, TLS fingerprint: {}\n\n",
                config_path().display(),
                if rules.default_proxy {
                    "via VPS"
                } else {
                    "direct"
                },
                if rules.ipv6 { "on" } else { "off" },
                rules.fingerprint,
            );
            let show = |name: &str| section.as_deref().is_none_or(|s| s == name);
            if show("proxy") {
                out.push_str(&describe_bucket("proxy", &rules.proxy));
                out.push('\n');
            }
            if show("direct") {
                out.push_str(&describe_bucket("direct", &rules.direct));
                out.push('\n');
            }
            if show("block") {
                out.push_str(&describe_bucket("block", &rules.block));
            }
            for w in &rules.warnings {
                out.push_str(&format!("\n⚠️ {w}"));
            }
            event!(Answer(out))?;
        }
        "add" => {
            if entries.is_empty() {
                return Err(Error::Custom("Missing `entries`.".into()).into());
            }
            let section = section.as_deref().unwrap_or("proxy");
            let (added, skipped) = edit_config(|p| p.add_entries(section, &entries)).await?;
            let mut msg = format!(
                "Added to [{section}]: {}.",
                if added.is_empty() {
                    "nothing".to_string()
                } else {
                    added.join(", ")
                }
            );
            if !skipped.is_empty() {
                msg.push_str(&format!("\nSkipped: {}.", skipped.join(", ")));
            }
            if !added.is_empty() {
                msg.push_str(&format!("\n{}", reload_if_running(tx).await));
            }
            event!(Answer(msg))?;
        }
        "remove" => {
            if entries.is_empty() {
                return Err(Error::Custom("Missing `entries`.".into()).into());
            }
            let removed = edit_config(|p| p.remove_entries(section.as_deref(), &entries)).await?;
            let mut msg = if removed.is_empty() {
                "Nothing matched, the routing is unchanged.".to_string()
            } else {
                format!("Removed: {}.", removed.join(", "))
            };
            if !removed.is_empty() {
                msg.push_str(&format!("\n{}", reload_if_running(tx).await));
            }
            event!(Answer(msg))?;
        }
        "set_default" => {
            let value = payload.value.as_deref().unwrap_or("");
            edit_config(|p| p.set_default(value)).await?;
            let proxy = value.trim().eq_ignore_ascii_case("proxy");
            event!(Answer(
                "Unmatched traffic now goes {}.\n{}",
                if proxy { "through the VPS" } else { "directly" },
                reload_if_running(tx).await
            ))?;
        }
        other => return Err(Error::Custom(format!("Unknown rules action `{other}`.")).into()),
    }
    Ok(())
}

#[log()]
pub async fn handle_rules(tx: Sender<Bytes>, query: ToolQuery<ListRulesAction>) -> Result<()> {
    let p = query.payload;
    rules_op(
        &tx,
        RulesAction {
            action: "list",
            entries: None,
            section: p.section,
            value: None,
        },
    )
    .await
}

#[log()]
pub async fn handle_add_rule(tx: Sender<Bytes>, query: ToolQuery<AddRuleAction>) -> Result<()> {
    let p = query.payload;
    rules_op(
        &tx,
        RulesAction {
            action: "add",
            entries: Some(p.entries),
            section: p.section,
            value: None,
        },
    )
    .await
}

#[log()]
pub async fn handle_remove_rule(
    tx: Sender<Bytes>,
    query: ToolQuery<RemoveRuleAction>,
) -> Result<()> {
    let p = query.payload;
    rules_op(
        &tx,
        RulesAction {
            action: "remove",
            entries: Some(p.entries),
            section: p.section,
            value: None,
        },
    )
    .await
}

#[log()]
pub async fn handle_set_default(
    tx: Sender<Bytes>,
    query: ToolQuery<SetDefaultAction>,
) -> Result<()> {
    rules_op(
        &tx,
        RulesAction {
            action: "set_default",
            entries: None,
            section: None,
            value: Some(query.payload.value),
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_process_names_get_a_truncated_variant() {
        assert_eq!(
            process_variants("telegram-desktop"),
            vec!["telegram-desktop", "telegram-deskto"]
        );
        assert_eq!(process_variants("curl"), vec!["curl"]);
    }

    fn sample_server(transport: Transport) -> Server {
        Server {
            host: "203.0.113.7".into(),
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            public_key: "PUBKEY".into(),
            short_id: "abcd1234abcd1234".into(),
            sni: "www.microsoft.com".into(),
            transport,
            path: "/a1b2c3d4e5f6".into(),
            ssh_target: None,
            ssh_file: None,
        }
    }

    fn sample_rules() -> Rules {
        let mut cfg = Proxy::default();
        cfg.add_entries(
            "proxy",
            &config::split_entries("google.com process:telegram-desktop"),
        )
        .unwrap();
        cfg.add_entries("direct", &config::split_entries("10.0.0.0/8"))
            .unwrap();
        cfg.set_default("proxy").unwrap();
        let rules = cfg.rules();
        assert!(rules.warnings.is_empty(), "{:?}", rules.warnings);
        rules
    }

    /// The whole path the user cares about: routing lists in, matching client config out.
    #[test]
    fn routing_reaches_the_client_config() {
        let (client, _) = build_client_config(
            &sample_server(Transport::Xhttp),
            &sample_rules(),
            true,
            true,
        );
        let rendered = client.to_string();

        assert!(rendered.contains("domain:google.com"), "{rendered}");
        assert!(rendered.contains("telegram-desktop"), "{rendered}");
        assert!(rendered.contains("10.0.0.0/8"), "{rendered}");
        assert!(rendered.contains("203.0.113.7") && rendered.contains("PUBKEY"));
    }

    #[test]
    fn xhttp_transport_builds_an_xhttp_client() {
        let (client, _) = build_client_config(
            &sample_server(Transport::Xhttp),
            &sample_rules(),
            true,
            true,
        );
        let out = &client["outbounds"][0];
        assert_eq!(out["streamSettings"]["network"], "xhttp");
        assert_eq!(out["streamSettings"]["security"], "reality");
        assert_eq!(
            out["streamSettings"]["xhttpSettings"]["path"],
            "/a1b2c3d4e5f6"
        );
        assert_eq!(out["streamSettings"]["xhttpSettings"]["mode"], "auto");
        // the Vision flow is valid for raw TCP only
        assert!(
            out["settings"]["vnext"][0]["users"][0]
                .get("flow")
                .is_none()
        );
    }

    #[test]
    fn tcp_transport_uses_vision() {
        let (client, _) =
            build_client_config(&sample_server(Transport::Tcp), &sample_rules(), true, true);
        let out = &client["outbounds"][0];
        assert_eq!(out["streamSettings"]["network"], "tcp");
        assert!(out["streamSettings"].get("xhttpSettings").is_none());
        assert_eq!(
            out["settings"]["vnext"][0]["users"][0]["flow"],
            "xtls-rprx-vision"
        );
    }
}
