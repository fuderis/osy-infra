//! Persistent SOCKS5 proxy over SSH (`ssh -D`).
//!
//! The tunnel runs on the USER's machine, next to the programs that use it, not in the agent: a
//! client script starts a small supervisor loop that keeps `ssh -N -D 127.0.0.1:<port>` alive
//! (it reconnects after a drop; `ServerAlive*` options detect dead sessions). The agent keeps no
//! state: a pid file in `$XDG_RUNTIME_DIR` (or `/tmp`) on the client tells which tunnel runs.

use crate::{prelude::*, utils};

use anylm::Schema;

#[derive(Debug, Clone, Deserialize, Schema)]
pub struct TunnelAction {
    /// Local port to bind (default: 1080).
    port: Option<u16>,
    /// Target VPS SSH host. Omit for default (`restart` reuses the host of the running tunnel).
    host: Option<String>,
    /// Path to private SSH key file. Defaults to ~/.ssh/id_ed25519.
    ssh_file: Option<String>,
}

/// Runs a bash script on the client (`bash -s`, so `/dev/tcp`, `pkill` and friends are available
/// whatever shell the CLI uses).
fn bash_script(body: &str) -> String {
    format!("bash -s <<'OSY_TUNNEL_EOF'\n{body}\nOSY_TUNNEL_EOF")
}

/// Shell snippet: where this tunnel keeps its files, and how to stop the old one.
fn common(port: u16) -> String {
    format!(
        r#"base="${{XDG_RUNTIME_DIR:-/tmp}}/osy-tunnel-{port}"
alive() {{
  pid=$(cat "$base.pid" 2>/dev/null)
  [ -n "$pid" ] && ps -p "$pid" -o args= 2>/dev/null | grep -q "osy-tunnel-{port}"
}}
stop_old() {{
  if alive; then
    pkill -P "$pid" 2>/dev/null
    kill "$pid" 2>/dev/null
    stopped=1
  fi
  rm -f "$base.pid" "$base.host" "$base.key"
}}
"#
    )
}

/// Stops the tunnel on the client. Prints `OSY_STOPPED` or `OSY_NONE`.
fn stop_script(port: u16) -> String {
    bash_script(&format!(
        "{}stopped=0\nstop_old\nif [ \"$stopped\" = 1 ]; then echo OSY_STOPPED; else echo OSY_NONE; fi",
        common(port)
    ))
}

/// Prints `OSY_ACTIVE` + `OSY_HOST=` + `OSY_KEY=`, or `OSY_INACTIVE`.
fn state_script(port: u16) -> String {
    bash_script(&format!(
        r#"{}if alive; then
  echo OSY_ACTIVE
  echo "OSY_HOST=$(cat "$base.host" 2>/dev/null)"
  echo "OSY_KEY=$(cat "$base.key" 2>/dev/null)"
else
  echo OSY_INACTIVE
fi"#,
        common(port)
    ))
}

/// Starts the tunnel (replacing a running one). Exit 41: port busy, 42: did not come up.
fn start_script(port: u16, host: &str, key: Option<&str>, ssh_command: &str) -> String {
    // the supervisor: reconnects 2 s after every drop of the SSH session
    let supervisor = format!("while :; do {ssh_command}; sleep 2; done");
    bash_script(&format!(
        r#"{common}stopped=0
stop_old
[ "$stopped" = 1 ] && sleep 1
if (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null; then
  echo "port {port} is already in use" >&2
  exit 41
fi
S=""; command -v setsid >/dev/null 2>&1 && S=setsid
$S nohup bash -c {supervisor} osy-tunnel-{port} >"$base.log" 2>&1 </dev/null &
echo $! > "$base.pid"
printf '%s' {host} > "$base.host"
printf '%s' {key} > "$base.key"
for i in 1 2 3 4 5 6 7 8; do
  sleep 1
  alive || break
  if (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null; then echo OSY_STARTED; exit 0; fi
done
tail -n 5 "$base.log" >&2 2>/dev/null
stop_old
exit 42"#,
        common = common(port),
        supervisor = utils::shell_quote(&supervisor),
        host = utils::shell_quote(host),
        key = utils::shell_quote(key.unwrap_or("")),
    ))
}

/// The running tunnel on `port`: its host and key, or `None`.
async fn running(tx: &Sender<Bytes>, port: u16) -> Result<Option<(String, Option<String>)>> {
    let out = utils::run_client(tx, &state_script(port), utils::QUICK).await?;
    if !out.stdout.contains("OSY_ACTIVE") {
        return Ok(None);
    }
    let field = |name: &str| {
        out.stdout
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    Ok(Some((field("OSY_HOST=").unwrap_or_default(), field("OSY_KEY="))))
}

/// Stops the tunnel on `port`. Returns `false` if nothing was running there.
async fn stop_tunnel(tx: &Sender<Bytes>, port: u16) -> Result<bool> {
    let out = utils::run_client(tx, &stop_script(port), utils::QUICK).await?;
    Ok(out.stdout.contains("OSY_STOPPED"))
}

async fn start_tunnel(
    tx: &Sender<Bytes>,
    port: u16,
    host: String,
    ssh_file: Option<String>,
) -> Result<()> {
    // checks the VPS and the key first, with a readable error
    let conn = utils::SshConnection::connect(tx, &host, ssh_file.as_deref()).await?;
    let ssh = conn.ssh_command(&format!("-N -o ExitOnForwardFailure=yes -D 127.0.0.1:{port}"));

    let out = utils::run_client(
        tx,
        &start_script(port, &host, ssh_file.as_deref(), &ssh),
        utils::QUICK,
    )
    .await?;
    match out.code {
        Some(0) if out.stdout.contains("OSY_STARTED") => Ok(()),
        Some(41) => Err(Error::Custom(format!(
            "Port {port} is already in use on your computer."
        ))
        .into()),
        Some(42) => Err(Error::Custom(format!(
            "The SSH tunnel did not come up: {}",
            out.stderr.trim()
        ))
        .into()),
        _ => Err(Error::Custom(format!(
            "Failed to start the tunnel: {}",
            out.stderr.trim()
        ))
        .into()),
    }
}

#[log()]
pub async fn handle_start(tx: Sender<Bytes>, query: ToolQuery<TunnelAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;
    let port = payload.port.unwrap_or(1080);
    let vps = utils::resolve_host(payload.host.as_deref())?;

    start_tunnel(&tx, port, vps.clone(), payload.ssh_file).await?;

    tx.send(
        Event::Answer(format!(
            "SOCKS5 Proxy listening locally on `127.0.0.1:{port}` via `{vps}`."
        ))
        .into(),
    )
    .await?;
    Ok(())
}

#[log()]
pub async fn handle_stop(tx: Sender<Bytes>, query: ToolQuery<TunnelAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;
    let port = payload.port.unwrap_or(1080);

    let msg = if stop_tunnel(&tx, port).await? {
        format!("Successfully stopped SOCKS5 proxy tunnel on port `{port}`.")
    } else {
        format!("No active proxy tunnel found running on port `{port}`.")
    };

    info!("{msg}");
    tx.send(Event::Answer(msg).into()).await?;
    Ok(())
}

#[log()]
pub async fn handle_restart(tx: Sender<Bytes>, query: ToolQuery<TunnelAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;
    let port = payload.port.unwrap_or(1080);

    // a restart without arguments keeps the host and key of the running tunnel
    let (prev_host, prev_key) = match running(&tx, port).await? {
        Some((host, key)) => (Some(host).filter(|h| !h.is_empty()), key),
        None => (None, None),
    };

    let vps = match payload.host.as_deref().filter(|h| !h.trim().is_empty()) {
        Some(h) => h.to_string(),
        None => match prev_host {
            Some(h) => h,
            None => utils::resolve_host(None)?,
        },
    };
    let key = payload.ssh_file.or(prev_key);

    start_tunnel(&tx, port, vps.clone(), key).await?;

    tx.send(
        Event::Answer(format!(
            "SOCKS5 Proxy restarted on `127.0.0.1:{port}` via `{vps}`."
        ))
        .into(),
    )
    .await?;
    Ok(())
}

#[log()]
pub async fn handle_status(tx: Sender<Bytes>, query: ToolQuery<TunnelAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;
    let port = payload.port.unwrap_or(1080);

    let msg = match running(&tx, port).await? {
        Some((host, _)) => format!(
            "Tunnel status for port `{port}`: **ACTIVE** (via `{host}`, runs on your computer and reconnects by itself)"
        ),
        None => format!("No active proxy tunnel found listening on port `{port}`."),
    };

    info!("{msg}");
    tx.send(Event::Answer(msg).into()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_script_supervises_ssh_and_checks_the_port() {
        let s = start_script(1080, "root@1.2.3.4", None, "ssh -N -D 127.0.0.1:1080 -- 'root@1.2.3.4'");
        assert!(s.starts_with("bash -s <<'OSY_TUNNEL_EOF'\n") && s.ends_with("\nOSY_TUNNEL_EOF"), "{s}");
        assert!(s.contains("osy-tunnel-1080"), "{s}");
        assert!(s.contains("while :; do ssh -N -D 127.0.0.1:1080"), "{s}");
        assert!(s.contains("exit 41") && s.contains("exit 42"), "{s}");
        // a tunnel needs no root on the client
        assert!(!s.contains("sudo"), "{s}");
    }
}
