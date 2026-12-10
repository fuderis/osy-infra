use crate::{prelude::*, utils};

use anylm::Schema;
use russh::client::Handle;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, oneshot},
    task::JoinHandle,
};

type Session = Handle<utils::SshClientHandler>;

/// A running tunnel: its stop signal, worker task and the parameters needed to restart it.
struct TunnelEntry {
    id: u64,
    host: String,
    ssh_file: Option<String>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

// Registry for active SSH tunnels.
static ACTIVE_TUNNELS: LazyLock<Mutex<HashMap<u16, TunnelEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Deserialize, Schema)]
pub struct TunnelAction {
    /// Local port to bind (default: 1080).
    port: Option<u16>,
    /// Target VPS SSH host. Omit for default (`restart` reuses the host of the running tunnel).
    host: Option<String>,
    /// Path to private SSH key file. Defaults to ~/.ssh/id_ed25519.
    ssh_file: Option<String>,
}

/// SOCKS5 reply: version, status, reserved, IPv4 address type, zero address and port.
fn socks_reply(status: u8) -> [u8; 10] {
    [0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

/// Serves one SOCKS5 `CONNECT` request through the SSH session.
async fn serve_socks(socket: &mut TcpStream, session: &Session) -> std::io::Result<()> {
    // greeting
    let mut head = [0u8; 2];
    socket.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        socket.write_all(&[0x05, 0xFF]).await?; // no acceptable auth method
        return Ok(());
    }
    socket.write_all(&[0x05, 0x00]).await?;

    // request
    let mut req = [0u8; 4];
    socket.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        socket.write_all(&socks_reply(0x07)).await?; // command not supported
        return Ok(());
    }

    let target_host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            socket.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            socket.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            socket.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            socket.write_all(&socks_reply(0x08)).await?; // address type not supported
            return Ok(());
        }
    };

    let mut port_buf = [0u8; 2];
    socket.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);

    match session
        .channel_open_direct_tcpip(target_host, target_port as u32, "127.0.0.1", 0)
        .await
    {
        Ok(channel) => {
            socket.write_all(&socks_reply(0x00)).await?;
            let mut channel_stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut channel_stream, socket).await;
        }
        Err(_) => {
            // tell the client instead of leaving it hanging
            socket.write_all(&socks_reply(0x05)).await?; // connection refused
        }
    }
    Ok(())
}

/// Re-establishes the SSH session with exponential backoff.
#[log(host, ssh_file)]
async fn reconnect(host: &str, ssh_file: Option<&str>) -> Option<Session> {
    let mut delay = 1u64;
    for attempt in 1..=5 {
        match utils::SshConnection::connect(host, ssh_file).await {
            Ok(conn) => {
                info!("SSH session to `{host}` re-established (attempt {attempt}).");
                return Some(conn.session);
            }
            Err(e) => {
                warn!("Reconnect to `{host}` failed (attempt {attempt}): {e}");
                tokio::time::sleep(Duration::from_secs(delay)).await;
                delay = (delay * 2).min(16);
            }
        }
    }
    None
}

/// Stops the tunnel on `port` and waits until its listener is really released.
/// Returns `false` if nothing was running there.
#[log(port)]
async fn stop_tunnel(port: u16) -> bool {
    let entry = {
        let mut guard = ACTIVE_TUNNELS.lock().await;
        guard.remove(&port)
    };

    match entry {
        Some(entry) => {
            let _ = entry.stop.send(());
            // the port is free again only after the worker dropped its listener
            let _ = tokio::time::timeout(Duration::from_secs(3), entry.task).await;
            true
        }
        None => false,
    }
}

#[log(port, host, ssh_file)]
async fn start_tunnel(port: u16, host: String, ssh_file: Option<String>) -> Result<()> {
    if stop_tunnel(port).await {
        info!("Stopped existing tunnel on port `{port}` before starting a new one.");
    }

    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| Error::Custom(format!("Port {port} is already in use or bind failed: {e}")))?;

    let conn = utils::SshConnection::connect(&host, ssh_file.as_deref()).await?;
    let mut session = Arc::new(conn.session);

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let worker_host = host.clone();
    let worker_key = ssh_file.clone();
    let task = tokio::spawn(async move {
        let mut health = tokio::time::interval(Duration::from_secs(5));

        loop {
            tokio::select! {
                _ = &mut stop_rx => {
                    info!("Shutdown signal received. Stopping SOCKS5 proxy on port `{port}`...");
                    break;
                }
                _ = health.tick() => {
                    // a dead SSH session would silently break every new connection
                    if session.is_closed() {
                        warn!("SSH session of the tunnel on port `{port}` is closed, reconnecting...");
                        match reconnect(&worker_host, worker_key.as_deref()).await {
                            Some(new_session) => session = Arc::new(new_session),
                            None => {
                                error!("Could not restore the SSH session, stopping the tunnel on port `{port}`.");
                                break;
                            }
                        }
                    }
                }
                accept_res = listener.accept() => {
                    let (mut socket, _) = match accept_res {
                        Ok(res) => res,
                        Err(e) => {
                            error!("Failed to accept TCP connection on port `{port}`: {e}");
                            break;
                        }
                    };

                    let session_clone = Arc::clone(&session);
                    tokio::spawn(async move {
                        let _ = serve_socks(&mut socket, &session_clone).await;
                    });
                }
            }
        }

        drop(listener);
        // remove our own registry entry only (a newer tunnel may already own the port)
        let mut guard = ACTIVE_TUNNELS.lock().await;
        if guard.get(&port).map(|e| e.id) == Some(id) {
            guard.remove(&port);
        }
        info!("SOCKS5 Proxy loop exited for port `{port}`.");
    });

    ACTIVE_TUNNELS.lock().await.insert(
        port,
        TunnelEntry {
            id,
            host,
            ssh_file,
            stop: stop_tx,
            task,
        },
    );
    Ok(())
}

#[log()]
pub async fn handle_start(tx: Sender<Bytes>, query: ToolQuery<TunnelAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;
    let port = payload.port.unwrap_or(1080);
    let vps = utils::resolve_host(payload.host.as_deref())?;

    start_tunnel(port, vps.clone(), payload.ssh_file).await?;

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

    let msg = if stop_tunnel(port).await {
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
    let previous = {
        let guard = ACTIVE_TUNNELS.lock().await;
        guard
            .get(&port)
            .map(|e| (e.host.clone(), e.ssh_file.clone()))
    };
    let (prev_host, prev_key) = previous.unzip();

    let vps = match payload.host.as_deref().filter(|h| !h.trim().is_empty()) {
        Some(h) => h.to_string(),
        None => match prev_host {
            Some(h) => h,
            None => utils::resolve_host(None)?,
        },
    };
    let key = payload.ssh_file.or(prev_key.flatten());

    start_tunnel(port, vps.clone(), key).await?;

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

    let running = {
        let mut guard = ACTIVE_TUNNELS.lock().await;
        match guard.get(&port) {
            Some(entry) if !entry.task.is_finished() => Some(entry.host.clone()),
            Some(_) => {
                guard.remove(&port); // worker died, drop the stale entry
                None
            }
            None => None,
        }
    };

    let msg = match running {
        Some(host) => format!(
            "Tunnel status for port `{port}`: **ACTIVE** (via `{host}`, SSH session is monitored and auto-reconnected)"
        ),
        None => format!("No active proxy tunnel found listening on port `{port}`."),
    };

    info!("{msg}");
    tx.send(Event::Answer(msg).into()).await?;
    Ok(())
}
