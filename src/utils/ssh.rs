use crate::prelude::*;

use russh::{
    ChannelMsg,
    client::{self, Config, Handler},
    keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Host key verification: trust on first use, then pin via `~/.ssh/known_hosts`.
pub struct SshClientHandler {
    host: String,
    port: u16,
    known_hosts: PathBuf,
}

impl Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> StdResult<bool, Self::Error> {
        let key = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            _ => {
                warn!("Host `{}` presented an SSH certificate, which is not supported.", self.host);
                return Ok(false);
            }
        };

        match russh::keys::known_hosts::check_known_hosts_path(
            &self.host,
            self.port,
            key,
            &self.known_hosts,
        ) {
            // known and matching
            Ok(true) => Ok(true),
            // first contact: remember the key
            Ok(false) => {
                if let Some(dir) = self.known_hosts.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                match russh::keys::known_hosts::learn_known_hosts_path(
                    &self.host,
                    self.port,
                    key,
                    &self.known_hosts,
                ) {
                    Ok(()) => info!("Learned the SSH host key of `{}:{}`.", self.host, self.port),
                    Err(e) => warn!("Could not save the host key to known_hosts: {e}"),
                }
                Ok(true)
            }
            // key changed (or the file is unreadable): refuse, it may be a MITM
            Err(e) => {
                error!(
                    "Host key verification failed for `{}:{}`: {e}. \
                     If the server was reinstalled, remove its line from {}.",
                    self.host,
                    self.port,
                    self.known_hosts.display()
                );
                Ok(false)
            }
        }
    }
}

/// Result of a remote command.
#[derive(Debug, Default, Clone)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    /// Exit status (`None` if the remote side never reported one).
    pub code: Option<u32>,
}

impl ExecOutput {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// Errors on a non-zero exit status, with the most useful text attached.
    pub fn check(self) -> Result<Self> {
        if self.success() {
            return Ok(self);
        }
        let detail = if !self.stderr.trim().is_empty() {
            self.stderr.trim().to_string()
        } else {
            self.stdout.trim().to_string()
        };
        let code = self.code.map_or("none".to_string(), |c| c.to_string());
        Err(Error::Custom(format!("Remote command failed (exit status {code}): {detail}")).into())
    }
}

pub struct SshConnection {
    pub session: client::Handle<SshClientHandler>,
    user: String,
    host: String,
}

impl SshConnection {
    pub async fn connect(host_str: &str, identity_file: Option<&str>) -> Result<Self> {
        let (user, host, port) = parse_host_string(host_str)?;
        let key_path = resolve_identity_file(identity_file)?;

        if !key_path.exists() {
            return Err(Error::Custom(format!(
                "SSH private key `{}` does not exist. Pass `ssh_file` or create one with `user.generate_ssh_key`.",
                key_path.display()
            ))
            .into());
        }

        // optional passphrase for encrypted keys
        let passphrase = std::env::var("OSY_SSH_PASSPHRASE").ok();
        let key_pair = russh::keys::load_secret_key(&key_path, passphrase.as_deref()).map_err(|e| {
            Error::Custom(format!(
                "Failed to load SSH private key from {} (encrypted keys need the OSY_SSH_PASSPHRASE env variable): {e}",
                key_path.display()
            ))
        })?;

        // keepalives instead of a hard inactivity timeout: long-running commands and
        // idle tunnels must not be dropped after 30 seconds of silence.
        let config = Arc::new(Config {
            inactivity_timeout: None,
            keepalive_interval: Some(Duration::from_secs(15)),
            keepalive_max: 4,
            ..Default::default()
        });

        let handler = SshClientHandler {
            host: clean_host_target(&host),
            port,
            known_hosts: known_hosts_path(),
        };

        let mut session = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(config, (host.clone(), port), handler),
        )
        .await
        .map_err(|_| Error::Custom(format!("SSH connection to {host}:{port} timed out")))?
        .map_err(|e| {
            Error::Custom(format!(
                "SSH connection to {host}:{port} failed: {e} (a changed host key is refused, see known_hosts)"
            ))
        })?;

        // RSA keys need rsa-sha2-*; SHA-1 `ssh-rsa` is rejected by modern servers.
        let hash_alg = session
            .best_supported_rsa_hash()
            .await
            .map_err(|e| Error::Custom(format!("SSH negotiation failed: {e}")))?
            .flatten();
        let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key_pair), hash_alg);
        let auth_res = session
            .authenticate_publickey(user.clone(), key_with_alg)
            .await
            .map_err(|e| Error::Custom(format!("SSH authentication error: {e}")))?;

        if !auth_res.success() {
            return Err(Error::Custom(format!(
                "SSH key `{}` was rejected by {user}@{host}:{port}",
                key_path.display()
            ))
            .into());
        }

        Ok(Self { session, user, host })
    }

    /// Login user of this connection.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// Host this connection points to (without user and port).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Privilege prefix: empty for root, `sudo -n ` otherwise.
    pub fn sudo(&self) -> &'static str {
        if self.user == "root" { "" } else { "sudo -n " }
    }

    /// Low-level runner.
    ///
    /// * `stdin` is streamed to the command, then EOF is sent.
    /// * `sink` receives raw stdout (for binary downloads); otherwise stdout is collected.
    /// * `tx` makes output lines appear live as `Thinking` events.
    pub async fn run(
        &mut self,
        command: &str,
        stdin: Option<&mut (dyn AsyncRead + Unpin + Send)>,
        mut sink: Option<&mut (dyn AsyncWrite + Unpin + Send)>,
        tx: Option<&Sender<Bytes>>,
    ) -> Result<ExecOutput> {
        let mut channel = self
            .session
            .channel_open_session()
            .await
            .map_err(|e| Error::Custom(format!("Failed to open SSH channel: {e}")))?;

        channel
            .exec(true, command)
            .await
            .map_err(|e| Error::Custom(format!("Failed to exec command over SSH: {e}")))?;

        if let Some(reader) = stdin {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = reader
                    .read(&mut buf)
                    .await
                    .map_err(|e| Error::Custom(format!("Failed to read the upload source: {e}")))?;
                if n == 0 {
                    break;
                }
                // the remote side may have exited early; its stderr explains why
                if channel.data(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = channel.eof().await;
        }

        let mut out = ExecOutput::default();
        let mut out_line = String::new();
        let mut err_line = String::new();

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if let Some(w) = sink.as_mut() {
                        w.write_all(&data)
                            .await
                            .map_err(|e| Error::Custom(format!("Failed to write downloaded data: {e}")))?;
                    } else {
                        let s = String::from_utf8_lossy(&data);
                        out.stdout.push_str(&s);
                        emit_lines(tx, &mut out_line, &s).await?;
                    }
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    let s = String::from_utf8_lossy(&data);
                    out.stderr.push_str(&s);
                    emit_lines(tx, &mut err_line, &s).await?;
                }
                ChannelMsg::ExitStatus { exit_status } => out.code = Some(exit_status),
                // killed by a signal (OOM killer, `kill`...): no exit status is ever sent, so
                // without this the caller would see an empty result and no explanation
                ChannelMsg::ExitSignal {
                    signal_name,
                    error_message,
                    ..
                } => {
                    let note = format!(
                        "remote process was killed by signal {signal_name:?}{}",
                        if error_message.trim().is_empty() {
                            String::new()
                        } else {
                            format!(": {}", error_message.trim())
                        }
                    );
                    out.stderr.push_str(&format!("{note}\n"));
                    if out.code.is_none() {
                        out.code = Some(255);
                    }
                }
                _ => {}
            }
        }

        if let Some(w) = sink.as_mut() {
            let _ = w.flush().await;
        }
        emit_lines(tx, &mut out_line, "\n").await?;
        emit_lines(tx, &mut err_line, "\n").await?;

        Ok(out)
    }

    /// Runs a command, returns stdout, fails on a non-zero exit status.
    pub async fn exec(&mut self, command: &str) -> Result<String> {
        Ok(self.run(command, None, None, None).await?.check()?.stdout)
    }

    /// Runs a command and returns its result without failing on non-zero exit codes.
    pub async fn exec_raw(&mut self, command: &str) -> Result<ExecOutput> {
        self.run(command, None, None, None).await
    }

    /// Runs a command with live progress, fails on a non-zero exit status.
    pub async fn exec_stream(&mut self, command: &str, tx: &Sender<Bytes>) -> Result<ExecOutput> {
        self.run(command, None, None, Some(tx)).await?.check()
    }

    /// Feeds `input` to the stdin of `command`.
    pub async fn exec_with_input(&mut self, command: &str, input: &[u8]) -> Result<ExecOutput> {
        let mut reader: &[u8] = input;
        self.run(command, Some(&mut reader), None, None).await
    }

    /// Uploads `script` to a temp file on the server and runs it with `bash`.
    ///
    /// A temp file (instead of `bash -s`) keeps stdin free, so tools inside the script
    /// can't swallow the rest of the script. `env` is a list of `(NAME, value)` pairs.
    /// Output is streamed live; the exit status is returned, not turned into an error.
    pub async fn run_script(
        &mut self,
        script: &str,
        env: &[(&str, String)],
        tx: &Sender<Bytes>,
        timeout: Option<Duration>,
    ) -> Result<ExecOutput> {
        let path = self
            .exec_with_input(r#"f=$(mktemp /tmp/osy.XXXXXX) && cat > "$f" && echo "$f""#, script.as_bytes())
            .await?
            .check()?
            .stdout
            .trim()
            .to_string();
        if !path.starts_with("/tmp/osy.") {
            return Err(Error::Custom(format!("Unexpected temp file path `{path}`")).into());
        }

        let mut env_str = String::new();
        for (k, v) in env {
            env_str.push_str(&format!("{k}={} ", shell_quote(v)));
        }
        let sudo = self.sudo();
        let cmd = format!(
            "{sudo}env {env_str}bash {path}; rc=$?; {sudo}rm -f {path}; exit $rc",
            path = shell_quote(&path)
        );

        let fut = self.run(&cmd, None, None, Some(tx));
        let result = match timeout {
            Some(limit) => tokio::time::timeout(limit, fut)
                .await
                .map_err(|_| Error::Custom(format!("Script timed out after {}s", limit.as_secs())))?,
            None => fut.await,
        };

        // best-effort cleanup if the script was interrupted
        if result.is_err() {
            let _ = self.exec_raw(&format!("rm -f {}", shell_quote(&path))).await;
        }
        result
    }
}

async fn emit_lines(tx: Option<&Sender<Bytes>>, pending: &mut String, chunk: &str) -> Result<()> {
    let Some(tx) = tx else {
        return Ok(());
    };
    pending.push_str(chunk);
    while let Some(pos) = pending.find('\n') {
        let line: String = pending.drain(..=pos).collect();
        let line = line.trim_end().to_string();
        if !line.is_empty() {
            tx.send(Event::Thinking(line).into()).await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsing and validation helpers
// ---------------------------------------------------------------------------

/// Quotes a string for POSIX shells.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r#"'\''"#))
}

/// Remote path as a shell word. A leading `~/` still expands to the remote $HOME.
pub fn remote_path_expr(path: &str) -> String {
    if path == "~" {
        "\"$HOME\"".to_string()
    } else if let Some(rest) = path.strip_prefix("~/") {
        format!("\"$HOME\"/{}", shell_quote(rest))
    } else {
        shell_quote(path)
    }
}

/// POSIX-ish user name check (blocks injection and absurd values).
pub fn validate_username(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if name.len() > 32 || !first_ok || !rest_ok {
        return Err(Error::Custom(format!(
            "Invalid user name `{name}` (use lowercase letters, digits, `_` and `-`, up to 32 chars)."
        ))
        .into());
    }
    Ok(())
}

/// Accepts a single-line OpenSSH public key only.
pub fn validate_pubkey(key: &str) -> Result<String> {
    let key = key.trim();
    let known = [
        "ssh-ed25519 ",
        "ssh-rsa ",
        "ecdsa-sha2-",
        "sk-ssh-ed25519@openssh.com ",
        "sk-ecdsa-sha2-",
    ];
    if key.contains('\n') || key.contains('\r') || !known.iter().any(|p| key.starts_with(p)) {
        return Err(Error::Custom(
            "Invalid SSH public key: expected a single line like `ssh-ed25519 AAAA... comment`.".into(),
        )
        .into());
    }
    Ok(key.to_string())
}

/// A host name / IP safe to pass to local network tools.
pub fn validate_target(target: &str) -> Result<()> {
    let ok = !target.is_empty()
        && target.len() <= 255
        && !target.starts_with('-')
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
    if !ok {
        return Err(Error::Custom(format!("Invalid target host `{target}`.")).into());
    }
    Ok(())
}

/// Parses `[user@]host[:port]`, `[user@][v6addr]:port` or a bare IPv6 address.
pub fn parse_host_string(raw: &str) -> Result<(String, String, u16)> {
    let raw = raw.trim();
    let (user, rest) = match raw.rsplit_once('@') {
        Some((u, h)) if !u.is_empty() => (u.to_string(), h),
        _ => ("root".to_string(), raw),
    };

    let bad_port = |p: &str| Error::Custom(format!("Invalid port in host string: {p}"));

    let (host, port) = if let Some(stripped) = rest.strip_prefix('[') {
        let (h, tail) = stripped
            .split_once(']')
            .ok_or_else(|| Error::Custom("Unclosed `[` in IPv6 host string".into()))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| bad_port(p))?,
            None if tail.is_empty() => 22,
            None => return Err(bad_port(tail).into()),
        };
        (h.to_string(), port)
    } else if rest.matches(':').count() == 1 {
        let (h, p) = rest.split_once(':').unwrap_or((rest, "22"));
        (h.to_string(), p.parse::<u16>().map_err(|_| bad_port(p))?)
    } else {
        // plain host name or bare IPv6 address
        (rest.to_string(), 22)
    };

    if host.is_empty() {
        return Err(Error::Custom("Host address cannot be empty".into()).into());
    }

    Ok((user, host, port))
}

fn home_dir() -> Result<PathBuf> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .map_err(|_| Error::Custom("Could not resolve home directory".into()).into())
}

fn known_hosts_path() -> PathBuf {
    home_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".ssh")
        .join("known_hosts")
}

pub fn resolve_identity_file(override_path: Option<&str>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return Ok(expand_home(trimmed));
        }
    }

    let ssh_dir = home_dir()?.join(".ssh");
    for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
        let candidate = ssh_dir.join(name);
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    Ok(ssh_dir.join("id_ed25519"))
}

pub fn expand_home(path: &str) -> PathBuf {
    if path == "~" || path.starts_with("~/") {
        if let Ok(home) = home_dir() {
            return home.join(path.trim_start_matches('~').trim_start_matches('/'));
        }
    }
    PathBuf::from(path)
}

pub fn resolve_host(override_host: Option<&str>) -> Result<String> {
    if let Some(h) = override_host {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    std::env::var("DEFAULT_VPS_HOST").map_err(|_| {
        Error::Custom("Expected host name or DEFAULT_VPS_HOST env variable.".into()).into()
    })
}

/// Strips `user@` and `:port` from a host string.
pub fn clean_host_target(raw: &str) -> String {
    parse_host_string(raw)
        .map(|(_, host, _)| host)
        .unwrap_or_else(|_| raw.trim().to_string())
}

/// Picks the target for ping/trace/mtr: explicit IP, then target, then the default host.
pub fn resolve_host_target(target: &Option<String>, ip: &Option<String>) -> Result<String> {
    let non_empty = |v: &Option<String>| {
        v.as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let host_str = match non_empty(ip).or_else(|| non_empty(target)) {
        Some(h) => h,
        None => std::env::var("DEFAULT_VPS_HOST")
            .or_else(|_| std::env::var("DEFAULT_TARGET"))
            .map_err(|_| Error::Custom("Target host or IP address was not specified.".into()))?,
    };

    let cleaned = clean_host_target(&host_str);
    if cleaned.is_empty() {
        return Err(Error::Custom("Resolved target host address is empty.".into()).into());
    }
    validate_target(&cleaned)?;
    Ok(cleaned)
}

/// Idempotently authorizes `pubkey` for `user` (the key travels over stdin, never through a shell).
pub async fn upload_pubkey_to_vps(conn: &mut SshConnection, user: &str, pubkey: &str) -> Result<()> {
    validate_username(user)?;
    let key = validate_pubkey(pubkey)?;
    let sudo = conn.sudo();

    let script = format!(
        r#"u={u}
d=$(getent passwd "$u" | cut -d: -f6)
[ -n "$d" ] || {{ echo "user $u does not exist" >&2; exit 1; }}
k=$(cat)
mkdir -p "$d/.ssh"
touch "$d/.ssh/authorized_keys"
grep -qxF -- "$k" "$d/.ssh/authorized_keys" || printf '%s\n' "$k" >> "$d/.ssh/authorized_keys"
chown -R "$u:$(id -gn "$u")" "$d/.ssh"
chmod 700 "$d/.ssh"
chmod 600 "$d/.ssh/authorized_keys""#,
        u = shell_quote(user)
    );

    conn.exec_with_input(&format!("{sudo}sh -c {}", shell_quote(&script)), key.as_bytes())
        .await?
        .check()?;
    Ok(())
}
