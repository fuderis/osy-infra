//! SSH to the VPS, run on the USER's machine.
//!
//! The agent does not open SSH connections itself (that would need the user's private key and
//! `known_hosts` on the agent's side, and the agent is isolated). Every SSH call is a shell script
//! that runs the client's own `ssh` binary, sent with `Dialog::silent_script` (see
//! `utils::client`). Key lookup (`~/.ssh/id_*`, ssh-agent) and host key pinning (`known_hosts`,
//! trust on first use) are done by OpenSSH on the client.
//!
//! The scripts never need root on the client, so they do not start with `sudo`.

use crate::prelude::*;
use crate::utils::{LONG, run_client};

/// Options of every `ssh` call: key login only (a password prompt would hang the silent script),
/// trust on first use and then pin via `known_hosts`, keepalives, no banner noise.
const SSH_OPTS: &str = "-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR \
-o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=4";

/// Exit status of the client script when the `ssh` binary is missing.
const NO_SSH_CLIENT: u32 = 250;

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

/// A verified way to reach one VPS over SSH (not a live connection: every command is its own
/// `ssh` call on the client).
pub struct SshConnection {
    tx: Sender<Bytes>,
    user: String,
    host: String,
    port: u16,
    /// Private key given by the caller (None = whatever OpenSSH picks: ssh-agent, `~/.ssh/id_*`).
    identity: Option<String>,
}

impl SshConnection {
    /// Checks that the VPS can be reached and the key is accepted, with a readable error if not.
    pub async fn connect(tx: &Sender<Bytes>, host_str: &str, identity_file: Option<&str>) -> Result<Self> {
        let (user, host, port) = parse_host_string(host_str)?;
        validate_ssh_user(&user)?;
        validate_target(&host)?;
        let identity = identity_file
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let conn = Self {
            tx: tx.clone(),
            user,
            host,
            port,
            identity,
        };

        let out = conn.run_raw("echo OSY_SSH_OK", None, 60).await?;
        if out.code == Some(NO_SSH_CLIENT) {
            return Err(Error::Custom(
                "The OpenSSH client (`ssh`) is not installed on your computer.".into(),
            )
            .into());
        }
        if !out.success() || !out.stdout.contains("OSY_SSH_OK") {
            let detail = out.stderr.trim();
            return Err(Error::Custom(format!(
                "SSH connection to {}@{}:{} failed: {}\n\
                 Only key login works: pass `ssh_file`, or create a key with `user.generate_ssh_key`. \
                 A changed host key is refused (if the server was reinstalled, remove its line from \
                 ~/.ssh/known_hosts). Encrypted keys must be loaded into ssh-agent.",
                conn.user,
                conn.host,
                conn.port,
                if detail.is_empty() { "no details" } else { detail }
            ))
            .into());
        }
        Ok(conn)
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

    /// The `ssh` command line for this VPS (to run on the client), up to and including the
    /// destination: append the remote command, or use it as is with `-N`-style `extra` options
    /// such as `-D 127.0.0.1:1080`.
    pub fn ssh_command(&self, extra: &str) -> String {
        let mut cmd = format!("ssh {SSH_OPTS} -p {}", self.port);
        if let Some(key) = &self.identity {
            cmd.push_str(&format!(" -o IdentitiesOnly=yes -i {}", remote_path_expr(key)));
        }
        if !extra.trim().is_empty() {
            cmd.push(' ');
            cmd.push_str(extra.trim());
        }
        cmd.push_str(&format!(
            " -- {}",
            shell_quote(&format!("{}@{}", self.user, self.host))
        ));
        cmd
    }

    /// Client script that runs `command` on the VPS. `stdin` becomes the remote stdin.
    fn client_script(&self, command: &str, stdin: Option<&[u8]>) -> String {
        let call = format!("{} {}", self.ssh_command(""), shell_quote(command));
        let call = match stdin {
            None => format!("{call} </dev/null"),
            Some(input) => {
                let body = String::from_utf8_lossy(input);
                let body = body.trim_end_matches('\n');
                // a delimiter that does not occur in the data
                let mut delim = String::from("OSY_STDIN_EOF");
                while body.lines().any(|l| l == delim) {
                    delim.push('X');
                }
                format!("{call} <<'{delim}'\n{body}\n{delim}")
            }
        };
        format!(
            "command -v ssh >/dev/null 2>&1 || {{ echo 'ssh is not installed' >&2; exit {NO_SSH_CLIENT}; }}\n{call}"
        )
    }

    /// Runs `command` on the VPS through the client; a non-zero exit status is not an error.
    async fn run_raw(&self, command: &str, stdin: Option<&[u8]>, timeout_secs: u64) -> Result<ExecOutput> {
        run_client(&self.tx, &self.client_script(command, stdin), timeout_secs).await
    }

    /// Low-level runner.
    ///
    /// * `stdin` is fed to the command.
    /// * `tx` shows the output lines as `Thinking` events once the command has finished (the
    ///   client reports a script's output only when it ends).
    pub async fn run(
        &mut self,
        command: &str,
        stdin: Option<&[u8]>,
        tx: Option<&Sender<Bytes>>,
        timeout_secs: u64,
    ) -> Result<ExecOutput> {
        let out = self.run_raw(command, stdin, timeout_secs).await?;
        if let Some(tx) = tx {
            emit_lines(tx, &out.stdout).await?;
            emit_lines(tx, &out.stderr).await?;
        }
        Ok(out)
    }

    /// Runs a command, returns stdout, fails on a non-zero exit status.
    pub async fn exec(&mut self, command: &str) -> Result<String> {
        Ok(self.run(command, None, None, LONG).await?.check()?.stdout)
    }

    /// Runs a command and returns its result without failing on non-zero exit codes.
    pub async fn exec_raw(&mut self, command: &str) -> Result<ExecOutput> {
        self.run(command, None, None, LONG).await
    }

    /// Runs a command and shows its output, fails on a non-zero exit status.
    pub async fn exec_stream(&mut self, command: &str, tx: &Sender<Bytes>) -> Result<ExecOutput> {
        self.run(command, None, Some(tx), LONG).await?.check()
    }

    /// Feeds `input` to the stdin of `command`.
    pub async fn exec_with_input(&mut self, command: &str, input: &[u8]) -> Result<ExecOutput> {
        self.run(command, Some(input), None, LONG).await
    }

    /// Runs `script` with `bash` on the VPS (as root: directly or via `sudo -n`).
    ///
    /// The script goes to a temp file first (instead of `bash -s`), which keeps stdin free, so
    /// tools inside the script can't swallow the rest of the script. `env` is a list of
    /// `(NAME, value)` pairs. The output is shown with the result; the exit status is returned,
    /// not turned into an error.
    pub async fn run_script(
        &mut self,
        script: &str,
        env: &[(&str, String)],
        tx: &Sender<Bytes>,
        timeout: Option<Duration>,
    ) -> Result<ExecOutput> {
        let mut env_str = String::new();
        for (k, v) in env {
            env_str.push_str(&format!("{k}={} ", shell_quote(v)));
        }
        let sudo = self.sudo();
        let command = format!(
            r#"f=$(mktemp /tmp/osy.XXXXXX) && cat > "$f" && {sudo}env {env_str}bash "$f"; rc=$?; {sudo}rm -f "$f"; exit $rc"#
        );
        let secs = timeout.map_or(LONG, |t| t.as_secs().max(1));
        self.run(&command, Some(script.as_bytes()), Some(tx), secs).await
    }
}

/// Shows every non-empty line as a `Thinking` event.
async fn emit_lines(tx: &Sender<Bytes>, text: &str) -> Result<()> {
    for line in text.lines() {
        let line = line.trim_end();
        if !line.is_empty() {
            tx.send(Event::Thinking(line.to_string()).into()).await?;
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

/// Login name for `ssh`: no option injection (`-o...`), no shell or whitespace characters.
pub fn validate_ssh_user(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !ok {
        return Err(Error::Custom(format!("Invalid SSH user name `{name}`.")).into());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(identity: Option<&str>) -> SshConnection {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        SshConnection {
            tx,
            user: "root".into(),
            host: "203.0.113.7".into(),
            port: 2222,
            identity: identity.map(str::to_string),
        }
    }

    #[test]
    fn ssh_command_is_key_only_and_quoted() {
        let c = conn(None).ssh_command("");
        assert!(c.starts_with("ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new"), "{c}");
        assert!(c.ends_with("-p 2222 -- 'root@203.0.113.7'"), "{c}");

        let c = conn(Some("~/.ssh/my key")).ssh_command("-N -D 127.0.0.1:1080");
        assert!(c.contains(r#"-o IdentitiesOnly=yes -i "$HOME"/'.ssh/my key' -N -D 127.0.0.1:1080 -- "#), "{c}");
    }

    #[test]
    fn remote_command_is_one_quoted_argument() {
        let script = conn(None).client_script("echo 'hi'; id", None);
        assert!(script.contains(r#"'echo '\''hi'\''; id' </dev/null"#), "{script}");
        assert!(script.starts_with("command -v ssh"), "{script}");
    }

    #[test]
    fn stdin_goes_through_a_safe_heredoc() {
        let script = conn(None).client_script("cat", Some(b"line1\nOSY_STDIN_EOF\nline3\n"));
        assert!(script.contains("<<'OSY_STDIN_EOFX'\nline1\nOSY_STDIN_EOF\nline3\nOSY_STDIN_EOFX"), "{script}");
    }

    #[test]
    fn destination_is_validated() {
        assert!(validate_ssh_user("deploy.user-1").is_ok());
        assert!(validate_ssh_user("-oProxyCommand=x").is_err());
        assert!(validate_ssh_user("a b").is_err());
        assert!(validate_target("-oProxyCommand=x").is_err());
        let (u, h, p) = parse_host_string("ubuntu@[2001:db8::1]:2200").unwrap();
        assert_eq!((u.as_str(), h.as_str(), p), ("ubuntu", "2001:db8::1", 2200));
    }
}
