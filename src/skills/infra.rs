use crate::{
    prelude::*,
    utils::{self, SshConnection, shell_quote},
};

use russh_keys::ssh_key::rand_core::OsRng;
use tokio::fs;

const SYSINFO_SCRIPT: &str = include_str!("../../scripts/sysinfo.sh");
const HARDEN_SCRIPT: &str = include_str!("../../scripts/ssh_harden.sh");

#[derive(Debug, Deserialize, Schema)]
pub struct ConnectAction {
    /// Target VPS host (e.g. 'user@192.168.1.1'). Omit for default host.
    pub host: Option<String>,
    /// Path to private SSH key file. Defaults to ~/.ssh/id_ed25519.
    pub ssh_file: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct InfoAction {
    /// Target VPS IP/Host (e.g. 'user@192.168.1.1'). Omit for DEFAULT_VPS_HOST.
    pub host: Option<String>,
    /// Path to private SSH key file. Defaults to ~/.ssh/id_ed25519.
    pub ssh_file: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct UserAction {
    /// Action to perform.
    #[schema(variants = ["create", "remove", "list", "add_ssh_key", "add_ssh_key_from_file", "generate_ssh_key", "set_sudo"])]
    pub action: String,
    /// Target username on the VPS.
    pub username: Option<String>,
    /// Raw SSH public key content.
    pub pubkey: Option<String>,
    /// Path to local key file to upload.
    pub key_path: Option<String>,
    /// Grant (true) or revoke (false) sudo privileges.
    pub sudo: Option<bool>,
    /// Target VPS host. Omit for default.
    pub host: Option<String>,
    /// Path to private SSH key file. Defaults to ~/.ssh/id_ed25519.
    pub ssh_file: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct TransferAction {
    /// Direction of transfer.
    #[schema(variants = ["upload", "download"])]
    pub direction: String,
    /// Local file or directory path.
    pub local_path: String,
    /// Remote file or directory path (`~/` is expanded on the server).
    pub remote_path: String,
    /// Target VPS host. Omit for default.
    pub host: Option<String>,
    /// Path to private SSH key file. Defaults to ~/.ssh/id_ed25519.
    pub ssh_file: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct BashAction {
    /// The bash script to run on the server (multi-line allowed). Runs as the login user (root by default).
    pub script: String,
    /// Target VPS host. Omit for default.
    pub host: Option<String>,
    /// Path to private SSH key file. Defaults to ~/.ssh/id_ed25519.
    pub ssh_file: Option<String>,
    /// Abort the script after this many seconds (default: 600).
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct SetupAction {
    /// Target VPS host. Omit for default.
    pub host: Option<String>,
    /// Path to private SSH key file. Defaults to ~/.ssh/id_ed25519.
    pub ssh_file: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct PingAction {
    /// Target domain or IP address (e.g. 'example.com' or '8.8.8.8').
    pub target: Option<String>,
    /// Optional IP override if target is specified as domain name.
    pub ip: Option<String>,
    /// Number of ICMP echo requests to send (default: 4, max: 100).
    pub count: Option<usize>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct TraceAction {
    /// Target domain or IP address.
    pub target: Option<String>,
    /// Optional IP override.
    pub ip: Option<String>,
}

#[derive(Debug, Deserialize, Schema)]
pub struct RouteAction {
    /// Target domain or IP address.
    pub target: Option<String>,
    /// Optional IP override.
    pub ip: Option<String>,
    /// Number of MTR cycles (default: 10, max: 100).
    pub count: Option<usize>,
}

/// Keeps the last `max` characters (output of long scripts can be huge).
fn tail_chars(s: &str, max: usize) -> String {
    let count = s.chars().count();
    if count <= max {
        s.to_string()
    } else {
        format!(
            "[...truncated...]\n{}",
            s.chars().skip(count - max).collect::<String>()
        )
    }
}

/// `sh -c '<script>'` with the right privilege prefix for this connection.
fn sh_c(conn: &SshConnection, script: &str) -> String {
    format!("{}sh -c {}", conn.sudo(), shell_quote(script))
}

#[log()]
pub async fn handle_connect(tx: Sender<Bytes>, query: ToolQuery<ConnectAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;

    let host = utils::resolve_host(payload.host.as_deref())?;
    // `ssh user@host:port` is not valid syntax, so split the host string properly.
    let (user, hostname, port) = utils::parse_host_string(&host)?;
    let identity = payload
        .ssh_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    event!(Thinking(
        "Opening SSH session to `{host}` in a new terminal window..."
    ))?;

    // The terminal has to open on the USER's computer, so this is a script for the client.
    let script = match utils::client_os(&tx).await {
        utils::ClientOs::Windows => {
            let mut ssh = format!("ssh -p {port}");
            if let Some(id) = identity {
                ssh.push_str(&format!(" -i \"{}\"", id.replace('"', "")));
            }
            ssh.push_str(&format!(" {}@{}", user.replace('"', ""), hostname.replace('"', "")));
            format!("start \"\" cmd /K {ssh}")
        }
        _ => {
            // one string: it is stored in a variable and run by `bash -c` inside the new window,
            // so `~/` of the key path expands there, on the client
            let mut ssh = format!("ssh -p {port}");
            if let Some(id) = identity {
                ssh.push_str(&format!(" -i {}", utils::remote_path_expr(id)));
            }
            ssh.push_str(&format!(" {}", shell_quote(&format!("{user}@{hostname}"))));
            TERMINAL_SCRIPT.replace("@SSH@", &shell_quote(&ssh))
        }
    };

    let out = utils::run_client(&tx, &script, utils::QUICK).await?;
    if !out.success() {
        let detail = if out.stderr.trim().is_empty() {
            out.stdout.trim()
        } else {
            out.stderr.trim()
        };
        return Err(Error::Custom(format!("Failed to launch new terminal process: {detail}")).into());
    }

    event!(Answer("Opened new window with SSH connection to `{host}`."))?;
    info!("Opened a terminal SSH session for host '{host}'.");
    Ok(())
}

/// Opens `@SSH@` in a new terminal window on the client (macOS Terminal, or the first terminal
/// emulator found on Linux). The window is detached, so the script returns immediately.
const TERMINAL_SCRIPT: &str = r#"ssh_cmd=@SSH@
if [ "$(uname -s)" = Darwin ]; then
  esc=${ssh_cmd//\\/\\\\}
  esc=${esc//\"/\\\"}
  osascript -e "tell application \"Terminal\" to do script \"$esc\"" >/dev/null && exit 0
  echo "Failed to open Terminal.app" >&2
  exit 1
fi
cmd="$ssh_cmd; exec bash"
launch() { command -v "$1" >/dev/null 2>&1 || return 1; nohup "$@" >/dev/null 2>&1 & return 0; }
launch kgx -e bash -c "$cmd" && exit 0
launch xdg-terminal-exec bash -c "$cmd" && exit 0
if [ -n "${TERMINAL:-}" ]; then launch "$TERMINAL" -e bash -c "$cmd" && exit 0; fi
launch x-terminal-emulator -e bash -c "$cmd" && exit 0
launch ptyxis -- bash -c "$cmd" && exit 0
launch gnome-terminal -- bash -c "$cmd" && exit 0
launch konsole -e bash -c "$cmd" && exit 0
launch xfce4-terminal -x bash -c "$cmd" && exit 0
launch alacritty -e bash -c "$cmd" && exit 0
launch kitty bash -c "$cmd" && exit 0
launch xterm -e bash -c "$cmd" && exit 0
echo "No suitable terminal emulator found" >&2
exit 1"#;

#[log()]
pub async fn handle_info(tx: Sender<Bytes>, query: ToolQuery<InfoAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;

    let host = utils::resolve_host(payload.host.as_deref())?;

    event!(Thinking("Connecting to `{host}` via SSH..."))?;
    let mut conn = SshConnection::connect(&host, payload.ssh_file.as_deref()).await?;

    event!(Thinking("Collecting diagnostics..."))?;
    let raw = conn
        .exec_with_input("sh -s", SYSINFO_SCRIPT.as_bytes())
        .await?
        .check()?
        .stdout;

    let mut values: HashMap<String, String> = HashMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            values.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    let rows = [
        ("OS", "os"),
        ("Kernel", "kernel"),
        ("Uptime", "uptime"),
        ("CPU", "cpu_model"),
        ("CPU cores", "cpu_cores"),
        ("CPU usage (1s)", "cpu_usage"),
        ("Load average", "load"),
        ("RAM (used / total)", "ram"),
        ("RAM available", "ram_available"),
        ("Swap (used / total)", "swap"),
        ("Disk / (used / total)", "disk"),
        ("Failed services", "failed_services"),
        ("Running services", "running_services"),
        ("Listening TCP ports", "listening_tcp"),
        ("Xray", "xray"),
    ];

    let mut table =
        format!("## System Info for `{host}`\n\n| Parameter | Value |\n|:----------|:------|\n");
    for (label, key) in rows {
        let value = values.get(key).map(String::as_str).unwrap_or("n/a");
        table.push_str(&format!(
            "| {label} | {} |\n",
            if value.is_empty() { "n/a" } else { value }
        ));
    }

    event!(Answer(table))?;
    info!("Fetched system info for host '{host}'.");

    Ok(())
}

/// Creates the private key file readable by its owner only.
#[cfg(unix)]
fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::create(path)
}

fn required<'a>(value: &'a Option<String>, name: &str) -> Result<&'a str> {
    match value.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(Error::Custom(format!("Missing '{name}' parameter")).into()),
    }
}

#[log()]
pub async fn handle_user(tx: Sender<Bytes>, query: ToolQuery<UserAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;

    let host = utils::resolve_host(payload.host.as_deref())?;
    let identity = payload.ssh_file.as_deref();

    // validate the cheap things before opening a connection
    if payload.action != "list" {
        validate_user_payload(&payload)?;
    }

    event!(Thinking(
        "Connecting to `{host}` via SSH for user management..."
    ))?;
    let mut conn = SshConnection::connect(&host, identity).await?;

    match payload.action.as_str() {
        "list" => {
            event!(Thinking("Fetching users and their groups..."))?;
            let script = r#"{ echo root; getent passwd | awk -F: '$3 >= 1000 && $3 < 60000 {print $1}'; } | while read -r u; do printf '%s: %s\n' "$u" "$(id -nG "$u" | tr ' ' ',')"; done"#;
            let output = conn.exec(&sh_c(&conn, script)).await?;
            event!(Answer("Users on `{host}` (user: groups):\n{output}"))?;
        }

        "create" => {
            let user = required(&payload.username, "username")?;

            event!(Thinking("Creating user `{user}` on `{host}`..."))?;
            let mut script = format!(
                r#"u={u}
if id "$u" >/dev/null 2>&1; then echo "user $u already exists" >&2; exit 1; fi
useradd -m -s /bin/bash "$u""#,
                u = shell_quote(user)
            );
            if payload.sudo.unwrap_or(false) {
                script.push_str(
                    "\ng=sudo; getent group sudo >/dev/null || g=wheel\nusermod -aG \"$g\" \"$u\"",
                );
            }
            conn.exec(&sh_c(&conn, &script)).await?;
            event!(Answer("User `{user}` created successfully on `{host}`."))?;
        }

        "remove" => {
            let user = required(&payload.username, "username")?;

            if user == "root" || user == conn.user() {
                return Err(Error::Custom(format!(
                    "Refusing to remove `{user}`: it is root or the account used for this connection."
                ))
                .into());
            }

            let confirmation = event!(
                Dialog::confirm(
                    format!(
                        "Are you sure you want to delete user `{user}` and their home directory from `{host}`?"
                    ),
                    Some(Confirm::No)
                ),
                120,
            )?;

            match confirmation {
                Some(Confirm::No) => {
                    event!(Answer("User removal cancelled."))?;
                    return Ok(());
                }
                None => {
                    return Err(Error::OperationTimeout.into());
                }
                _ => {}
            }

            event!(Thinking(
                "Killing active sessions and removing user `{user}` from `{host}`..."
            ))?;
            let script = format!(
                r#"u={u}
pkill -KILL -u "$u" || true
loginctl terminate-user "$u" 2>/dev/null || true
userdel -r -f "$u""#,
                u = shell_quote(user)
            );
            conn.exec(&sh_c(&conn, &script)).await?;
            event!(Answer(
                "Active sessions killed and user `{user}` removed successfully from `{host}`."
            ))?;
        }

        "add_ssh_key" => {
            let user = required(&payload.username, "username")?;
            let pubkey = required(&payload.pubkey, "pubkey")?;

            event!(Thinking(
                "Uploading SSH public key for user `{user}` on `{host}`..."
            ))?;
            utils::upload_pubkey_to_vps(&mut conn, user, pubkey).await?;
            event!(Answer("SSH key added for user `{user}`."))?;
        }

        "add_ssh_key_from_file" => {
            let user = required(&payload.username, "username")?;
            let raw_path = required(&payload.key_path, "key_path")?;
            let path = utils::expand_home(raw_path);

            event!(Thinking("Reading public key from `{}`...", path.display()))?;
            let pubkey = fs::read_to_string(&path).await.map_err(|e| {
                Error::Custom(format!(
                    "Failed to read public key file `{}` (it must be the .pub file): {e}",
                    path.display()
                ))
            })?;

            event!(Thinking(
                "Uploading SSH key from `{}` for user `{user}` on `{host}`...",
                path.display()
            ))?;
            utils::upload_pubkey_to_vps(&mut conn, user, &pubkey).await?;
            event!(Answer(
                "SSH key from `{}` uploaded for user `{user}`.",
                path.display()
            ))?;
        }

        "generate_ssh_key" => {
            let user = required(&payload.username, "username")?;

            event!(Thinking("Generating ED25519 keypair via russh..."))?;
            let private_key =
                russh_keys::PrivateKey::random(&mut OsRng, russh_keys::Algorithm::Ed25519)
                    .map_err(|e| {
                        Error::Custom(format!("Failed to generate ED25519 keypair: {e}"))
                    })?;

            let home = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .unwrap_or_else(|_| ".".into());
            let ssh_dir = PathBuf::from(home).join(".ssh");
            fs::create_dir_all(&ssh_dir).await?;

            // file-system friendly name: no `@`, `:` or brackets from the host string
            let safe_host: String = conn
                .host()
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let key_name = format!("osy_{user}_{safe_host}_{}", Utc::now().timestamp());
            let priv_key_path = ssh_dir.join(&key_name);
            let pub_key_path = ssh_dir.join(format!("{key_name}.pub"));

            event!(Thinking("Saving keypair to `{}`...", ssh_dir.display()))?;
            // 0600: a world-readable private key is both insecure and refused by OpenSSH
            let mut priv_file = create_private_file(&priv_key_path)
                .map_err(|e| Error::Custom(format!("Failed to create private key file: {e}")))?;
            russh_keys::encode_pkcs8_pem(&private_key, &mut priv_file)
                .map_err(|e| Error::Custom(format!("Failed to write private key to file: {e}")))?;

            let public_key = private_key.public_key();
            let pubkey_str = public_key
                .to_openssh()
                .map_err(|e| Error::Custom(format!("Failed to format public key: {e}")))?;

            fs::write(&pub_key_path, format!("{pubkey_str} {user}@{safe_host}\n")).await?;

            event!(Thinking(
                "Authorizing public key for user `{user}` on `{host}`..."
            ))?;
            utils::upload_pubkey_to_vps(&mut conn, user, &pubkey_str).await?;

            event!(Answer(
                "Generated ED25519 keypair via russh:\n\
                     - Private key: {}\n\
                     - Public key: {}\n\
                     Authorized for user `{user}` on `{host}`. Use it with `ssh_file: {}`.",
                priv_key_path.display(),
                pub_key_path.display(),
                priv_key_path.display()
            ))?;
        }

        "set_sudo" => {
            let user = required(&payload.username, "username")?;
            let grant = payload
                .sudo
                .ok_or_else(|| Error::Custom("Missing 'sudo' boolean parameter".into()))?;

            let action_str = if grant { "Granting" } else { "Revoking" };
            event!(Thinking(
                "{action_str} sudo privileges for user `{user}` on `{host}`..."
            ))?;

            // the admin group is `sudo` on Debian-likes and `wheel` on RHEL/Arch
            let script = format!(
                r#"u={u}
g=sudo; getent group sudo >/dev/null || g=wheel
{action}"#,
                u = shell_quote(user),
                action = if grant {
                    r#"usermod -aG "$g" "$u""#
                } else {
                    r#"if id -nG "$u" | tr ' ' '\n' | grep -qx "$g"; then gpasswd -d "$u" "$g"; fi"#
                }
            );
            conn.exec(&sh_c(&conn, &script)).await?;
            let status_str = if grant { "granted to" } else { "revoked from" };
            let msg = format!("Sudo privileges {status_str} user `{user}`.");

            event!(Answer(msg))?;
        }

        _ => return Err(Error::Custom("Invalid user payload.".into()).into()),
    }

    info!(
        "Completed user action '{}' for host '{host}'.",
        payload.action
    );
    Ok(())
}

/// Input checks that don't need a connection.
fn validate_user_payload(payload: &UserAction) -> Result<()> {
    if let Some(user) = payload.username.as_deref() {
        utils::validate_username(user.trim())?;
    }
    if payload.action == "add_ssh_key" {
        utils::validate_pubkey(required(&payload.pubkey, "pubkey")?)?;
    }
    Ok(())
}

/// Upload, run on the client: a directory is packed with `tar` and unpacked on the server, a file
/// goes through a temp name first so a broken transfer never leaves a truncated file.
const UPLOAD_SCRIPT: &str = r#"set -eo pipefail
rssh() { ssh @SSHOPTS@ @TARGET@ "$@"; }
src=@LOCAL@
if [ -d "$src" ]; then
  tar -czf - -C "$src" . | rssh @DIR_CMD@
elif [ -f "$src" ]; then
  rssh @FILE_CMD@ < "$src"
else
  echo "Cannot access $src" >&2
  exit 2
fi
echo OSY_DONE"#;

/// Download, run on the client: tells a directory from a file on the server first.
const DOWNLOAD_SCRIPT: &str = r#"set -eo pipefail
rssh() { ssh @SSHOPTS@ @TARGET@ "$@"; }
dst=@LOCAL@
rc=0
rssh @TEST_CMD@ || rc=$?
if [ "$rc" -eq 0 ]; then
  mkdir -p "$dst"
  rssh @DIR_CMD@ | tar -xzf - -C "$dst"
elif [ "$rc" -eq 1 ]; then
  mkdir -p "$(dirname "$dst")"
  if rssh @FILE_CMD@ > "$dst.osy-part"; then
    mv -f "$dst.osy-part" "$dst"
  else
    rm -f "$dst.osy-part"
    exit 1
  fi
else
  echo "SSH connection failed (exit status $rc)" >&2
  exit "$rc"
fi
echo OSY_DONE"#;

/// Files are moved by the client's own `ssh` + `tar`: the local path belongs to the user's
/// computer, which is not necessarily the machine the agent runs on.
#[log()]
pub async fn handle_transfer(tx: Sender<Bytes>, query: ToolQuery<TransferAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;

    let host = utils::resolve_host(payload.host.as_deref())?;
    let (user, hostname, port) = utils::parse_host_string(&host)?;
    let local_path = payload.local_path.trim().to_string();
    let remote_path = payload.remote_path.trim().to_string();
    if local_path.is_empty() {
        return Err(Error::Custom("Local path cannot be empty.".into()).into());
    }
    if remote_path.is_empty() {
        return Err(Error::Custom("Remote path cannot be empty.".into()).into());
    }
    let upload = match payload.direction.as_str() {
        "upload" => true,
        "download" => false,
        _ => return Err(Error::Custom("Invalid direction. Use upload/download".into()).into()),
    };

    // shell words: `~/` expands on the client (local) or on the server (remote)
    let lp = utils::remote_path_expr(&local_path);
    let rp = utils::remote_path_expr(&remote_path);

    // BatchMode: there is no terminal to type a password into, fail with a clear error instead
    let mut ssh_opts = format!("-p {port} -o BatchMode=yes -o StrictHostKeyChecking=accept-new");
    if let Some(id) = payload.ssh_file.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        ssh_opts.push_str(&format!(" -i {}", utils::remote_path_expr(id)));
    }
    let target = shell_quote(&format!("{user}@{hostname}"));

    let script = (if upload {
        event!(Thinking(
            "Uploading `{local_path}` to `{remote_path}` on `{host}`..."
        ))?;
        UPLOAD_SCRIPT
            .replace("@DIR_CMD@", &shell_quote(&format!("mkdir -p {rp} && tar -xzf - -C {rp}")))
            .replace(
                "@FILE_CMD@",
                &shell_quote(&format!(
                    "mkdir -p \"$(dirname {rp})\" && cat > {rp}.osy-part && mv -f {rp}.osy-part {rp}"
                )),
            )
    } else {
        event!(Thinking(
            "Downloading `{remote_path}` from `{host}` to `{local_path}`..."
        ))?;
        DOWNLOAD_SCRIPT
            .replace("@TEST_CMD@", &shell_quote(&format!("test -d {rp}")))
            .replace("@DIR_CMD@", &shell_quote(&format!("tar -czf - -C {rp} .")))
            .replace("@FILE_CMD@", &shell_quote(&format!("cat -- {rp}")))
    })
    .replace("@SSHOPTS@", &ssh_opts)
    .replace("@TARGET@", &target)
    .replace("@LOCAL@", &lp);

    let out = utils::run_client(&tx, &script, TRANSFER_TIMEOUT_SECS).await?;
    if !out.success() {
        let detail = if out.stderr.trim().is_empty() {
            out.stdout.trim()
        } else {
            out.stderr.trim()
        };
        return Err(Error::Custom(format!(
            "File transfer failed (exit status {}): {detail}",
            out.code.map_or("unknown".to_string(), |c| c.to_string())
        ))
        .into());
    }

    if upload {
        event!(Answer("Uploaded `{local_path}` to `{remote_path}` on {host}"))?;
    } else {
        event!(Answer("Downloaded `{remote_path}` from {host} to `{local_path}`"))?;
    }

    info!(
        "Completed file transfer ({}) for host '{host}'.",
        payload.direction
    );
    Ok(())
}

/// How long the client may work on a transfer (seconds).
const TRANSFER_TIMEOUT_SECS: u64 = 3600;

#[log()]
pub async fn handle_bash(tx: Sender<Bytes>, query: ToolQuery<BashAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;

    if payload.script.trim().is_empty() {
        return Err(Error::Custom("The script is empty.".into()).into());
    }

    let host = utils::resolve_host(payload.host.as_deref())?;
    let limit = Duration::from_secs(payload.timeout_secs.unwrap_or(600).clamp(1, 7200));

    event!(Thinking("Connecting to `{host}` via SSH..."))?;
    let mut conn = SshConnection::connect(&host, payload.ssh_file.as_deref()).await?;

    event!(Thinking("Running the script..."))?;
    // a leading `set -e` is the script author's choice; we only guarantee a bash interpreter
    let out = conn
        .run_script(&payload.script, &[], &tx, Some(limit))
        .await?;

    let code = out.code.map_or("unknown".to_string(), |c| c.to_string());
    let mut report = format!(
        "## Script finished on `{host}` (exit code: {code})\n\n**stdout**\n```text\n{}\n```\n",
        tail_chars(out.stdout.trim_end(), 20_000)
    );
    if !out.stderr.trim().is_empty() {
        report.push_str(&format!(
            "\n**stderr**\n```text\n{}\n```\n",
            tail_chars(out.stderr.trim_end(), 8_000)
        ));
    }

    event!(Answer(report))?;
    info!("Executed a script on '{host}' (exit code: {code}).");
    Ok(())
}

#[log()]
pub async fn handle_setup(tx: Sender<Bytes>, query: ToolQuery<SetupAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;

    let host = utils::resolve_host(payload.host.as_deref())?;
    let identity = payload.ssh_file.as_deref();

    event!(Thinking("Connecting to `{host}` via SSH..."))?;
    let mut conn = SshConnection::connect(&host, identity).await?;

    event!(Thinking("Disabling SSH password authentication..."))?;
    let out = conn
        .run_script(HARDEN_SCRIPT, &[], &tx, Some(Duration::from_secs(120)))
        .await?;
    if !out.success() {
        let reason = if out.stderr.trim().is_empty() {
            out.stdout.trim()
        } else {
            out.stderr.trim()
        };
        return Err(Error::Custom(format!("SSH hardening failed: {reason}")).into());
    }

    // prove that key login still works over a brand-new connection, otherwise roll back
    event!(Thinking(
        "Verifying key-based login with a fresh connection..."
    ))?;
    if let Err(e) = SshConnection::connect(&host, identity).await {
        event!(Thinking("Verification failed, rolling back..."))?;
        let rollback = conn
            .run_script(
                HARDEN_SCRIPT,
                &[("OSY_ACTION", "rollback".to_string())],
                &tx,
                Some(Duration::from_secs(120)),
            )
            .await;
        return Err(Error::Custom(format!(
            "Key login could not be verified after the change ({e}); the previous sshd configuration was restored ({}).",
            if rollback.map(|o| o.success()).unwrap_or(false) { "rollback ok" } else { "rollback FAILED, check /etc/ssh manually" }
        ))
        .into());
    }

    event!(Answer(
        "🔒 SSH on `{host}` is now key-only: password and keyboard-interactive logins are disabled, \
             root may log in with a key only. Key login was verified with a fresh connection."
    ))?;
    info!("Hardened SSH on '{host}'.");
    Ok(())
}

#[log()]
pub async fn handle_ping(tx: Sender<Bytes>, query: ToolQuery<PingAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;

    let target = utils::resolve_host_target(&payload.target, &payload.ip)?;
    let count = payload.count.unwrap_or(4).clamp(1, 100);

    event!(Thinking(
        "Executing ICMP ping to `{target}` ({count} packets)..."
    ))?;

    // runs on the user's computer, so the latency is the one the user really has
    let script = format!("ping -c {count} -- {} 2>&1", shell_quote(&target));
    let out = utils::run_client(&tx, &script, count as u64 * 2 + 30).await?;

    let mut row_count = 0;
    let mut stats = Vec::new();
    let mut raw_lines = Vec::new();

    event!(Answer(
        "## ICMP Ping Results for `{target}`\n\n| Seq | TTL | Time | Status |\n|:---:|:---:|:----:|:------:|\n"
    ))?;

    for line in out.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.contains("bytes from") {
            let seq = trimmed
                .split("icmp_seq=")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("-");
            let ttl = trimmed
                .split("ttl=")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("-");
            let time = trimmed
                .split("time=")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("-");

            row_count += 1;
            event!(Answer("| `{seq}` | `{ttl}` | `{time} ms` | OK |\n"))?;
        } else if trimmed.contains("packet loss")
            || trimmed.contains("rtt")
            || trimmed.contains("round-trip")
        {
            stats.push(trimmed.to_string());
        } else if !trimmed.is_empty() && !trimmed.starts_with("PING ") {
            raw_lines.push(trimmed.to_string());
        }
    }

    if row_count == 0 && !raw_lines.is_empty() {
        let raw_md = format!("\n```text\n{}\n```\n", raw_lines.join("\n"));
        event!(Answer(raw_md))?;
    }

    if !stats.is_empty() {
        let mut stats_md = String::from("\n");
        for stat in stats {
            stats_md.push_str(&format!("`{stat}`\n"));
        }
        event!(Answer(stats_md))?;
    }

    info!("Executed ping to '{target}'.");
    Ok(())
}

#[log()]
pub async fn handle_trace(tx: Sender<Bytes>, query: ToolQuery<TraceAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;

    let target = utils::resolve_host_target(&payload.target, &payload.ip)?;

    event!(Thinking("Checking for `traceroute` availability..."))?;
    if !utils::client_has(&tx, "traceroute").await? {
        utils::install_dependency("traceroute", &tx).await?;
    }

    event!(Thinking("Tracing layer-3 network route to `{target}`..."))?;

    let script = format!(
        "traceroute -n -m 30 -w 2 -q 1 -- {} 2>&1",
        shell_quote(&target)
    );
    let out = utils::run_client(&tx, &script, 240).await?;

    let mut row_count = 0;
    let mut raw_lines = Vec::new();

    event!(Answer(
        "## Traceroute for `{target}`\n\n| Hop | Node & Latency | Status |\n|:---:|:---------------|:------:|\n"
    ))?;

    for line in out.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("traceroute to") {
            continue;
        }

        let mut parts = trimmed.split_whitespace();
        if let Some(hop_str) = parts.next() {
            if hop_str.parse::<u32>().is_ok() {
                let rest: Vec<&str> = parts.collect();
                let row = if rest.iter().all(|&s| s == "*") {
                    format!("| `{hop_str}` | `* * *` | Timeout |\n")
                } else {
                    let details = rest.join(" ");
                    format!("| `{hop_str}` | `{details}` | OK |\n")
                };
                row_count += 1;
                event!(Answer(row))?;
                continue;
            }
        }
        raw_lines.push(trimmed.to_string());
    }

    if row_count == 0 && !raw_lines.is_empty() {
        let raw_md = format!("\n```text\n{}\n```\n", raw_lines.join("\n"));
        event!(Answer(raw_md))?;
    }

    info!("Executed traceroute to '{target}'.");
    Ok(())
}

#[log()]
pub async fn handle_route(tx: Sender<Bytes>, query: ToolQuery<RouteAction>) -> Result<()> {
    let ToolQuery { payload, .. } = query;

    let target = utils::resolve_host_target(&payload.target, &payload.ip)?;
    let count = payload.count.unwrap_or(10).clamp(1, 100);

    event!(Thinking("Checking for `mtr` availability..."))?;
    if !utils::client_has(&tx, "mtr").await? {
        utils::install_dependency("mtr", &tx).await?;
    }

    event!(Thinking(
        "Running MTR network quality analysis for `{target}` ({count} cycles)..."
    ))?;

    // macOS `mtr` has no `-w` / `-z`
    let script = format!(
        "case \"$(uname -s)\" in Darwin) flags=-rc;; *) flags=-rwzc;; esac\nmtr $flags {count} {} 2>&1",
        shell_quote(&target)
    );
    let out = utils::run_client(&tx, &script, count as u64 * 2 + 60).await?;

    let mut row_count = 0;
    let mut raw_lines = Vec::new();

    event!(Answer(
        "## MTR Route Analysis for `{target}`\n\n| Host / Hop | Loss% | Sent | Last | Avg | Best | Worst | StDev |\n|:-----------|:-----:|:----:|:----:|:---:|:----:|:-----:|:-----:|\n"
    ))?;

    for line in out.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.contains("HOST:") || trimmed.starts_with("Start:") {
            continue;
        }

        if trimmed.contains("|--") || trimmed.contains("|  ") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 8 {
                let hop = parts[0].replace("|--", "").replace('|', "");
                let host_name = format!("{hop} {}", parts[1..parts.len() - 7].join(" "))
                    .trim()
                    .to_string();
                let loss = parts[parts.len() - 7];
                let snt = parts[parts.len() - 6];
                let last = parts[parts.len() - 5];
                let avg = parts[parts.len() - 4];
                let best = parts[parts.len() - 3];
                let wrst = parts[parts.len() - 2];
                let stdev = parts[parts.len() - 1];

                let row = format!(
                    "| `{host_name}` | `{loss}` | `{snt}` | `{last}` | `{avg}` | `{best}` | `{wrst}` | `{stdev}` |\n"
                );
                row_count += 1;
                event!(Answer(row))?;
                continue;
            }
        }
        if !trimmed.is_empty() {
            raw_lines.push(trimmed.to_string());
        }
    }

    if row_count == 0 && !raw_lines.is_empty() {
        let raw_md = format!("\n```text\n{}\n```\n", raw_lines.join("\n"));
        event!(Answer(raw_md))?;
    }

    info!("Executed MTR route analysis to '{target}'.");
    Ok(())
}
