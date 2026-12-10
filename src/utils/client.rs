//! Everything that has to run on the USER's machine (the one with the CLI), never on the machine
//! of the agent: the user and the kernel may live on different computers.
//!
//! Agents must not spawn processes themselves. A local action is a shell script that is sent to
//! the client as a `Dialog::silent_script` event; the client runs it and answers with a
//! `CommandResult`. A script that needs root rights **starts with `sudo`** (see [`sudo_bash`]):
//! the CLI recognizes that and asks the user for the password in its own interface.

use crate::prelude::*;
use crate::utils::{ExecOutput, shell_quote};

/// How long to wait for the client to answer a quick script (seconds).
pub const QUICK: u64 = 60;
/// How long to wait for a script that may ask for a sudo password or install packages (seconds).
pub const LONG: u64 = 900;

/// Operating system of the client machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientOs {
    Linux,
    Mac,
    Windows,
    Other,
}

/// Runs a shell script (bash on Unix, cmd on Windows) on the client and returns its result.
///
/// * The script is sent as a *silent* script: the client does not ask before running it. Only
///   `sudo` still makes the CLI ask for the password.
/// * A non-zero exit status is **not** an error here; check it with [`ExecOutput::check`].
/// * Errors only when the client did not answer in `timeout_secs` or the channel is closed.
pub async fn run_client(tx: &Sender<Bytes>, script: &str, timeout_secs: u64) -> Result<ExecOutput> {
    let result = event!(Dialog::silent_script(Shell, script), timeout_secs, CommandResult)?;
    let Some(r) = result else {
        return Err(Error::OperationTimeout.into());
    };

    // `exit_code` is signed (-1 = killed by a signal); `ExecOutput` keeps the unsigned form
    let code = if r.success {
        0
    } else if r.exit_code == 0 {
        1
    } else {
        r.exit_code.unsigned_abs() as u32
    };
    Ok(ExecOutput {
        stdout: r.stdout,
        stderr: r.stderr,
        code: Some(code),
    })
}

/// Wraps a bash script so that it runs with root rights: `sudo bash -c '<script>'`.
///
/// The command deliberately **starts with `sudo`**: that is what makes the CLI prompt the user
/// for the password. The script is passed as an argument (not through stdin), so it does not
/// fight with the password prompt for the input stream. The PATH is extended because sudo's
/// `secure_path` often lacks `/usr/local/bin` (where `xray` lives).
pub fn sudo_bash(script: &str) -> String {
    let body = format!(
        "export PATH=\"$PATH:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin\"\n{script}"
    );
    format!("sudo bash -c {}", shell_quote(&body))
}

/// Detects the client OS. `uname` does not exist in `cmd`, so a failure means Windows.
pub async fn client_os(tx: &Sender<Bytes>) -> ClientOs {
    match run_client(tx, "uname -s", QUICK).await {
        Ok(out) if out.success() => match out.stdout.trim() {
            "Linux" => ClientOs::Linux,
            "Darwin" => ClientOs::Mac,
            _ => ClientOs::Other,
        },
        Ok(_) => ClientOs::Windows,
        Err(_) => ClientOs::Other,
    }
}

/// Checks that a binary exists in the client's `PATH`. `bin` must be a trusted constant.
pub async fn client_has(tx: &Sender<Bytes>, bin: &str) -> Result<bool> {
    let out = run_client(
        tx,
        &format!("export PATH=\"$PATH:/usr/local/bin:/usr/sbin:/sbin\"; command -v {bin} >/dev/null 2>&1"),
        QUICK,
    )
    .await?;
    Ok(out.success())
}

/// Installs a package on the client with its package manager (non-interactive).
/// On Linux this needs root: the script starts with `sudo`, so the CLI asks for the password.
pub async fn install_package(tx: &Sender<Bytes>, package: &str) -> Result<()> {
    let p = shell_quote(package);
    let script = match client_os(tx).await {
        ClientOs::Linux => sudo_bash(&format!(
            r#"if command -v pacman >/dev/null 2>&1; then pacman -S --needed --noconfirm {p}
elif command -v apt-get >/dev/null 2>&1; then export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y {p}
elif command -v dnf >/dev/null 2>&1; then dnf install -y {p}
elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install {p}
else echo "unsupported package manager" >&2; exit 3; fi"#
        )),
        // Homebrew refuses to run as root
        ClientOs::Mac => format!(
            "command -v brew >/dev/null 2>&1 || {{ echo 'Homebrew is required to install missing dependencies on macOS.' >&2; exit 3; }}\nbrew install {p}"
        ),
        ClientOs::Windows | ClientOs::Other => return Err(Error::UnsupportedOS.into()),
    };

    let out = run_client(tx, &script, LONG).await?;
    if !out.success() {
        let detail = if out.stderr.trim().is_empty() {
            out.stdout.trim()
        } else {
            out.stderr.trim()
        };
        return Err(Error::Custom(format!("Failed to install `{package}`: {detail}")).into());
    }
    Ok(())
}

/// Installs `package` on the client, reporting progress to the user.
pub async fn install_dependency(package: &str, tx: &Sender<Bytes>) -> Result<()> {
    info!("Installing missing dependency: {package}");
    event!(Answer(
        "📦 Missing required package `{package}`. Attempting installation...\n"
    ))?;

    install_package(tx, package).await?;

    event!(Answer("✅ Dependency `{package}` installed successfully.\n"))?;
    Ok(())
}
