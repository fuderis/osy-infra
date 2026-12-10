use crate::prelude::*;
use crate::utils::{ExecOutput, shell_quote};

use std::process::Stdio;
use tokio::process::Command;

/// Checks that a binary exists in `PATH`. `bin` must be a trusted constant.
pub async fn have(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {bin}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// True when the agent itself runs as root.
pub async fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

/// True when `sudo` works without asking for a password.
pub async fn sudo_available() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Runs a shell script with root rights on the local machine, never blocking on a prompt:
/// root → `sudo -n` → `pkexec` (a graphical polkit dialog, only if `allow_gui`).
#[cfg(unix)]
pub async fn run_privileged(script: &str, allow_gui: bool) -> Result<ExecOutput> {
    let mut cmd = if is_root().await {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    } else if sudo_available().await {
        let mut c = Command::new("sudo");
        c.args(["-n", "sh", "-c", script]);
        c
    } else if allow_gui && have("pkexec").await {
        let mut c = Command::new("pkexec");
        c.args(["sh", "-c", script]);
        c
    } else {
        return Err(Error::Custom(
            "Root privileges are required but neither root, passwordless `sudo` nor `pkexec` is available. \
             Run the agent as root or allow `sudo -n` for it. \
             Any manual command that needs root must start with `sudo`, so the client is asked for permission."
                .into(),
        )
        .into());
    };

    let out = cmd
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| Error::Custom(format!("Failed to run a privileged command: {e}")))?;

    Ok(ExecOutput {
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        code: out.status.code().map(|c| c as u32),
    })
}

#[cfg(not(unix))]
pub async fn run_privileged(_script: &str, _allow_gui: bool) -> Result<ExecOutput> {
    Err(Error::UnsupportedOS.into())
}

/// Installs a package with the system package manager (non-interactive).
#[cfg(target_os = "linux")]
pub async fn install_package(package: &str) -> Result<()> {
    let p = shell_quote(package);
    let script = format!(
        r#"if command -v pacman >/dev/null 2>&1; then pacman -S --needed --noconfirm {p}
elif command -v apt-get >/dev/null 2>&1; then export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y {p}
elif command -v dnf >/dev/null 2>&1; then dnf install -y {p}
elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install {p}
else echo "unsupported package manager" >&2; exit 3; fi"#
    );
    run_privileged(&script, true).await?.check()?;
    Ok(())
}

#[cfg(target_os = "macos")]
pub async fn install_package(package: &str) -> Result<()> {
    let status = Command::new("brew")
        .args(["install", package])
        .stdin(Stdio::null())
        .status()
        .await
        .map_err(|_| Error::Custom("Homebrew is required to install missing dependencies on macOS.".into()))?;
    if !status.success() {
        return Err(Error::Custom(format!("Failed to install `{package}` via Homebrew.")).into());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub async fn install_package(_package: &str) -> Result<()> {
    Err(Error::UnsupportedOS.into())
}

/// Installs `package`, reporting progress to the user.
pub async fn install_dependency(package: &str, tx: &Sender<Bytes>) -> Result<()> {
    info!("Installing missing dependency: {package}");
    tx.send(
        Event::Answer(format!(
            "📦 Missing required package `{package}`. Attempting installation...\n"
        ))
        .into(),
    )
    .await?;

    install_package(package).await?;

    tx.send(Event::Answer(format!("✅ Dependency `{package}` installed successfully.\n")).into())
        .await?;
    Ok(())
}
