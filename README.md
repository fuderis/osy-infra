# osy-infra

Remote VPS infrastructure agent for Osy: diagnostics, users and SSH keys, SSH hardening, file transfer,
remote bash, SOCKS5-over-SSH tunnels and a full **Xray (VLESS + REALITY + XTLS-Vision)** setup.

## Skills and tools

### `infra`
| Tool | What it does |
|:--|:--|
| `connect` | Opens an interactive SSH session in a new terminal window |
| `info` | OS, kernel, CPU/RAM/disk usage, failed/running services, listening ports, Xray state |
| `user` | `create`, `remove`, `list`, `add_ssh_key`, `add_ssh_key_from_file`, `generate_ssh_key`, `set_sudo` |
| `transfer` | Moves files (and directories via `tar`) up/down over SSH. Runs on **your** computer with its own `ssh`/`tar`, so `local_path` is a path on your machine |
| `bash` | Runs a bash script on the server (root by default), live output, exit code, timeout |
| `setup` | Disables password login, keeps key-only auth; verifies key login with a fresh connection and rolls back on failure |
| `ping` / `trace` / `route` | ICMP latency, traceroute, MTR analysis, measured from **your** computer (missing `traceroute`/`mtr` are installed on request) |

### `xray`
| Tool | What it does |
|:--|:--|
| `install` | One call sets up the VPS server **and** the local TUN client. If the VPS already runs Xray it is only *joined* (same keys, server untouched), so the same call configures a second machine. Idempotent, self-repairing, remembers the VPS; `only=server\|client` for one side |
| `status` | State of client and server, with automatic problem detection and the next step |
| `restart` | Restarts both sides after re-checking the config and systemd unit (self-repair); rebuilds the client config from `xray.toml` |
| `refresh` | **Fast apply of a hand edit of `xray.toml`:** rebuilds and validates the client config and restarts *only the local client*. The server is not touched |
| `logs` | Recent client and server logs |
| `start` / `stop` | Turn the local client on / off |
| `rotate` | New UUID, keys and shortId, client reconfigured |
| `link` | `vless://` share link as a ```` ```qrcode ```` block: the client renders it as a QR code, scan it with a phone |
| `uninstall` | Removes client and server (`only=` for one side) |
| `rules`, `add_rule`, `remove_rule`, `set_default` | The routing lists in `xray.toml` (proxy / direct / block), applied live |

Typical flow: *"set up xray on root@1.2.3.4"* → `install`, then everything else is automatic.
It prints a `vless://` link for phones as well; ask for `link` to get it as a QR code.

### `tunnel`
SOCKS5 over SSH (`start`, `stop`, `restart`, `status`), now with SSH keepalive and automatic reconnect.

## Xray details

* **Server:** VLESS + REALITY + `xtls-rprx-vision` over TCP. No domain, no certificate.
  The REALITY camouflage host is picked automatically: the script probes a vetted list from the VPS and takes
  the fastest one that supports TLS 1.3 + h2 and is not behind Cloudflare (or pass `sni`).
  It also opens the port in ufw/firewalld, enables BBR, blocks private ranges and BitTorrent on the server side.
* **Client:** Xray's native `tun` inbound with automatic system routes; routing by domain, IP and **process name**.
* **One portable config:** `~/.config/osy-infra/xray.toml` (`rules` prints the location). It holds the server
  profile, the client settings and the routing lists. Comments are preserved when the tools edit it.
  A file from an older version (`~/.config/osy-infra/xray/xray.toml`) is moved here automatically.

  ```toml
  [server]                       # written by `install`, you normally never touch it
  host = "203.0.113.7"
  port = 443
  uuid = "..."
  public_key = "..."
  short_id = "..."
  sni = "www.microsoft.com"
  ssh = "root@203.0.113.7"       # only needed to manage the server over SSH

  [settings]
  default = "direct"             # traffic matching nothing: "direct" | "proxy"
  ipv6 = false
  fingerprint = "chrome"

  [routing]                      # checked in this order: block, direct, proxy
  proxy = [
      "youtube.com",
      "geosite:openai",
      "91.108.4.0/22",
      "process:telegram-desktop",
  ]
  direct = ["geosite:ru"]
  block = []
  ```
  Edit it by hand, then ask for **`refresh`**: the client config is rebuilt, validated with `xray run -test`
  on your machine (a broken rule never replaces the working config) and only the local client is restarted.
  There is no background file watcher any more: nothing is applied until `refresh` (or `restart`) runs, and a
  typo in the TOML is reported with its line instead of being silently ignored.
* **Another machine:** copy `xray.toml` there and run `install`. The `[server]` section already holds the keys
  and IDs, so only the client is configured (if SSH to the VPS works, the server is checked too but not
  modified). Without the file, `install host=root@...` joins the running server and writes the file for you.
  The file contains the connection UUID: treat it like a password (it is created with mode 600).
* **Everything local runs through the client.** The agent never spawns processes itself: the user and the
  kernel may be on different machines. Local actions (systemd, `/etc/osy-xray`, the `xray` binary, `ping`,
  `traceroute`, `mtr`, opening a terminal, file transfer) are shell scripts sent to the client as
  `Dialog::silent_script` events (`utils/client.rs`). The client service runs as root (needed for TUN and for
  seeing other users' processes), so those scripts start with `sudo` and the CLI asks for the password in its
  own interface; there is no `pkexec` / polkit dialog any more. Shell commands written by the model itself must
  start with `sudo` too (the skill prompt says so), otherwise the CLI is never asked to prompt.
* **Server script diagnostics.** `scripts/xray_server.sh` never dies silently: a failing command is reported with
  its exit code, line and text, the last step is printed on exit, and every step is also appended to
  `/var/log/osy-xray.log` on the VPS. Errors returned by the tools include the script's stderr and the tail of
  its stdout.

## Notes

* SSH host keys are verified against `~/.ssh/known_hosts` (trust on first use, a changed key is refused).
* Encrypted private keys: set `OSY_SSH_PASSPHRASE` (for the agent's own SSH connections). `transfer` uses the
  client's `ssh` in batch mode: for a passphrase-protected key load it into `ssh-agent` first.
* Remote commands use `sudo -n` only when the login user is not `root`.
* `DEFAULT_VPS_HOST` is used when `host` is omitted.
