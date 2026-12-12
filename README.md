# osy-infra

Remote VPS infrastructure agent for Osy: diagnostics, users and SSH keys, SSH hardening, file transfer,
remote bash, SOCKS5-over-SSH tunnels and a full **Xray (VLESS + REALITY, raw TCP or XHTTP)** proxy setup.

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

### `proxy`
| Tool | What it does |
|:--|:--|
| `install` | One call sets up the VPS server **and** the local TUN client. If the VPS already runs Xray it is only *joined* (same keys, server untouched), so the same call configures a second machine. Idempotent, self-repairing, remembers the VPS; `only=server\|client` for one side; `transport=tcp` (default) or `transport=xhttp`; a plain `install` keeps the transport the server already has |
| `status` | State of client and server, with automatic problem detection and the next step |
| `restart` | Restarts both sides after re-checking the config and systemd unit (self-repair); rebuilds the client config from `proxy.toml` |
| `refresh` | **Fast apply of a hand edit of `proxy.toml`:** rebuilds and validates the client config and restarts *only the local client*. The server is not touched |
| `logs` | Recent client and server logs |
| `start` / `stop` | Turn the local client on / off |
| `rotate` | New UUID, keys and shortId, client reconfigured |
| `link` | `vless://` share link as a ```` ```qrcode ```` block: the client renders it as a QR code, scan it with a phone |
| `uninstall` | Removes client and server (`only=` for one side) |
| `rules`, `add_rule`, `remove_rule`, `set_default` | The routing lists in `proxy.toml` (proxy / direct / block), applied live |

Typical flow: *"set up xray on root@1.2.3.4"* → `install`, then everything else is automatic.
It prints a `vless://` link for phones as well; ask for `link` to get it as a QR code.

### `tunnel`
SOCKS5 over SSH (`start`, `stop`, `restart`, `status`). The tunnel (`ssh -D`) runs on **your** computer, with SSH keepalive and automatic reconnect; its state is a pid file on the client (`$XDG_RUNTIME_DIR` or `/tmp`), the agent keeps none.

## Proxy details

* **Server:** VLESS + REALITY + `xtls-rprx-vision` over **raw TCP** by default (the fastest). Where long TCP
  sessions get banned quickly, run `install transport=xhttp`: VLESS + REALITY over **XHTTP** is slower, but
  reliable. `transport=tcp` switches back. A plain `install` never switches a working server, only an explicit
  `transport` does (keys, UUID and port are kept, old share links must be replaced).
  No domain, no certificate. The REALITY camouflage host is picked automatically: the script probes a vetted
  list from the VPS and takes the fastest one that supports TLS 1.3 + h2 and is not behind Cloudflare (or
  pass `sni`). It also opens the port in ufw/firewalld, enables BBR, blocks private ranges and BitTorrent on
  the server side.
* **Client:** Xray's native `tun` inbound with automatic system routes; routing by domain, IP and **process name**.
* **One portable config:** `~/.config/osy-infra/proxy.toml` (`rules` prints the location). It is the `Proxy`
  struct of `src/config.rs`, an `atoman` config: the library reads and writes the file, the skill never touches
  the file system. Comments are **not** preserved when the tools save it.

  ```toml
  [server]                       # written by `install`, you normally never touch it
  host = "203.0.113.7"
  port = 443
  uuid = "..."
  public_key = "..."
  short_id = "..."
  sni = "www.microsoft.com"
  transport = "tcp"              # "tcp" (default) | "xhttp"
  path = "/a1b2c3d4e5f6"         # XHTTP path (only for transport = "xhttp")
  ssh = "root@203.0.113.7"       # only needed to manage the server over SSH

  [settings]
  default = "direct"             # traffic matching nothing: "direct" | "proxy"
  ipv6 = false
  sniff_override = false
  fingerprint = "chrome"
  xhttp_mode = "auto"            # auto | packet-up | stream-up | stream-one

  [routing]                      # checked in this order: block, direct, proxy
  proxy = ["youtube.com", "geosite:openai", "91.108.4.0/22", "process:telegram-desktop"]
  direct = ["geosite:ru"]
  block = []
  ```
  Entries: `youtube.com` (domain + subdomains), `full:host`, `keyword:word`, `regexp:...`, `geosite:x`,
  `1.2.3.0/24`, `geoip:x`, `process:name` (or an absolute path; a folder ending with `/` matches all inside).
  Edit it by hand, then ask for **`refresh`**: the file is re-read (a typo is reported with its line and the
  previous config stays in use), the client config is rebuilt and validated with `xray run -test` on your
  machine (a broken rule never replaces the working config) and only the local client is restarted.
* **Upgrading from `xray`:** rename `~/.config/osy-infra/xray.toml` to `proxy.toml` (the format is compatible;
  a `[server]` without `transport` is treated as raw TCP), call `refresh`, then run `install`. The old
  `osy-xray` systemd unit and `/etc/osy-xray` are removed by `install` / `uninstall`.
* **Another machine:** copy `proxy.toml` there and run `install`. The `[server]` section already holds the keys
  and IDs, so only the client is configured (if SSH to the VPS works, the server is checked too but not
  modified). Without the file, `install host=root@...` joins the running server and writes the file for you.
  The file contains the connection UUID: treat it like a password.
* **Everything local runs through the client.** The agent never spawns processes itself and never uses
  `fs`: the user and the kernel may be on different machines and the agent is isolated. SSH is no exception:
  there is no SSH library in the agent, every call to the VPS is the client's own `ssh` run by a shell script
  (`utils/ssh.rs`), so the key and `known_hosts` are the client's. Local actions (systemd, `/etc/osy-proxy`, the `xray` binary, `ping`,
  `traceroute`, `mtr`, opening a terminal, file transfer) are shell scripts sent to the client as
  `Dialog::silent_script` events (`utils/client.rs`). The client service runs as root (needed for TUN and for
  seeing other users' processes), so those scripts start with `sudo` and the CLI asks for the password in its
  own interface; there is no `pkexec` / polkit dialog any more. Shell commands written by the model itself must
  start with `sudo` too (the skill prompt says so), otherwise the CLI is never asked to prompt.
* **Server script diagnostics.** `scripts/proxy_server.sh` never dies silently: a failing command is reported with
  its exit code, line and text, the last step is printed on exit, and every step is also appended to
  `/var/log/osy-xray.log` on the VPS. Errors returned by the tools include the script's stderr and the tail of
  its stdout.

## Notes

* SSH is the OpenSSH client on **your** computer in batch mode (`StrictHostKeyChecking=accept-new`): host keys
  are pinned in your `~/.ssh/known_hosts` (trust on first use, a changed key is refused), a key is picked by
  OpenSSH (ssh-agent, `~/.ssh/id_*`) or given with `ssh_file`. Password logins do not work; a
  passphrase-protected key must be loaded into `ssh-agent` first (`OSY_SSH_PASSPHRASE` is gone).
* The client reports a script's output only when it ends, so the progress lines of long remote scripts
  (installing the server) appear when the script finishes, not live.
* Remote commands use `sudo -n` only when the login user is not `root`.
* `DEFAULT_VPS_HOST` is used when `host` is omitted.
