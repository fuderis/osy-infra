//! Agent configuration.
//!
//! * [`Config`] — the agent's own `config.toml` (currently empty).
//! * [`Proxy`]  — the portable proxy configuration `proxy.toml`: the server profile written by
//!   `install`, the client settings and the routing lists. It is an `atoman` config like [`Config`]
//!   (the library reads and writes the file), so the `proxy` skill never touches the file system
//!   itself. Edit the file by hand and call the `refresh` tool to apply it.
//!
//! Everything here is plain data and text logic (no I/O), so it is unit-tested on its own.

use crate::prelude::*;

use std::net::IpAddr;

/// Agent configuration.
#[atoman::config]
#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct Config {}

/// Routing sections, in the order they are checked.
pub const SECTIONS: [&str; 3] = ["proxy", "direct", "block"];

// ---------------------------------------------------------------------------
// proxy.toml
// ---------------------------------------------------------------------------

/// Portable proxy configuration (`~/.config/osy-infra/proxy.toml`).
///
/// ```toml
/// [server]                  # written by `install`, normally never touched by hand
/// host = "203.0.113.7"
/// port = 443
/// uuid = "..."
/// public_key = "..."
/// short_id = "..."
/// sni = "www.microsoft.com"
/// transport = "tcp"         # "tcp" (default, VLESS + Vision) | "xhttp"
/// path = "/a1b2c3d4e5f6"    # XHTTP path
/// ssh = "root@203.0.113.7"  # only needed to manage the server over SSH
///
/// [settings]
/// default = "direct"        # traffic matching no rule: "direct" | "proxy"
/// ipv6 = false
/// sniff_override = false
/// fingerprint = "chrome"
/// xhttp_mode = "auto"       # auto | packet-up | stream-up | stream-one
///
/// [routing]                 # checked in this order: block, direct, proxy
/// proxy = ["youtube.com", "geosite:openai", "91.108.4.0/22", "process:telegram-desktop"]
/// direct = ["geosite:ru"]
/// block = []
/// ```
///
/// Routing entry syntax:
/// `youtube.com` (domain and subdomains), `full:api.example.com` (exact host), `keyword:telegram`,
/// `regexp:\.ru$`, `geosite:openai`, `91.108.4.0/22` (IP / CIDR), `geoip:telegram`,
/// `process:telegram-desktop` (every connection of that process; also an absolute path, a folder
/// ending with `/` matches everything inside).
#[atoman::config]
#[derive(Default, Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Proxy {
    /// `None` until `install` (or a copied file) provides the `[server]` section.
    pub server: Option<Server>,
    pub settings: Settings,
    pub routing: Routing,
}

/// How the traffic is carried to the VPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// VLESS + REALITY + XTLS-Vision over raw TCP: the fastest, the default of `install`.
    Tcp,
    /// VLESS + REALITY over XHTTP: slower, but it is the alternative for networks where long raw
    /// TCP sessions get banned (`install transport=xhttp`).
    Xhttp,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Xhttp => "xhttp",
        }
    }

    /// A `[server]` without `transport` is raw TCP (also what `install` does by default).
    fn legacy() -> Self {
        Transport::Tcp
    }
}

/// What a client needs to connect to the server (+ optional SSH details to manage it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub uuid: String,
    pub public_key: String,
    pub short_id: String,
    pub sni: String,
    #[serde(default = "Transport::legacy")]
    pub transport: Transport,
    /// XHTTP path (empty for `tcp`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// How the VPS is reached over SSH (e.g. `root@1.2.3.4`); needed only to manage the server.
    #[serde(default, rename = "ssh", skip_serializing_if = "Option::is_none")]
    pub ssh_target: Option<String>,
    /// SSH key used for it (None = default key).
    #[serde(default, rename = "ssh_key", skip_serializing_if = "Option::is_none")]
    pub ssh_file: Option<String>,
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Server {
    /// `vless://` share link for phones and other clients.
    pub fn share_link(&self, fingerprint: &str, xhttp_mode: &str) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let transport = match self.transport {
            Transport::Tcp => "&flow=xtls-rprx-vision&type=tcp".to_string(),
            Transport::Xhttp => format!(
                "&type=xhttp&path={}&mode={}",
                url_encode(&self.path),
                url_encode(xhttp_mode)
            ),
        };
        format!(
            "vless://{uuid}@{host}:{port}?encryption=none&security=reality\
             &sni={sni}&fp={fp}&pbk={pbk}&sid={sid}&spx=%2F{transport}#osy-{raw_host}",
            uuid = self.uuid,
            port = self.port,
            sni = self.sni,
            fp = fingerprint,
            pbk = self.public_key,
            sid = self.short_id,
            raw_host = self.host,
        )
    }
}

/// What happens to traffic that matches no rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    Direct,
    Proxy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Traffic that matches no rule: `direct` (bypass the VPS) or `proxy` (use the VPS).
    pub default: Route,
    /// Route IPv6 through the tunnel too. Leave off if the ISP has no IPv6, otherwise IPv6 bypasses the VPS.
    pub ipv6: bool,
    /// Resolve proxied domains on the VPS (immune to local DNS poisoning) at the cost of rewriting
    /// connection targets for ALL traffic.
    pub sniff_override: bool,
    /// TLS fingerprint to imitate: chrome, firefox, safari, ios, android, edge, random ...
    pub fingerprint: String,
    /// XHTTP mode: `auto`, `packet-up`, `stream-up` or `stream-one` (ignored for `tcp`).
    pub xhttp_mode: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            default: Route::Direct,
            ipv6: false,
            sniff_override: false,
            fingerprint: "chrome".to_string(),
            xhttp_mode: "auto".to_string(),
        }
    }
}

/// The routing lists as written in the file (see [`Proxy`] for the entry syntax).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Routing {
    /// Goes THROUGH the VPS.
    pub proxy: Vec<String>,
    /// Always bypasses the VPS.
    pub direct: Vec<String>,
    /// Dropped.
    pub block: Vec<String>,
}

// ---------------------------------------------------------------------------
// Routing entries
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    Domain(String),
    Ip(String),
    Process(String),
}

impl Entry {
    /// Canonical text, as written to the file.
    pub fn text(&self) -> String {
        match self {
            Entry::Domain(s) | Entry::Ip(s) => s.clone(),
            Entry::Process(p) => format!("process:{p}"),
        }
    }
}

/// How an entry is written to the file: the way a human would type it (`youtube.com`, not the
/// internal `domain:youtube.com`), everything else canonical.
fn file_text(raw: &str, entry: &Entry) -> String {
    match entry {
        Entry::Domain(s) if !raw.trim().starts_with("domain:") => {
            s.strip_prefix("domain:").unwrap_or(s).to_string()
        }
        other => other.text(),
    }
}

/// Understands one routing entry (see [`Proxy`] for the syntax).
pub fn classify(raw: &str) -> Option<Entry> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    if let Some(p) = s.strip_prefix("process:") {
        let p = p.trim();
        return (!p.is_empty()).then(|| Entry::Process(p.to_string()));
    }

    for prefix in [
        "domain:", "full:", "keyword:", "regexp:", "geosite:", "ext:",
    ] {
        if s.starts_with(prefix) && s.len() > prefix.len() {
            return Some(Entry::Domain(s.to_string()));
        }
    }

    if s.starts_with("geoip:") && s.len() > "geoip:".len() {
        return Some(Entry::Ip(s.to_string()));
    }

    let ip_text = s.strip_prefix("ip:").unwrap_or(s).trim();
    let addr_part = ip_text.split('/').next().unwrap_or(ip_text);
    if addr_part.parse::<IpAddr>().is_ok() {
        return Some(Entry::Ip(ip_text.to_string()));
    }

    // a bare domain such as `youtube.com`, `*.youtube.com` or `.youtube.com`
    let d = s.trim_start_matches("*.").trim_start_matches('.');
    let looks_like_domain = d.contains('.')
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if looks_like_domain {
        return Some(Entry::Domain(format!("domain:{}", d.to_ascii_lowercase())));
    }

    None
}

/// Splits user input such as `youtube.com, process:foo  1.2.3.4` into entries.
pub fn split_entries(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Debug, Default, Clone)]
pub struct Bucket {
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub processes: Vec<String>,
}

impl Bucket {
    pub fn push(&mut self, entry: Entry) {
        let (list, value) = match entry {
            Entry::Domain(s) => (&mut self.domains, s),
            Entry::Ip(s) => (&mut self.ips, s),
            Entry::Process(p) => (&mut self.processes, p),
        };
        if !list.contains(&value) {
            list.push(value);
        }
    }

    pub fn len(&self) -> usize {
        self.domains.len() + self.ips.len() + self.processes.len()
    }
}

/// The routing lists and client settings, classified and ready to build a client config from.
#[derive(Debug, Clone)]
pub struct Rules {
    pub proxy: Bucket,
    pub direct: Bucket,
    pub block: Bucket,
    pub default_proxy: bool,
    pub ipv6: bool,
    pub sniff_override: bool,
    pub fingerprint: String,
    pub xhttp_mode: String,
    pub warnings: Vec<String>,
}

impl Default for Rules {
    fn default() -> Self {
        Proxy::default().rules()
    }
}

// ---------------------------------------------------------------------------
// Reading and editing
// ---------------------------------------------------------------------------

fn check_section(section: &str) -> StdResult<(), String> {
    if SECTIONS.contains(&section) {
        Ok(())
    } else {
        Err(format!(
            "Unknown section `{section}`: use proxy, direct or block."
        ))
    }
}

fn classify_all(list: &[String]) -> Vec<Entry> {
    list.iter().filter_map(|s| classify(s)).collect()
}

impl Proxy {
    /// Classifies the routing lists. Semantic problems become `warnings` (the file itself is
    /// valid TOML at this point), the rest of the entries keeps working.
    pub fn rules(&self) -> Rules {
        let mut warnings = Vec::new();
        let mut bucket = |name: &str, list: &[String]| {
            let mut b = Bucket::default();
            for raw in list {
                match classify(raw) {
                    Some(entry) => b.push(entry),
                    None => warnings.push(format!("[routing] {name}: cannot understand `{raw}`")),
                }
            }
            b
        };
        let proxy = bucket("proxy", &self.routing.proxy);
        let direct = bucket("direct", &self.routing.direct);
        let block = bucket("block", &self.routing.block);

        let mut fingerprint = self.settings.fingerprint.trim().to_string();
        if fingerprint.is_empty() {
            warnings.push("[settings] fingerprint is empty, using `chrome`".into());
            fingerprint = "chrome".into();
        }
        let mut xhttp_mode = self.settings.xhttp_mode.trim().to_ascii_lowercase();
        if !["auto", "packet-up", "stream-up", "stream-one"].contains(&xhttp_mode.as_str()) {
            warnings.push(format!(
                "[settings] xhttp_mode `{xhttp_mode}` is not valid (auto, packet-up, stream-up, stream-one), using `auto`"
            ));
            xhttp_mode = "auto".into();
        }

        Rules {
            proxy,
            direct,
            block,
            default_proxy: self.settings.default == Route::Proxy,
            ipv6: self.settings.ipv6,
            sniff_override: self.settings.sniff_override,
            fingerprint,
            xhttp_mode,
            warnings,
        }
    }

    fn list_mut(&mut self, section: &str) -> StdResult<&mut Vec<String>, String> {
        check_section(section)?;
        Ok(match section {
            "proxy" => &mut self.routing.proxy,
            "direct" => &mut self.routing.direct,
            _ => &mut self.routing.block,
        })
    }

    /// Adds entries to `[routing].<section>`. Returns the added and the skipped entries.
    pub fn add_entries(
        &mut self,
        section: &str,
        entries: &[String],
    ) -> StdResult<(Vec<String>, Vec<String>), String> {
        let list = self.list_mut(section)?;
        let mut have = classify_all(list);
        let mut added = Vec::new();
        let mut skipped = Vec::new();

        for raw in entries {
            let Some(entry) = classify(raw) else {
                skipped.push(format!("{raw} (not understood)"));
                continue;
            };
            if have.contains(&entry) {
                skipped.push(format!("{} (already there)", entry.text()));
                continue;
            }
            let written = file_text(raw, &entry);
            list.push(written.clone());
            added.push(written);
            have.push(entry);
        }
        Ok((added, skipped))
    }

    /// Removes entries from one section, or from all of them. Returns what was removed.
    pub fn remove_entries(
        &mut self,
        section: Option<&str>,
        entries: &[String],
    ) -> StdResult<Vec<String>, String> {
        if let Some(s) = section {
            check_section(s)?;
        }
        let targets = classify_all(entries);
        let mut removed = Vec::new();

        for name in SECTIONS {
            if section.is_some_and(|s| s != name) {
                continue;
            }
            self.list_mut(name)?.retain(|raw| match classify(raw) {
                Some(e) if targets.contains(&e) => {
                    removed.push(format!("{} [{name}]", e.text()));
                    false
                }
                _ => true,
            });
        }
        Ok(removed)
    }

    /// Sets `[settings].default` to `proxy` or `direct`.
    pub fn set_default(&mut self, value: &str) -> StdResult<(), String> {
        self.settings.default = match value.trim().to_ascii_lowercase().as_str() {
            "proxy" => Route::Proxy,
            "direct" => Route::Direct,
            _ => return Err("`value` must be `proxy` or `direct`.".into()),
        };
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Server {
        Server {
            host: "203.0.113.7".into(),
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            public_key: "PUBKEY".into(),
            short_id: "abcd1234abcd1234".into(),
            sni: "www.microsoft.com".into(),
            transport: Transport::Xhttp,
            path: "/a1b2c3d4e5f6".into(),
            ssh_target: Some("root@203.0.113.7".into()),
            ssh_file: None,
        }
    }

    fn parse(text: &str) -> Proxy {
        toml::from_str(text).unwrap()
    }

    #[test]
    fn empty_file_gives_defaults() {
        let p = parse("");
        assert!(p.server.is_none());
        assert_eq!(p.settings, Settings::default());
        let r = p.rules();
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert!(!r.default_proxy);
        assert_eq!(r.fingerprint, "chrome");
        assert_eq!(r.xhttp_mode, "auto");
        assert_eq!(r.proxy.len(), 0);
    }

    #[test]
    fn serialized_file_roundtrips() {
        let mut p = Proxy::default();
        p.server = Some(server());
        p.add_entries("proxy", &split_entries("youtube.com process:telegram-desktop"))
            .unwrap();
        p.set_default("proxy").unwrap();

        let text = toml::to_string_pretty(&p).unwrap();
        assert!(text.contains("[server]") && text.contains("transport = \"xhttp\""), "{text}");
        assert!(text.contains("ssh = \"root@203.0.113.7\""), "{text}");
        assert!(!text.contains("ssh_key"), "{text}");
        let back = parse(&text);
        assert_eq!(back.server, p.server);
        assert_eq!(back.routing, p.routing);
        assert_eq!(back.settings.default, Route::Proxy);
    }

    #[test]
    fn old_tcp_profile_keeps_working() {
        // a [server] written before XHTTP existed has no `transport`: it is raw TCP
        let p = parse(
            "[server]\nhost = \"1.2.3.4\"\nport = 443\nuuid = \"u\"\npublic_key = \"k\"\n\
             short_id = \"s\"\nsni = \"www.microsoft.com\"\n",
        );
        let s = p.server.unwrap();
        assert_eq!(s.transport, Transport::Tcp);
        assert!(s.path.is_empty());
        assert!(s.share_link("chrome", "auto").contains("flow=xtls-rprx-vision&type=tcp"));
    }

    #[test]
    fn hand_edited_file_is_understood() {
        let p = parse(
            "[settings]\ndefault = \"proxy\"\nipv6 = true\nxhttp_mode = \"packet-up\"\n\
             [routing]\nproxy = [\"youtube.com\", \"geosite:openai\"]\ndirect = [\"10.0.0.0/8\"]\n",
        );
        let r = p.rules();
        assert!(r.default_proxy && r.ipv6);
        assert_eq!(r.xhttp_mode, "packet-up");
        assert_eq!(r.proxy.domains, ["domain:youtube.com", "geosite:openai"]);
        assert_eq!(r.direct.ips, ["10.0.0.0/8"]);
    }

    #[test]
    fn broken_toml_reports_a_line() {
        let err = toml::from_str::<Proxy>("[routing\nproxy = ").unwrap_err().to_string();
        assert!(err.contains("line 1") || err.contains("1:"), "{err}");
        assert!(toml::from_str::<Proxy>("[settings]\ndefault = \"maybe\"\n").is_err());
        // an incomplete [server] is an error, not a silently ignored section
        assert!(toml::from_str::<Proxy>("[server]\nhost = \"1.2.3.4\"\n").is_err());
    }

    #[test]
    fn classify_entries() {
        assert_eq!(classify("YouTube.com"), Some(Entry::Domain("domain:youtube.com".into())));
        assert_eq!(classify("*.youtube.com"), Some(Entry::Domain("domain:youtube.com".into())));
        assert_eq!(classify("geosite:openai"), Some(Entry::Domain("geosite:openai".into())));
        assert_eq!(classify("91.108.4.0/22"), Some(Entry::Ip("91.108.4.0/22".into())));
        assert_eq!(classify("geoip:telegram"), Some(Entry::Ip("geoip:telegram".into())));
        assert_eq!(classify("process:firefox"), Some(Entry::Process("firefox".into())));
        assert_eq!(classify("nonsense"), None);
        assert_eq!(classify("process:"), None);
    }

    #[test]
    fn add_and_remove() {
        let mut p = Proxy::default();
        let (added, skipped) = p
            .add_entries(
                "proxy",
                &split_entries("google.com, process:telegram-desktop 1.2.3.4 google.com bad!"),
            )
            .unwrap();
        assert_eq!(added, ["google.com", "process:telegram-desktop", "1.2.3.4"]);
        assert_eq!(skipped.len(), 2, "{skipped:?}");
        assert!(p.rules().warnings.is_empty());

        // the equivalent spelling is recognised as a duplicate
        let (added, skipped) = p.add_entries("proxy", &["domain:google.com".into()]).unwrap();
        assert!(added.is_empty() && skipped.len() == 1);

        let removed = p
            .remove_entries(None, &["google.com".into(), "1.2.3.4".into()])
            .unwrap();
        assert_eq!(removed.len(), 2);
        assert_eq!(p.routing.proxy, ["process:telegram-desktop"]);

        assert!(p.add_entries("vpn", &["a.com".into()]).is_err());
        assert!(p.set_default("maybe").is_err());
    }

    #[test]
    fn written_form_is_human_friendly() {
        let mut p = Proxy::default();
        let (added, _) = p
            .add_entries(
                "proxy",
                &split_entries("YouTube.com *.Example.org full:api.x.com geosite:openai"),
            )
            .unwrap();
        assert_eq!(added, ["youtube.com", "example.org", "full:api.x.com", "geosite:openai"]);
        assert_eq!(p.rules().proxy.domains.len(), 4);
    }

    #[test]
    fn warnings_for_mistakes() {
        let mut p = Proxy::default();
        p.routing.proxy = vec!["???".into(), "ok.com".into()];
        p.settings.xhttp_mode = "fast".into();
        p.settings.fingerprint = " ".into();
        let w = p.rules().warnings;
        assert!(w.iter().any(|m| m.contains("cannot understand `???`")), "{w:?}");
        assert!(w.iter().any(|m| m.contains("xhttp_mode")), "{w:?}");
        assert!(w.iter().any(|m| m.contains("fingerprint")), "{w:?}");
    }

    #[test]
    fn share_links() {
        let l = server().share_link("chrome", "auto");
        assert!(l.starts_with("vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?"), "{l}");
        assert!(l.contains("type=xhttp&path=%2Fa1b2c3d4e5f6&mode=auto"), "{l}");
        assert!(l.contains("pbk=PUBKEY") && l.contains("fp=chrome") && l.ends_with("#osy-203.0.113.7"), "{l}");
        assert!(!l.contains("flow="), "XHTTP must not use the Vision flow: {l}");

        let mut tcp = server();
        tcp.transport = Transport::Tcp;
        assert!(tcp.share_link("chrome", "auto").contains("flow=xtls-rprx-vision&type=tcp"));
    }
}
