//! Portable Xray configuration file (`xray.toml`): the server profile, client settings and the
//! routing lists in one human-friendly TOML file.
//!
//! Everything here is pure text/data logic (no I/O), so it is unit-tested on its own. Edits go
//! through `toml_edit`, which keeps the user's comments and formatting intact.

use std::net::IpAddr;

use toml_edit::{Array, DocumentMut, Item, Table, Value, value};

pub const SECTIONS: [&str; 3] = ["proxy", "direct", "block"];

/// The file created on first use (and the reference for the syntax).
pub const TEMPLATE: &str = r##"# Osy Xray configuration (VLESS + REALITY + XTLS-Vision).
#
# This file is PORTABLE: copy it to another machine and run `install` there. The client is set up
# from the [server] section and the same routing lists. Edit it freely, then ask for `refresh`:
# the client config is rebuilt from this file and only the local client is restarted.
#
# [server] is written by `install`; you normally never touch it.

[settings]
# What happens to traffic that matches no rule: "direct" = bypass the VPS, "proxy" = use the VPS.
default = "direct"
# Route IPv6 through the tunnel too. Leave off if your ISP has no IPv6, otherwise IPv6 bypasses the VPS.
ipv6 = false
# Resolve proxied domains on the VPS (immune to local DNS poisoning) at the cost of rewriting
# connection targets for ALL traffic. Try it if blocked sites resolve to wrong IPs.
sniff_override = false
# TLS fingerprint to imitate: chrome, firefox, safari, ios, android, edge, random ...
fingerprint = "chrome"

# Routing lists. Checked in this order: block, direct, proxy; everything else follows `default`.
#
# Entry syntax:
#   "youtube.com"               domain and all its subdomains
#   "full:api.example.com"      exactly this host
#   "keyword:telegram"          any host containing the word
#   "regexp:\\.ru$"             regular expression
#   "geosite:openai"            category from geosite.dat (skipped if the file is missing)
#   "91.108.4.0/22"             IP or CIDR
#   "geoip:telegram"            category from geoip.dat (skipped if the file is missing)
#   "process:telegram-desktop"  every connection of that process (name as in `ps -e -o comm`)
#   "process:/opt/app/bin/app"  ...or its absolute path (a folder ending with / matches all inside)
[routing]
# goes THROUGH the VPS
proxy = [
    # "youtube.com",
    # "process:telegram-desktop",
]
# always bypasses the VPS
direct = []
# dropped
block = []
"##;

// ---------------------------------------------------------------------------
// Data
// ---------------------------------------------------------------------------

/// What a client needs to connect to the server (+ optional SSH details to manage it).
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub host: String,
    pub port: u16,
    pub uuid: String,
    pub public_key: String,
    pub short_id: String,
    pub sni: String,
    /// How the VPS is reached over SSH (e.g. `root@1.2.3.4`); needed only to manage the server.
    pub ssh_target: Option<String>,
    /// SSH key used for it (None = default key).
    pub ssh_file: Option<String>,
}

impl Profile {
    /// `vless://` share link for phones and other clients.
    pub fn share_link(&self, fingerprint: &str) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!(
            "vless://{uuid}@{host}:{port}?encryption=none&flow=xtls-rprx-vision&security=reality\
             &sni={sni}&fp={fp}&pbk={pbk}&sid={sid}&spx=%2F&type=tcp#osy-{raw_host}",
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

/// Understands one routing entry (see `TEMPLATE` for the syntax).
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

#[derive(Debug, Clone)]
pub struct Rules {
    pub proxy: Bucket,
    pub direct: Bucket,
    pub block: Bucket,
    pub default_proxy: bool,
    pub ipv6: bool,
    pub sniff_override: bool,
    pub fingerprint: String,
    pub warnings: Vec<String>,
}

impl Default for Rules {
    fn default() -> Self {
        Rules {
            proxy: Bucket::default(),
            direct: Bucket::default(),
            block: Bucket::default(),
            default_proxy: false,
            ipv6: false,
            sniff_override: false,
            fingerprint: "chrome".to_string(),
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// `None` until `install` (or a copied file) provides a complete `[server]` section.
    pub server: Option<Profile>,
    pub rules: Rules,
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

fn parse_doc(text: &str) -> Result<DocumentMut, String> {
    text.parse::<DocumentMut>()
        .map_err(|e| format!("xray.toml is not valid TOML: {e}"))
}

fn str_key(table: &Table, key: &str) -> Option<String> {
    table
        .get(key)
        .and_then(Item::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_server(doc: &DocumentMut, warnings: &mut Vec<String>) -> Option<Profile> {
    let t = doc.get("server")?.as_table()?;

    let missing: Vec<&str> = ["host", "uuid", "public_key", "short_id", "sni"]
        .into_iter()
        .filter(|k| str_key(t, k).is_none())
        .chain(
            t.get("port")
                .and_then(Item::as_integer)
                .is_none()
                .then_some("port"),
        )
        .collect();
    if !missing.is_empty() {
        warnings.push(format!(
            "[server] is incomplete (missing: {}), run `install` to fill it in",
            missing.join(", ")
        ));
        return None;
    }

    let port = t.get("port").and_then(Item::as_integer)?;
    let Ok(port) = u16::try_from(port) else {
        warnings.push(format!("[server] port {port} is out of range"));
        return None;
    };

    Some(Profile {
        host: str_key(t, "host")?,
        port,
        uuid: str_key(t, "uuid")?,
        public_key: str_key(t, "public_key")?,
        short_id: str_key(t, "short_id")?,
        sni: str_key(t, "sni")?,
        ssh_target: str_key(t, "ssh"),
        ssh_file: str_key(t, "ssh_key"),
    })
}

fn parse_settings(doc: &DocumentMut, rules: &mut Rules) {
    let Some(t) = doc.get("settings").and_then(Item::as_table) else {
        return;
    };
    for (key, item) in t.iter() {
        match key {
            "default" => match item.as_str().map(str::to_ascii_lowercase).as_deref() {
                Some("proxy") => rules.default_proxy = true,
                Some("direct") => rules.default_proxy = false,
                _ => rules
                    .warnings
                    .push("[settings] default must be \"proxy\" or \"direct\"".into()),
            },
            "ipv6" | "sniff_override" => match item.as_bool() {
                Some(b) if key == "ipv6" => rules.ipv6 = b,
                Some(b) => rules.sniff_override = b,
                None => rules
                    .warnings
                    .push(format!("[settings] {key} must be true or false")),
            },
            "fingerprint" => match item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(f) => rules.fingerprint = f.to_string(),
                None => rules
                    .warnings
                    .push("[settings] fingerprint must be a non-empty string".into()),
            },
            other => rules
                .warnings
                .push(format!("[settings] unknown key `{other}`")),
        }
    }
}

fn parse_routing(doc: &DocumentMut, rules: &mut Rules) {
    let Some(t) = doc.get("routing").and_then(Item::as_table) else {
        return;
    };
    for (key, item) in t.iter() {
        let bucket = match key {
            "proxy" => &mut rules.proxy,
            "direct" => &mut rules.direct,
            "block" => &mut rules.block,
            other => {
                rules.warnings.push(format!(
                    "[routing] unknown key `{other}` (use proxy, direct or block)"
                ));
                continue;
            }
        };
        let Some(arr) = item.as_array() else {
            rules
                .warnings
                .push(format!("[routing] {key} must be a list of strings"));
            continue;
        };
        for v in arr.iter() {
            let Some(raw) = v.as_str() else {
                rules
                    .warnings
                    .push(format!("[routing] {key}: entries must be strings"));
                continue;
            };
            match classify(raw) {
                Some(entry) => bucket.push(entry),
                None => rules
                    .warnings
                    .push(format!("[routing] {key}: cannot understand `{raw}`")),
            }
        }
    }
}

/// Parses the whole file. Errors only on invalid TOML; semantic problems become `rules.warnings`.
pub fn parse(text: &str) -> Result<Config, String> {
    let doc = parse_doc(text)?;
    let mut rules = Rules::default();
    let server = parse_server(&doc, &mut rules.warnings);
    parse_settings(&doc, &mut rules);
    parse_routing(&doc, &mut rules);
    Ok(Config { server, rules })
}

// ---------------------------------------------------------------------------
// Editing (comments and formatting are preserved)
// ---------------------------------------------------------------------------

/// Splits user input such as `youtube.com, process:foo  1.2.3.4` into entries.
pub fn split_entries(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn check_section(section: &str) -> Result<(), String> {
    if SECTIONS.contains(&section) {
        Ok(())
    } else {
        Err(format!(
            "Unknown section `{section}`: use proxy, direct or block."
        ))
    }
}

fn table_mut<'a>(doc: &'a mut DocumentMut, name: &str) -> Result<&'a mut Table, String> {
    doc.entry(name)
        .or_insert(Item::Table(Table::new()))
        .as_table_mut()
        .ok_or_else(|| format!("[{name}] must be a table"))
}

fn existing_entries(arr: &Array) -> Vec<Entry> {
    arr.iter()
        .filter_map(Value::as_str)
        .filter_map(classify)
        .collect()
}

/// Appends a string, one per line when the list is already written that way (or is empty).
fn push_entry(arr: &mut Array, text: &str) {
    let multiline = arr.is_empty()
        || arr.iter().any(|v| {
            v.decor()
                .prefix()
                .and_then(|p| p.as_str())
                .is_some_and(|p| p.contains('\n'))
        });
    if multiline {
        arr.push_formatted(Value::from(text).decorated("\n    ", ""));
        arr.set_trailing_comma(true);
        if !arr.trailing().as_str().is_some_and(|t| t.contains('\n')) {
            arr.set_trailing("\n");
        }
    } else {
        arr.push(text);
    }
}

/// Adds entries to `[routing].<section>`. Returns the new text, the added and the skipped entries.
pub fn add_entries(
    text: &str,
    section: &str,
    entries: &[String],
) -> Result<(String, Vec<String>, Vec<String>), String> {
    check_section(section)?;
    let mut doc = parse_doc(text)?;
    let routing = table_mut(&mut doc, "routing")?;
    let arr = routing
        .entry(section)
        .or_insert(Item::Value(Value::Array(Array::new())))
        .as_array_mut()
        .ok_or_else(|| format!("[routing] {section} must be a list of strings"))?;

    let mut have = existing_entries(arr);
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
        push_entry(arr, &written);
        added.push(written);
        have.push(entry);
    }

    Ok((doc.to_string(), added, skipped))
}

/// Removes entries from one section, or from all of them. Returns the new text and what was removed.
pub fn remove_entries(
    text: &str,
    section: Option<&str>,
    entries: &[String],
) -> Result<(String, Vec<String>), String> {
    if let Some(s) = section {
        check_section(s)?;
    }
    let targets: Vec<Entry> = entries.iter().filter_map(|e| classify(e)).collect();
    let mut doc = parse_doc(text)?;
    let mut removed = Vec::new();

    if let Some(routing) = doc.get_mut("routing").and_then(Item::as_table_mut) {
        for name in SECTIONS {
            if section.is_some_and(|s| s != name) {
                continue;
            }
            let Some(arr) = routing.get_mut(name).and_then(Item::as_array_mut) else {
                continue;
            };
            arr.retain(|v| match v.as_str().and_then(classify) {
                Some(e) if targets.contains(&e) => {
                    removed.push(format!("{} [{name}]", e.text()));
                    false
                }
                _ => true,
            });
        }
    }

    Ok((doc.to_string(), removed))
}

/// Sets `[settings].default` to `proxy` or `direct`.
pub fn set_default(text: &str, new_default: &str) -> Result<String, String> {
    let v = new_default.trim().to_ascii_lowercase();
    if v != "proxy" && v != "direct" {
        return Err("`value` must be `proxy` or `direct`.".into());
    }
    let mut doc = parse_doc(text)?;
    let settings = table_mut(&mut doc, "settings")?;
    match settings.get_mut("default").and_then(Item::as_value_mut) {
        // keep the comment that trails the old value
        Some(old) => {
            let decor = old.decor().clone();
            *old = Value::from(v);
            *old.decor_mut() = decor;
        }
        None => {
            settings.insert("default", value(v));
        }
    }
    Ok(doc.to_string())
}

fn render_server(p: &Profile) -> String {
    let q = |s: &str| Value::from(s).to_string();
    let mut out = String::from(
        "[server]\n# Written by `install`. Copy this file to another machine to join the same server.\n",
    );
    out.push_str(&format!("host = {}\n", q(&p.host)));
    out.push_str(&format!("port = {}\n", p.port));
    out.push_str(&format!("uuid = {}\n", q(&p.uuid)));
    out.push_str(&format!("public_key = {}\n", q(&p.public_key)));
    out.push_str(&format!("short_id = {}\n", q(&p.short_id)));
    out.push_str(&format!("sni = {}\n", q(&p.sni)));
    if p.ssh_target.is_some() || p.ssh_file.is_some() {
        out.push_str("# Needed only to manage the server (status, restart, rotate) over SSH:\n");
    }
    if let Some(s) = &p.ssh_target {
        out.push_str(&format!("ssh = {}\n", q(s)));
    }
    if let Some(s) = &p.ssh_file {
        out.push_str(&format!("ssh_key = {}\n", q(s)));
    }
    out.push('\n');
    out
}

/// Writes the `[server]` section (creating it before the first other section if missing).
pub fn set_server(text: &str, p: &Profile) -> Result<String, String> {
    let mut doc = parse_doc(text)?;

    if doc.get("server").is_some_and(Item::is_table) {
        let t = table_mut(&mut doc, "server")?;
        t.insert("host", value(&p.host));
        t.insert("port", value(i64::from(p.port)));
        t.insert("uuid", value(&p.uuid));
        t.insert("public_key", value(&p.public_key));
        t.insert("short_id", value(&p.short_id));
        t.insert("sni", value(&p.sni));
        for (key, v) in [("ssh", &p.ssh_target), ("ssh_key", &p.ssh_file)] {
            match v {
                Some(s) => {
                    t.insert(key, value(s));
                }
                None => {
                    t.remove(key);
                }
            }
        }
        return Ok(doc.to_string());
    }

    // no [server] yet: insert the rendered section before the first table header
    let section = render_server(p);
    let mut offset = 0;
    let mut at = text.len();
    for line in text.split_inclusive('\n') {
        if line.trim_start().starts_with('[') {
            at = offset;
            break;
        }
        offset += line.len();
    }
    let mut out = String::with_capacity(text.len() + section.len() + 1);
    out.push_str(&text[..at]);
    if at == text.len() && !text.is_empty() && !text.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&section);
    out.push_str(&text[at..]);
    parse_doc(&out)?; // never write something we cannot read back
    Ok(out)
}

/// Removes the `[server]` section (after the server was uninstalled).
pub fn clear_server(text: &str) -> Result<String, String> {
    let mut doc = parse_doc(text)?;
    doc.remove("server");
    Ok(doc.to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> Profile {
        Profile {
            host: "203.0.113.7".into(),
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            public_key: "PUBKEY".into(),
            short_id: "abcd1234abcd1234".into(),
            sni: "www.microsoft.com".into(),
            ssh_target: Some("root@203.0.113.7".into()),
            ssh_file: None,
        }
    }

    #[test]
    fn template_parses_cleanly() {
        let cfg = parse(TEMPLATE).unwrap();
        assert!(cfg.server.is_none());
        assert!(cfg.rules.warnings.is_empty(), "{:?}", cfg.rules.warnings);
        assert!(!cfg.rules.default_proxy);
        assert_eq!(cfg.rules.fingerprint, "chrome");
        assert_eq!(cfg.rules.proxy.len(), 0);
    }

    #[test]
    fn classify_entries() {
        assert_eq!(
            classify("YouTube.com"),
            Some(Entry::Domain("domain:youtube.com".into()))
        );
        assert_eq!(
            classify("*.youtube.com"),
            Some(Entry::Domain("domain:youtube.com".into()))
        );
        assert_eq!(
            classify("geosite:openai"),
            Some(Entry::Domain("geosite:openai".into()))
        );
        assert_eq!(
            classify("91.108.4.0/22"),
            Some(Entry::Ip("91.108.4.0/22".into()))
        );
        assert_eq!(
            classify("geoip:telegram"),
            Some(Entry::Ip("geoip:telegram".into()))
        );
        assert_eq!(
            classify("process:firefox"),
            Some(Entry::Process("firefox".into()))
        );
        assert_eq!(classify("nonsense"), None);
        assert_eq!(classify("process:"), None);
    }

    #[test]
    fn add_and_remove_keep_comments() {
        let text = TEMPLATE.to_string();
        let (t1, added, skipped) = add_entries(
            &text,
            "proxy",
            &split_entries("google.com, process:telegram-desktop 1.2.3.4 google.com bad!"),
        )
        .unwrap();
        assert_eq!(added, ["google.com", "process:telegram-desktop", "1.2.3.4"]);
        assert_eq!(skipped.len(), 2, "{skipped:?}");
        // comments survive
        assert!(t1.contains("# Osy Xray configuration"));
        assert!(t1.contains("# \"youtube.com\","));
        let cfg = parse(&t1).unwrap();
        assert_eq!(cfg.rules.proxy.domains, ["domain:google.com"]);
        assert_eq!(cfg.rules.proxy.processes, ["telegram-desktop"]);
        assert_eq!(cfg.rules.proxy.ips, ["1.2.3.4"]);
        assert!(cfg.rules.warnings.is_empty());

        // the equivalent spelling is recognised as a duplicate
        let (_, added2, skipped2) =
            add_entries(&t1, "proxy", &["domain:google.com".into()]).unwrap();
        assert!(added2.is_empty() && skipped2.len() == 1);

        let (t2, removed) =
            remove_entries(&t1, None, &["google.com".into(), "1.2.3.4".into()]).unwrap();
        assert_eq!(removed.len(), 2);
        let cfg2 = parse(&t2).unwrap();
        assert!(cfg2.rules.proxy.domains.is_empty() && cfg2.rules.proxy.ips.is_empty());
        assert_eq!(cfg2.rules.proxy.processes, ["telegram-desktop"]);
        assert!(t2.contains("# Osy Xray configuration"));
    }

    #[test]
    fn add_to_inline_and_empty_lists() {
        let text = "[routing]\nproxy = [\"a.com\", \"b.com\"]\ndirect = []\n";
        let (t, _, _) = add_entries(text, "proxy", &["c.com".into()]).unwrap();
        assert!(
            t.contains("proxy = [\"a.com\", \"b.com\", \"c.com\"]"),
            "{t}"
        );
        let (t, _, _) = add_entries(&t, "direct", &["ru.example.com".into()]).unwrap();
        assert_eq!(
            parse(&t).unwrap().rules.direct.domains,
            ["domain:ru.example.com"]
        );
        // missing [routing] and a missing list are created
        let (t, _, _) = add_entries("", "block", &["ads.example.com".into()]).unwrap();
        assert_eq!(
            parse(&t).unwrap().rules.block.domains,
            ["domain:ads.example.com"]
        );
    }

    #[test]
    fn written_form_is_human_friendly() {
        let (t, added, _) = add_entries(
            "",
            "proxy",
            &split_entries("YouTube.com *.Example.org full:api.x.com geosite:openai"),
        )
        .unwrap();
        assert_eq!(
            added,
            [
                "youtube.com",
                "example.org",
                "full:api.x.com",
                "geosite:openai"
            ]
        );
        assert!(t.contains("\"youtube.com\""));
        assert_eq!(parse(&t).unwrap().rules.proxy.domains.len(), 4);
    }

    #[test]
    fn unknown_section_and_bad_toml() {
        assert!(add_entries(TEMPLATE, "vpn", &["a.com".into()]).is_err());
        assert!(
            parse("[routing\nproxy = ")
                .unwrap_err()
                .contains("not valid TOML")
        );
        assert!(set_default(TEMPLATE, "maybe").is_err());
    }

    #[test]
    fn default_setting_roundtrip() {
        let t = set_default(TEMPLATE, "proxy").unwrap();
        assert!(parse(&t).unwrap().rules.default_proxy);
        assert!(t.contains("# What happens to traffic that matches no rule"));
        let t = set_default(&t, "direct").unwrap();
        assert!(!parse(&t).unwrap().rules.default_proxy);
    }

    #[test]
    fn warnings_for_mistakes() {
        let text = "[settings]\ndefault = \"maybe\"\nspeed = 1\n[routing]\nproxy = [\"???\", 5]\nfoo = []\n";
        let w = parse(text).unwrap().rules.warnings;
        assert!(w.iter().any(|m| m.contains("default must be")));
        assert!(w.iter().any(|m| m.contains("unknown key `speed`")));
        assert!(w.iter().any(|m| m.contains("cannot understand `???`")));
        assert!(w.iter().any(|m| m.contains("must be strings")));
        assert!(w.iter().any(|m| m.contains("unknown key `foo`")));
    }

    #[test]
    fn server_section_lifecycle() {
        let p = profile();
        let t = set_server(TEMPLATE, &p).unwrap();
        // inserted before [settings], header comment untouched
        assert!(t.find("[server]").unwrap() < t.find("[settings]").unwrap());
        assert!(t.starts_with("# Osy Xray configuration"));
        let cfg = parse(&t).unwrap();
        assert_eq!(cfg.server.as_ref(), Some(&p));
        assert!(cfg.rules.warnings.is_empty());

        // update in place (new keys, ssh removed), the routing stays
        let (t, _, _) = add_entries(&t, "proxy", &["youtube.com".into()]).unwrap();
        let mut p2 = p.clone();
        p2.uuid = "new-uuid".into();
        p2.ssh_target = None;
        let t = set_server(&t, &p2).unwrap();
        let cfg = parse(&t).unwrap();
        assert_eq!(cfg.server.as_ref(), Some(&p2));
        assert_eq!(cfg.rules.proxy.domains, ["domain:youtube.com"]);
        assert_eq!(t.lines().filter(|l| l.trim() == "[server]").count(), 1);

        // works on an empty file too, and clearing removes only [server]
        let fresh = set_server("", &p).unwrap();
        assert_eq!(parse(&fresh).unwrap().server.as_ref(), Some(&p));
        let t = clear_server(&t).unwrap();
        let cfg = parse(&t).unwrap();
        assert!(cfg.server.is_none());
        assert_eq!(cfg.rules.proxy.domains, ["domain:youtube.com"]);
    }

    #[test]
    fn incomplete_server_is_ignored_with_warning() {
        let cfg = parse("[server]\nhost = \"1.2.3.4\"\nport = 443\n").unwrap();
        assert!(cfg.server.is_none());
        assert!(cfg.rules.warnings.iter().any(|w| w.contains("incomplete")));
    }

    #[test]
    fn share_link_shape() {
        let l = profile().share_link("chrome");
        assert!(l.starts_with("vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?"));
        assert!(
            l.contains("pbk=PUBKEY") && l.contains("fp=chrome") && l.ends_with("#osy-203.0.113.7")
        );
    }
}
