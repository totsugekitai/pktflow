use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt, fs,
    ops::Range,
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;

use crate::{
    backend::{DEFAULT_MTU, MAX_FRAME_LEN},
    proto::{
        arp::ArpOp,
        stream::{L3Spec, Rate, StreamSpec},
        vlan::VlanId,
    },
};

#[derive(Debug)]
pub struct Config {
    pub eal_args: Vec<String>,
    pub port_configs: Vec<PortConfig>,
    pub lcores: Vec<u32>,
    pub tx_streams: Vec<StreamSpec>,
    /// Received frames are captured into this pcapng file when set.
    pub capture_file: Option<String>,
    pub daemon: DaemonConfig,
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Address the REST API listens on in daemon mode.
    pub listen: String,
    /// Directory where daemon-mode captures are spooled.
    pub pcap_dir: PathBuf,
    /// Host names, besides IP addresses and `localhost`, that REST API
    /// requests may be addressed to.
    pub allowed_hosts: Vec<HostName>,
}

const DEFAULT_LISTEN: &str = "127.0.0.1:7878";

/// PCI address of a port, `DDDD:BB:DD.F`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PciAddr(String);

impl FromStr for PciAddr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        ensure!(
            is_full_pci_addr(s),
            "invalid PCI address {s:?} (expected DDDD:BB:DD.F)"
        );
        // DPDK device names are lowercase and compared as strings.
        Ok(Self(s.to_ascii_lowercase()))
    }
}

fn is_full_pci_addr(s: &str) -> bool {
    let hex = |field: &str, len: usize| {
        (field.len() == len && field.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u16::from_str_radix(field, 16).ok())
            .flatten()
    };
    let Some((domain, rest)) = s.split_once(':') else {
        return false;
    };
    let Some((bus, rest)) = rest.split_once(':') else {
        return false;
    };
    let Some((device, function)) = rest.split_once('.') else {
        return false;
    };
    hex(domain, 4).is_some()
        && hex(bus, 2).is_some()
        && hex(device, 2).is_some_and(|d| d <= 0x1f)
        && hex(function, 1).is_some_and(|f| f <= 7)
}

impl PciAddr {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PciAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A host name that requests to the REST API may address the daemon by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostName(String);

impl FromStr for HostName {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let name = s.strip_suffix('.').unwrap_or(s);
        let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        ensure!(
            !name.is_empty() && name.bytes().all(allowed),
            "invalid host name {s:?} (expected a host name without scheme or port, \
             of ASCII letters, digits, '-', '_' and '.')"
        );
        Ok(Self(name.to_ascii_lowercase()))
    }
}

/// Finds the first PCI address used by two ports, returning the labels of
/// both (earlier one first) along with the address.
pub fn find_duplicate_pci<'a, L: Copy>(
    ports: impl IntoIterator<Item = (L, &'a PciAddr)>,
) -> Option<(L, L, &'a PciAddr)> {
    let mut seen = HashMap::new();
    ports
        .into_iter()
        .find_map(|(label, pci)| seen.insert(pci, label).map(|first| (first, label, pci)))
}

/// Settings of one port. Fields are private so that [`PortConfig::new`],
/// which validates them, is the only way to build one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortConfig {
    pci: PciAddr,
    nb_rxq: u16,
    nb_txq: u16,
    nb_rxd: u16,
    mtu: u16,
}

impl PortConfig {
    pub fn new(pci: &str, nb_rxq: u16, nb_txq: u16, nb_rxd: u16) -> Result<Self> {
        // The workers always use queue 0.
        ensure!(nb_rxq >= 1, "rxq must be at least 1");
        ensure!(nb_txq >= 1, "txq must be at least 1");
        ensure!(
            nb_rxd >= MIN_RX_DESC,
            "rxd {nb_rxd} is too small (must be at least {MIN_RX_DESC})"
        );
        Ok(Self {
            pci: pci.parse()?,
            nb_rxq,
            nb_txq,
            nb_rxd,
            mtu: DEFAULT_MTU,
        })
    }

    pub fn pci(&self) -> &PciAddr {
        &self.pci
    }

    pub fn nb_rxq(&self) -> u16 {
        self.nb_rxq
    }

    pub fn nb_txq(&self) -> u16 {
        self.nb_txq
    }

    /// Number of descriptors in each rx queue's ring.
    pub fn nb_rxd(&self) -> u16 {
        self.nb_rxd
    }

    /// The same port with another MTU than the default.
    pub fn with_mtu(self, mtu: u32) -> Result<Self> {
        Ok(Self {
            mtu: validate_mtu(mtu)?,
            ..self
        })
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }
}

/// Smallest and largest MTU of a port, the range of OTG's `Layer1.mtu`.
pub const MIN_MTU: u16 = 64;
pub const MAX_MTU: u16 = 14000;

pub fn validate_mtu(mtu: u32) -> Result<u16> {
    u16::try_from(mtu)
        .ok()
        .filter(|mtu| (MIN_MTU..=MAX_MTU).contains(mtu))
        .with_context(|| format!("mtu {mtu} is out of range (must be {MIN_MTU}..={MAX_MTU})"))
}

/// Smallest rx ring accepted. mlx5's vectorised rx replenishes nothing at 16
/// descriptors (and underflows below that), and i40e's own minimum is 64.
const MIN_RX_DESC: u16 = 64;

/// Descriptors per rx queue when the request or config omits `rxd`.
pub const DEFAULT_RX_DESC: u16 = 1024;

#[derive(Debug, Deserialize)]
struct Toml {
    dpdk: Dpdk,
    tx: Option<Tx>,
    capture: Option<Capture>,
    daemon: Option<DaemonToml>,
}

#[derive(Debug, Deserialize)]
struct DaemonToml {
    listen: Option<String>,
    pcap_dir: Option<String>,
    #[serde(default)]
    allowed_hosts: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Capture {
    file: String,
}

#[derive(Debug, Deserialize)]
struct Tx {
    streams: Vec<Stream>,
}

/// One transmit stream, as written by the user (in `[[tx.streams]]` or in
/// a daemon-mode REST request body, which shares the same field names).
/// Validated and resolved into a [`StreamSpec`] by [`Stream::to_spec`].
#[derive(Debug, Deserialize)]
pub struct Stream {
    protocol: String,
    src_mac: String,
    dst_mac: String,
    src_ip: String,
    dst_ip: String,
    vlan: Option<u16>,
    payload_len: Option<usize>,
    ttl: Option<u8>,
    hop_limit: Option<u8>,
    l4_protocol: Option<u8>,
    arp_op: Option<String>,
    count: Option<u64>,
    rate_pps: Option<u64>,
    rate_mbps: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct Dpdk {
    lcores: String,
    // memory_mb: u32,
    // Daemon mode adds ports via the API, so the section may be absent.
    #[serde(default)]
    ports: Vec<Port>,
}

#[derive(Debug, Deserialize)]
struct Port {
    pci: String,
    rxq: u16,
    txq: u16,
    #[serde(default = "default_rx_desc")]
    rxd: u16,
    // apps: Vec<String>,
}

fn default_rx_desc() -> u16 {
    DEFAULT_RX_DESC
}

impl Toml {
    fn new(tomlpath: &Path) -> Result<Self> {
        let toml = fs::read_to_string(tomlpath)
            .with_context(|| format!("failed to read config file {tomlpath:?}"))?;
        Self::from_text(&toml).with_context(|| format!("failed to parse config file {tomlpath:?}"))
    }

    /// Errors show nothing of `text`: whoever runs pktflow, possibly through
    /// sudo, need not be allowed to read the file they named as the config.
    /// `toml::de::Error` holds the whole text and its `Display` quotes the
    /// offending line, so it must not become the source of the error either.
    fn from_text(text: &str) -> Result<Self> {
        let de = toml::Deserializer::parse(text)
            // Messages about the syntax are made of fixed strings.
            .map_err(|e| parse_error(text, e.span(), e.message()))?;
        Self::deserialize(de)
            .map_err(|e| parse_error(text, e.span(), &cause_without_value(e.message())))
    }
}

fn parse_error(text: &str, span: Option<Range<usize>>, cause: &str) -> anyhow::Error {
    match span {
        Some(span) => {
            let (line, column) = line_and_column(text, span.start);
            anyhow!("line {line}, column {column}: {cause}")
        }
        None => anyhow!("{cause}"),
    }
}

/// Position of a byte offset, both counted from 1 and the column in characters.
fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let before = text.get(..offset).unwrap_or(text);
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    (
        before.matches('\n').count() + 1,
        before[line_start..].chars().count() + 1,
    )
}

/// Reduces a message from serde to the parts that come from our own types.
/// Those about a wrong value have the form `invalid type: <value>, expected
/// <what>`. The value may itself contain `, expected `, but `<what>` does not.
fn cause_without_value(message: &str) -> Cow<'_, str> {
    if message.starts_with("missing field `") {
        return message.into();
    }
    match message.rsplit_once(", expected ") {
        Some((_, expected)) => format!("expected {expected}").into(),
        None => "value has the wrong type or is out of range".into(),
    }
}

const DEFAULT_PAYLOAD_LEN: usize = 64;
const DEFAULT_TTL: u8 = 64;
const DEFAULT_COUNT: u64 = 1;
const BITS_PER_MEGABIT: f64 = 1_000_000.0;
/// RFC 3692 experimentation protocol number, used when no L4 header follows.
const DEFAULT_L4_PROTOCOL: u8 = 253;

impl Stream {
    pub fn to_spec(&self) -> Result<StreamSpec> {
        let src_mac = self.src_mac.parse().context("invalid src_mac")?;
        let dst_mac = self.dst_mac.parse().context("invalid dst_mac")?;
        let vlan = self
            .vlan
            .map(VlanId::try_from)
            .transpose()
            .context("invalid vlan")?;
        let payload_len = self.payload_len.unwrap_or(DEFAULT_PAYLOAD_LEN);
        let count = self.count.unwrap_or(DEFAULT_COUNT);
        ensure!(count >= 1, "count must be at least 1");
        let rate = match (self.rate_pps, self.rate_mbps) {
            (Some(_), Some(_)) => bail!("rate_pps and rate_mbps are mutually exclusive"),
            (Some(pps), None) => {
                ensure!(pps >= 1, "rate_pps must be at least 1");
                Some(Rate::Pps(pps))
            }
            (None, Some(mbps)) => {
                let bps = mbps * BITS_PER_MEGABIT;
                // Rate::Bps holds whole bits, and a rate of 0 never sends.
                ensure!(
                    mbps.is_finite() && bps >= 1.0,
                    "rate_mbps must be a finite number of at least {} (1 bit per second), got {mbps}",
                    1.0 / BITS_PER_MEGABIT
                );
                Some(Rate::Bps(bps as u64))
            }
            (None, None) => None,
        };

        let l3 = match self.protocol.as_str() {
            "arp" => L3Spec::Arp {
                op: match self.arp_op.as_deref().unwrap_or("request") {
                    "request" => ArpOp::REQUEST,
                    "reply" => ArpOp::REPLY,
                    op => bail!("invalid arp_op {op:?} (expected \"request\" or \"reply\")"),
                },
                sender_ip: self.src_ip.parse().context("invalid src_ip")?,
                target_ip: self.dst_ip.parse().context("invalid dst_ip")?,
            },
            "ipv4" => L3Spec::Ipv4 {
                src: self.src_ip.parse().context("invalid src_ip")?,
                dst: self.dst_ip.parse().context("invalid dst_ip")?,
                ttl: self.ttl.unwrap_or(DEFAULT_TTL),
                protocol: self.l4_protocol.unwrap_or(DEFAULT_L4_PROTOCOL),
            },
            "ipv6" => L3Spec::Ipv6 {
                src: self.src_ip.parse().context("invalid src_ip")?,
                dst: self.dst_ip.parse().context("invalid dst_ip")?,
                hop_limit: self.hop_limit.unwrap_or(DEFAULT_TTL),
                next_header: self.l4_protocol.unwrap_or(DEFAULT_L4_PROTOCOL),
            },
            p => bail!("unknown protocol {p:?} (expected \"arp\", \"ipv4\" or \"ipv6\")"),
        };

        let spec = StreamSpec {
            src_mac,
            dst_mac,
            vlan,
            l3,
            payload_len,
            count,
            rate,
        };
        // Only payload_len can push a frame over the limit: ARP ignores it.
        ensure!(
            spec.frame_len() <= MAX_FRAME_LEN,
            "payload_len {payload_len} exceeds the maximum of {} for this stream \
             (frames are limited to {MAX_FRAME_LEN} bytes without FCS)",
            MAX_FRAME_LEN
                - StreamSpec {
                    payload_len: 0,
                    ..spec
                }
                .frame_len()
        );
        Ok(spec)
    }
}

impl Config {
    pub fn parse(tomlpath: impl AsRef<Path>) -> Result<Self> {
        Self::from_toml(Toml::new(tomlpath.as_ref())?)
    }

    fn from_toml(toml: Toml) -> Result<Self> {
        let lcores = Self::parse_lcores(&toml.dpdk.lcores)?;
        // EAL gets the parsed ids, not the user's string: its own list parser
        // accepts a different syntax (e.g. no blanks after a number).
        let ids: Vec<String> = lcores.iter().map(u32::to_string).collect();
        let eal_args = vec![
            String::from("pktflow"),
            format!("--lcores={}", ids.join(",")),
        ];

        let port_configs = toml
            .dpdk
            .ports
            .iter()
            .enumerate()
            .map(|(i, p)| {
                PortConfig::new(&p.pci, p.rxq, p.txq, p.rxd)
                    .with_context(|| format!("invalid [[dpdk.ports]] entry #{i}"))
            })
            .collect::<Result<Vec<_>>>()?;
        if let Some((i, j, pci)) =
            find_duplicate_pci(port_configs.iter().map(PortConfig::pci).enumerate())
        {
            bail!("duplicate PCI address {pci} in [[dpdk.ports]] entries #{i} and #{j}");
        }

        let tx_streams = toml
            .tx
            .map(|tx| tx.streams)
            .unwrap_or_default()
            .iter()
            .enumerate()
            .map(|(i, s)| {
                s.to_spec()
                    .with_context(|| format!("invalid [[tx.streams]] entry #{i}"))
            })
            .collect::<Result<Vec<_>>>()?;

        let daemon = {
            let d = toml.daemon;
            let allowed_hosts = d
                .iter()
                .flat_map(|d| &d.allowed_hosts)
                .enumerate()
                .map(|(i, name)| {
                    name.parse()
                        .with_context(|| format!("invalid [daemon] allowed_hosts entry #{i}"))
                })
                .collect::<Result<Vec<HostName>>>()?;
            DaemonConfig {
                listen: d
                    .as_ref()
                    .and_then(|d| d.listen.clone())
                    .unwrap_or_else(|| DEFAULT_LISTEN.to_string()),
                pcap_dir: d
                    .as_ref()
                    .and_then(|d| d.pcap_dir.clone())
                    .map(PathBuf::from)
                    .unwrap_or_else(std::env::temp_dir),
                allowed_hosts,
            }
        };

        Ok(Self {
            eal_args,
            port_configs,
            lcores,
            tx_streams,
            capture_file: toml.capture.map(|c| c.file),
            daemon,
        })
    }

    /// Parses comma-separated lcore ids and ascending ranges (`"1,3-5"`).
    fn parse_lcores(lcores: &str) -> Result<Vec<u32>> {
        // Spaces and tabs around numbers are allowed.
        let id = |s: &str| -> Result<u16> {
            let s = s.trim_matches([' ', '\t']);
            // `u16::from_str` alone would also accept a leading `+`.
            ensure!(
                !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()),
                "{s:?} is not an lcore id"
            );
            s.parse()
                .with_context(|| format!("lcore id {s} is too large"))
        };

        let mut v = Vec::new();
        let mut seen = HashSet::new();
        for item in lcores.split(',') {
            let (first, last) = item.split_once('-').unwrap_or((item, item));
            let (first, last) = id(first)
                .and_then(|first| Ok((first, id(last)?)))
                .with_context(|| format!("invalid lcores {lcores:?}"))?;
            ensure!(
                first <= last,
                "invalid lcores {lcores:?}: range {first}-{last} is not ascending"
            );
            for n in u32::from(first)..=u32::from(last) {
                ensure!(
                    seen.insert(n),
                    "invalid lcores {lcores:?}: lcore {n} is listed twice"
                );
                v.push(n);
            }
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsStr, net::Ipv4Addr, os::unix::ffi::OsStrExt};

    use crate::proto::ether::MacAddr;

    use super::*;

    fn parse_stream(toml_str: &str) -> Result<StreamSpec> {
        let toml: Toml = toml::from_str(toml_str).unwrap();
        toml.tx.unwrap().streams[0].to_spec()
    }

    const BASE: &str = r#"
[dpdk]
lcores = "1-2"
ports = []
"#;

    #[test]
    fn sample_config_parses() {
        let config = Config::parse("sample_oneshot.toml").unwrap();
        assert_eq!(config.tx_streams.len(), 3);
    }

    #[test]
    fn unreadable_config_file_is_reported_with_its_path() {
        let path = std::env::temp_dir().join(format!(
            "pktflow-test-{}-no-such-config.toml",
            std::process::id()
        ));
        let path = path.to_str().unwrap();

        let err = Config::parse(path).unwrap_err();

        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("failed to read config file {path:?}")),
            "{msg}"
        );
        assert!(msg.contains("No such file or directory"), "{msg}");
    }

    #[test]
    fn config_file_whose_path_is_not_utf8_is_read() {
        let mut name = format!("pktflow-test-{}-", std::process::id()).into_bytes();
        name.extend_from_slice(b"\xff.toml");
        let path = std::env::temp_dir().join(OsStr::from_bytes(&name));

        fs::write(&path, BASE).unwrap();
        let result = Config::parse(&path);
        fs::remove_file(&path).unwrap();
        assert_eq!(result.unwrap().lcores, [1, 2]);

        let msg = format!("{:#}", Config::parse(&path).unwrap_err());
        assert!(msg.contains("failed to read config file"), "{msg}");
        assert!(msg.contains(r"\xFF.toml"), "{msg}");
    }

    /// The error of [`Config::parse`] in several formats. `main` prints the
    /// `Debug` form; the others must be just as safe to show.
    fn parse_error_of(name: &str, content: &str) -> (PathBuf, String) {
        let path = std::env::temp_dir().join(format!(
            "pktflow-test-{}-{name}-config.toml",
            std::process::id()
        ));
        fs::write(&path, content).unwrap();
        let result = Config::parse(path.to_str().unwrap());
        fs::remove_file(&path).unwrap();
        let err = result.unwrap_err();
        (path, format!("{err:#}\n{err:?}\n{err:#?}"))
    }

    #[test]
    fn unparsable_config_file_is_reported_with_its_path_position_and_cause() {
        // toml gives no position for this one.
        let too_deep = format!("{}a = 1\n", "a.".repeat(100));
        for (content, cause) in [
            (too_deep.as_str(), "recursion limit"),
            ("x = [", "line 1, column 6: unclosed array, expected `]`"),
            ("[dpdk]\n", "line 1, column 1: missing field `lcores`"),
            (
                "[dpdk]\nlcores = 1\n",
                "line 2, column 10: expected a string",
            ),
            (
                "[dpdk]\nlcores = \"1\"\nports = [{ pci = \"é\", rxq = -1 }]\n",
                "line 3, column 29: expected u16",
            ),
            (
                // Too large for any integer type, which toml reports without
                // saying what it expected.
                "[dpdk]\nlcores = 999999999999999999999999999999999999999999\n",
                "line 2, column 10: value has the wrong type or is out of range",
            ),
        ] {
            let (path, msg) = parse_error_of("unparsable", content);
            assert!(
                msg.contains(&format!("failed to parse config file {path:?}: {cause}\n")),
                "{content:?}: {msg}"
            );
        }
    }

    #[test]
    fn parse_error_does_not_show_file_content() {
        for content in [
            // Syntax errors.
            "root:$6$SECRET:20000:0:99999:7:::\ndaemon:*:20000:::::\n",
            "SECRET\n",
            "x = SECRET\n",
            "x = \"SECRET\n",
            "x = \"\\SECRET\"\n",
            "[SECRET\n",
            "SECRET = 1\nSECRET = 2\n",
            "SECRET = 1\nSECRET.x = 2\n",
            "x = { SECRET = 1, SECRET.x = 2 }\n",
            // Valid TOML that is not a valid config.
            "SECRET = 1\n",
            "dpdk = \"SECRET\"\n",
            "dpdk = \"SECRET, expected SECRET\"\n",
            "dpdk = \"missing field `SECRET\"\n",
            "dpdk = [[\"SECRET\"]]\n",
            "[dpdk]\nlcores = \"1\"\nports = \"SECRET\"\n",
            "[dpdk]\nlcores = { SECRET = 1 }\n",
            "[dpdk]\nlcores = \"1\"\n[[dpdk.ports]]\npci = \"\"\nrxq = \"SECRET\"\n",
        ] {
            let (_, msg) = parse_error_of("secret", content);
            assert!(!msg.contains("SECRET"), "{content:?}: {msg}");
        }
        for number in ["7654321", "-7654321", "765.4321", "7654-03-21"] {
            let content =
                format!("[dpdk]\nlcores = \"1\"\n[[dpdk.ports]]\npci = \"\"\nrxq = {number}\n");
            let (_, msg) = parse_error_of("secret-number", &content);
            assert!(!msg.contains(number), "{content:?}: {msg}");
            assert!(msg.contains("line 5, column 7: expected u16"), "{msg}");
        }
    }

    #[test]
    fn missing_tx_section_yields_no_streams() {
        let toml: Toml = toml::from_str(BASE).unwrap();
        assert!(toml.tx.is_none());
    }

    #[test]
    fn parses_capture_section() {
        let toml: Toml = toml::from_str(&format!(
            r#"{BASE}
[capture]
file = "rx.pcapng"
"#
        ))
        .unwrap();
        assert_eq!(toml.capture.unwrap().file, "rx.pcapng");
    }

    #[test]
    fn missing_capture_section_yields_no_capture_file() {
        let toml: Toml = toml::from_str(BASE).unwrap();
        assert!(toml.capture.is_none());
    }

    #[test]
    fn sample_daemon_config_parses() {
        let config = Config::parse("sample_daemon.toml").unwrap();
        assert_eq!(config.daemon.listen, "127.0.0.1:7878");
        assert!(config.port_configs.is_empty());
    }

    #[test]
    fn parses_daemon_section() {
        let toml: Toml = toml::from_str(&format!(
            r#"{BASE}
[daemon]
listen = "0.0.0.0:8080"
pcap_dir = "/var/spool/pktflow"
"#
        ))
        .unwrap();
        let daemon = toml.daemon.unwrap();
        assert_eq!(daemon.listen.as_deref(), Some("0.0.0.0:8080"));
        assert_eq!(daemon.pcap_dir.as_deref(), Some("/var/spool/pktflow"));
    }

    fn config_with_daemon_section(section: &str) -> Result<Config> {
        let toml = Toml::from_text(&format!("{BASE}\n{section}"))?;
        Config::from_toml(toml)
    }

    #[test]
    fn allowed_hosts_come_from_the_daemon_section() {
        let config = config_with_daemon_section(
            "[daemon]\nallowed_hosts = [\"dut1\", \"dut2.example.com\"]\n",
        )
        .unwrap();
        let expected: Vec<HostName> = ["dut1", "dut2.example.com"]
            .map(|name| name.parse().unwrap())
            .into();
        assert_eq!(config.daemon.allowed_hosts, expected);

        for section in ["", "[daemon]\n"] {
            let config = config_with_daemon_section(section).unwrap();
            assert!(config.daemon.allowed_hosts.is_empty(), "{section:?}");
        }
    }

    #[test]
    fn invalid_allowed_host_is_reported_with_its_index() {
        let err = config_with_daemon_section("[daemon]\nallowed_hosts = [\"dut1\", \"a b\"]\n")
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("invalid [daemon] allowed_hosts entry #1"),
            "{msg}"
        );
        assert!(msg.contains("\"a b\""), "{msg}");
    }

    #[test]
    fn missing_daemon_section_and_ports_are_allowed() {
        let toml: Toml = toml::from_str(
            r#"
[dpdk]
lcores = "1-2"
"#,
        )
        .unwrap();
        assert!(toml.daemon.is_none());
        assert!(toml.dpdk.ports.is_empty());
    }

    #[test]
    fn parses_ipv4_stream_with_defaults() {
        let spec = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
"#
        ))
        .unwrap();

        assert_eq!(
            spec.src_mac,
            MacAddr::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        assert_eq!(spec.vlan, None);
        assert_eq!(spec.payload_len, DEFAULT_PAYLOAD_LEN);
        assert_eq!(spec.count, DEFAULT_COUNT);
        assert_eq!(
            spec.l3,
            L3Spec::Ipv4 {
                src: Ipv4Addr::new(10, 0, 0, 1),
                dst: Ipv4Addr::new(10, 0, 0, 2),
                ttl: DEFAULT_TTL,
                protocol: DEFAULT_L4_PROTOCOL,
            }
        );
    }

    #[test]
    fn parses_arp_stream_with_vlan() {
        let spec = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "arp"
arp_op = "reply"
vlan = 100
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
"#
        ))
        .unwrap();

        assert_eq!(spec.vlan.map(VlanId::value), Some(100));
        assert_eq!(
            spec.l3,
            L3Spec::Arp {
                op: ArpOp::REPLY,
                sender_ip: Ipv4Addr::new(10, 0, 0, 1),
                target_ip: Ipv4Addr::new(10, 0, 0, 2),
            }
        );
    }

    #[test]
    fn parses_ipv6_stream() {
        let spec = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "ipv6"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "2001:db8::1"
dst_ip = "2001:db8::2"
hop_limit = 32
payload_len = 128
count = 5000
"#
        ))
        .unwrap();

        assert_eq!(spec.payload_len, 128);
        assert_eq!(spec.count, 5000);
        assert_eq!(
            spec.l3,
            L3Spec::Ipv6 {
                src: "2001:db8::1".parse().unwrap(),
                dst: "2001:db8::2".parse().unwrap(),
                hop_limit: 32,
                next_header: DEFAULT_L4_PROTOCOL,
            }
        );
    }

    #[test]
    fn rejects_unknown_protocol() {
        let err = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "vxlan"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
"#
        ))
        .unwrap_err();
        assert!(err.to_string().contains("unknown protocol"));
    }

    #[test]
    fn rejects_ipv6_address_for_ipv4_stream() {
        assert!(
            parse_stream(&format!(
                r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "2001:db8::1"
dst_ip = "10.0.0.2"
"#
            ))
            .is_err()
        );
    }

    #[test]
    fn rejects_oversized_payload_len() {
        let err = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
payload_len = 1501
"#
        ))
        .unwrap_err();
        assert!(err.to_string().contains("payload_len"));
    }

    fn stream_with(protocol: &str, vlan: bool, payload_len: i64) -> Result<StreamSpec> {
        let (src, dst) = match protocol {
            "ipv6" => ("2001:db8::1", "2001:db8::2"),
            _ => ("10.0.0.1", "10.0.0.2"),
        };
        let vlan = if vlan { "vlan = 100" } else { "" };
        parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "{protocol}"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "{src}"
dst_ip = "{dst}"
payload_len = {payload_len}
{vlan}
"#
        ))
    }

    #[test]
    fn frames_are_limited_to_1518_bytes() {
        for (protocol, vlan, max) in [
            ("ipv4", false, 1484),
            ("ipv4", true, 1480),
            ("ipv6", false, 1464),
            ("ipv6", true, 1460),
        ] {
            let spec = stream_with(protocol, vlan, max).unwrap();
            assert_eq!(spec.build_frame().len(), 1518, "{protocol}, vlan: {vlan}");
            for payload_len in [max + 1, 65536, i64::MAX] {
                let msg = stream_with(protocol, vlan, payload_len)
                    .expect_err("oversized frame")
                    .to_string();
                assert!(msg.contains(&format!("payload_len {payload_len}")), "{msg}");
                assert!(msg.contains(&format!("maximum of {max}")), "{msg}");
            }
        }
    }

    #[test]
    fn arp_ignores_payload_len() {
        for vlan in [false, true] {
            for payload_len in [1501, i64::MAX] {
                stream_with("arp", vlan, payload_len).unwrap();
            }
        }
    }

    #[test]
    fn parses_rate_pps() {
        let spec = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
rate_pps = 10000
"#
        ))
        .unwrap();
        assert_eq!(spec.rate, Some(Rate::Pps(10000)));
    }

    #[test]
    fn parses_rate_mbps_as_bps() {
        let spec = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
rate_mbps = 100.5
"#
        ))
        .unwrap();
        assert_eq!(spec.rate, Some(Rate::Bps(100_500_000)));
    }

    #[test]
    fn missing_rate_means_unlimited() {
        let spec = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
"#
        ))
        .unwrap();
        assert_eq!(spec.rate, None);
    }

    #[test]
    fn rejects_both_rate_units() {
        let err = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
rate_pps = 100
rate_mbps = 10.0
"#
        ))
        .unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"));
    }

    #[test]
    fn rejects_zero_rate() {
        for rate in ["rate_pps = 0", "rate_mbps = 0.0", "rate_mbps = -1.0"] {
            let err = parse_stream(&format!(
                r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
{rate}
"#
            ))
            .unwrap_err();
            assert!(err.to_string().contains("rate"), "{rate}: {err}");
        }
    }

    fn stream_with_rate_mbps(mbps: &str) -> Result<StreamSpec> {
        parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
rate_mbps = {mbps}
"#
        ))
    }

    #[test]
    fn accepts_rate_mbps_of_one_bit_per_second() {
        let spec = stream_with_rate_mbps("0.000001").unwrap();
        assert_eq!(spec.rate, Some(Rate::Bps(1)));
    }

    #[test]
    fn rejects_rate_mbps_below_one_bit_per_second() {
        for mbps in ["0.000000999", "1e-300", "0.0", "-1.0", "nan", "inf"] {
            let err = format!("{:#}", stream_with_rate_mbps(mbps).unwrap_err());
            assert!(err.contains("at least 0.000001"), "{mbps}: {err}");
        }
    }

    #[test]
    fn rejects_zero_count() {
        let err = parse_stream(&format!(
            r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
count = 0
"#
        ))
        .unwrap_err();
        assert!(err.to_string().contains("count"));
    }

    #[test]
    fn rejects_oversized_vlan_vid() {
        assert!(
            parse_stream(&format!(
                r#"{BASE}
[[tx.streams]]
protocol = "ipv4"
vlan = 4096
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"
src_ip = "10.0.0.1"
dst_ip = "10.0.0.2"
"#
            ))
            .is_err()
        );
    }

    #[test]
    fn pci_addr_accepts_and_lowercases() {
        let addr: PciAddr = "0000:02:00.0".parse().unwrap();
        assert_eq!(addr.to_string(), "0000:02:00.0");
        let addr: PciAddr = "0000:0A:00.1".parse().unwrap();
        assert_eq!(addr.to_string(), "0000:0a:00.1");
    }

    #[test]
    fn pci_addr_rejects_anything_but_full_form() {
        for input in [
            "net_af_packet0,iface=eth0",
            "0000:02:00.0,x=1",
            "02:00.0",
            "",
            " 0000:02:00.0",
            "0000:02:00.0 ",
            "0000:02:20.0",
            "0000:02:00.8",
            "000:02:00.0",
            "0000:002:00.0",
            "0000:02:0.0",
            "0000:02:00.00",
            "0000:0g:00.0",
            "0000:+2:00.0",
        ] {
            let err = input.parse::<PciAddr>().expect_err(input);
            assert!(err.to_string().contains(&format!("{input:?}")), "{err}");
        }
        assert!("ffff:ff:1f.7".parse::<PciAddr>().is_ok());
    }

    #[test]
    fn host_name_accepts_and_normalizes() {
        for (written, stored) in [
            ("dut1", "dut1"),
            ("DUT1.Example.com.", "dut1.example.com"),
            ("my_host", "my_host"),
        ] {
            assert_eq!(written.parse::<HostName>().unwrap().0, stored, "{written}");
        }
    }

    #[test]
    fn host_name_rejects_anything_but_a_bare_name() {
        for input in [
            "",
            ".",
            "http://dut1",
            "dut1:7878",
            "*",
            "a b",
            "[::1]",
            "dût",
        ] {
            let err = input.parse::<HostName>().expect_err(input).to_string();
            assert!(err.contains(&format!("{input:?}")), "{err}");
            assert!(err.contains("without scheme or port"), "{err}");
        }
    }

    #[test]
    fn port_config_requires_at_least_one_queue() {
        let err = PortConfig::new("0000:02:00.0", 0, 1, 1024).unwrap_err();
        assert!(err.to_string().contains("rxq"), "{err}");
        let err = PortConfig::new("0000:02:00.0", 1, 0, 1024).unwrap_err();
        assert!(err.to_string().contains("txq"), "{err}");
        assert!(PortConfig::new("0000:02:00.0", 1, 1, 1024).is_ok());
    }

    #[test]
    fn port_config_has_an_mtu_within_the_otg_range_1500_by_default() {
        let config = PortConfig::new("0000:02:00.0", 1, 1, 1024).unwrap();
        assert_eq!(config.mtu(), 1500);
        for mtu in [64, 14000] {
            let changed = config.clone().with_mtu(mtu).unwrap();
            assert_eq!(u32::from(changed.mtu()), mtu);
        }
        for mtu in [0, 63, 14001, 65600] {
            let msg = config.clone().with_mtu(mtu).unwrap_err().to_string();
            assert!(msg.contains(&format!("mtu {mtu} ")), "{msg}");
            assert!(msg.contains("64..=14000"), "{msg}");
        }
    }

    #[test]
    fn port_config_requires_minimum_rx_descriptors() {
        for rxd in [0, 1, 63] {
            let err = PortConfig::new("0000:02:00.0", 1, 1, rxd).unwrap_err();
            assert!(err.to_string().contains("at least 64"), "{rxd}: {err}");
        }
        assert!(PortConfig::new("0000:02:00.0", 1, 1, 64).is_ok());
    }

    fn config_with_ports(ports: &[(&str, u16)]) -> Result<Config> {
        let entries: String = ports
            .iter()
            .map(|(pci, rxq)| format!("[[dpdk.ports]]\npci = \"{pci}\"\nrxq = {rxq}\ntxq = 1\n"))
            .collect();
        let toml: Toml = toml::from_str(&format!("[dpdk]\nlcores = \"1-2\"\n{entries}")).unwrap();
        Config::from_toml(toml)
    }

    #[test]
    fn invalid_toml_port_is_reported_with_its_index() {
        let err = config_with_ports(&[("0000:02:00.0", 1), ("0000:02:00.1", 0)]).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("invalid [[dpdk.ports]] entry #1"), "{msg}");
        assert!(msg.contains("rxq"), "{msg}");
    }

    #[test]
    fn duplicate_pci_in_toml_is_rejected() {
        for second in ["0000:0a:00.0", "0000:0A:00.0"] {
            let err = config_with_ports(&[("0000:0a:00.0", 1), (second, 1)]).unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("duplicate PCI address 0000:0a:00.0"), "{msg}");
            assert!(msg.contains("entries #0 and #1"), "{msg}");
        }
    }

    #[test]
    fn lcores_mixes_lists_and_ranges() {
        for (input, expected) in [
            ("1,3", vec![1, 3]),
            ("1-2,4", vec![1, 2, 4]),
            ("1,3-5", vec![1, 3, 4, 5]),
            ("11-17", (11..=17).collect()),
            ("1, 3", vec![1, 3]),
            (" 1 - 2 ,\t4 ", vec![1, 2, 4]),
        ] {
            assert_eq!(Config::parse_lcores(input).unwrap(), expected, "{input:?}");
        }
    }

    #[test]
    fn lcores_rejects_malformed_input() {
        for input in [
            "",
            "1,",
            "a",
            "1-",
            "1-2-3",
            "3-1",
            "1,1",
            "1-3,2",
            "(0-3)@1",
            "+1",
            "1\n",
            "65536",
            "0-4294967295",
        ] {
            let err = Config::parse_lcores(input).expect_err(input);
            let msg = format!("{err:#}");
            assert!(msg.contains(&format!("invalid lcores {input:?}")), "{msg}");
        }
    }

    fn config_with_lcores(lcores: &str) -> Result<Config> {
        let toml: Toml = toml::from_str(&format!("[dpdk]\nlcores = \"{lcores}\"\n")).unwrap();
        Config::from_toml(toml)
    }

    #[test]
    fn eal_lcores_argument_is_built_from_parsed_ids() {
        // `\\t` is a TOML escape for a tab.
        let config = config_with_lcores(" 1 - 2 ,\\t4 ").unwrap();
        assert_eq!(config.eal_args[1], "--lcores=1,2,4");
        assert_eq!(config.lcores, vec![1, 2, 4]);
        assert!(config_with_lcores("1,1").is_err());
    }

    #[test]
    fn toml_ports_keep_order_and_values() {
        let toml: Toml = toml::from_str(
            r#"
[dpdk]
lcores = "1-2"

[[dpdk.ports]]
pci = "0000:0b:00.1"
rxq = 2
txq = 3
rxd = 128

[[dpdk.ports]]
pci = "0000:0a:00.0"
rxq = 4
txq = 5
rxd = 256
"#,
        )
        .unwrap();
        assert_eq!(
            Config::from_toml(toml).unwrap().port_configs,
            vec![
                PortConfig::new("0000:0b:00.1", 2, 3, 128).unwrap(),
                PortConfig::new("0000:0a:00.0", 4, 5, 256).unwrap(),
            ]
        );
    }

    #[test]
    fn lcores_accepts_ids_above_255() {
        assert_eq!(Config::parse_lcores("256").unwrap(), vec![256]);
    }
}
