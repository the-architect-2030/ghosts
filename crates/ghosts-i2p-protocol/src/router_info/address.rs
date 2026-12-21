//! Offline policy for public Internet addresses. Unpublished advertisements
//! carry capabilities only; they are never promoted to direct endpoints.
use super::{Address, Options, Transport};
use ghosts_i2p_core::{
    encoding::{Limits, base64_decode},
    time::Timestamp,
    wire::RouterHash,
};
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    UnsupportedTransport,
    Expired,
    Version,
    StaticKey,
    Iv,
    IntroKey,
    Host,
    Port,
    IncompleteEndpoint,
    InvalidCapabilities,
    Mtu,
    Introducer,
}
use AddressError as Error;

impl std::fmt::Display for AddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "router address: {self:?}")
    }
}
impl std::error::Error for AddressError {}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct AddressCaps {
    pub ipv4: bool,
    pub ipv6: bool,
    pub testing: bool,
    pub introducer: bool,
}

pub struct Introducer {
    pub router: RouterHash,
    pub tag: u32,
    pub expires: Timestamp,
}

/// Checked wire values only, not a successful handshake or proof of reachability.
pub enum TransportKeys {
    Ntcp2 {
        iv: Option<[u8; 16]>,
    },
    Ssu2 {
        intro_key: [u8; 32],
        mtu: Option<u16>,
        introducers: Vec<Introducer>,
    },
}

pub struct CheckedAddress {
    pub endpoint: Option<SocketAddr>,
    pub static_key: [u8; 32],
    pub caps: AddressCaps,
    pub keys: TransportKeys,
}

fn decode<const N: usize>(value: &str) -> Option<[u8; N]> {
    let mut out = [0; N];
    let size = base64_decode(
        value.as_bytes(),
        &mut out,
        Limits {
            input: 44,
            output: N,
        },
    )
    .ok()?;
    (size == N).then_some(out)
}

fn decimal<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

// No DNS, mapped addresses, private, test or translation ranges. The
// Yggdrasil mesh IPv6 range (0x02xx::/0x03xx::) is an accepted public mesh
// transport address, matching i2pd's RouterInfo validation.
/// Whether an IP literal is acceptable as a published public RouterInfo host
/// under the default reserved-range policy.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !matches!(
            v4.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v6) => {
            if ghosts_i2p_core::config::is_yggdrasil_ipv6(v6) {
                return true;
            }
            let [a, b, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}

fn allowed_ip(ip: IpAddr, check_reserved: bool) -> bool {
    if check_reserved {
        return is_public_ip(ip);
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_broadcast() && !v4.is_multicast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    }
}

#[derive(Default)]
struct Fields<'a> {
    hash: Option<&'a str>,
    tag: Option<&'a str>,
    expires: Option<&'a str>,
}

fn introducers(options: &Options<'_>, now: Timestamp, ssu: bool) -> Result<Vec<Introducer>, Error> {
    let mut slots: [Fields; 10] = Default::default();
    for (&key, &value) in options {
        for prefix in ["ih", "itag", "iexp"] {
            let Some(suffix) = key.strip_prefix(prefix) else {
                continue;
            };
            if !ssu || suffix.len() != 1 {
                return Err(Error::Introducer);
            }
            let idx: usize = decimal(suffix).ok_or(Error::Introducer)?;
            let slot = &mut slots[idx];
            match prefix {
                "ih" => slot.hash = Some(value),
                "itag" => slot.tag = Some(value),
                _ => slot.expires = Some(value),
            }
        }
    }
    let mut live = Vec::new();
    for slot in slots {
        if slot.hash.is_none() && slot.tag.is_none() && slot.expires.is_none() {
            continue;
        }
        let hash = slot
            .hash
            .and_then(decode::<32>)
            .filter(|h| *h != [0; 32])
            .ok_or(Error::Introducer)?;
        let tag = slot
            .tag
            .and_then(decimal::<u32>)
            .filter(|v| *v != 0)
            .ok_or(Error::Introducer)?;
        let seconds = slot
            .expires
            .and_then(decimal::<u32>)
            .ok_or(Error::Introducer)?;
        let expires = Timestamp::from_millis(u64::from(seconds) * 1000);
        if expires > now {
            live.push(Introducer {
                router: RouterHash::from_bytes(hash),
                tag,
                expires,
            });
        }
    }
    Ok(live)
}

impl Address<'_> {
    /// Validate an individual claim, independently of RouterInfo authentication.
    pub fn check(&self, now: Timestamp) -> Result<CheckedAddress, Error> {
        self.check_with_reserved_policy(now, true)
    }

    /// Validate an individual claim with the configured reserved-range policy.
    /// When `check_reserved` is false, loopback/private/link-local/reserved
    /// endpoints are admitted for controlled local networks; unspecified,
    /// multicast and broadcast addresses remain rejected.
    pub fn check_with_reserved_policy(
        &self,
        now: Timestamp,
        check_reserved: bool,
    ) -> Result<CheckedAddress, Error> {
        let ssu = match self.transport {
            Transport::Unknown(_) => return Err(Error::UnsupportedTransport),
            Transport::Ntcp2 => false,
            Transport::Ssu2 => true,
        };
        if self.expires.millis() != 0 && self.expires <= now {
            return Err(Error::Expired);
        }
        let get = |key: &str| self.options.get(key).copied();
        match get("v") {
            Some("2") => (),
            None if !ssu => (),
            _ => return Err(Error::Version),
        }
        let static_key = get("s")
            .and_then(decode::<32>)
            .filter(|s| s[31] & 0x80 == 0 && *s != [0; 32])
            .ok_or(Error::StaticKey)?;
        let endpoint = match (get("host"), get("port")) {
            (None, None) => None,
            (Some(host), Some(port)) => {
                let ip = host
                    .parse()
                    .ok()
                    .filter(|ip| allowed_ip(*ip, check_reserved))
                    .ok_or(Error::Host)?;
                let port = decimal::<u16>(port)
                    .filter(|v| *v != 0)
                    .ok_or(Error::Port)?;
                Some(SocketAddr::new(ip, port))
            }
            _ => return Err(Error::IncompleteEndpoint),
        };
        let raw = get("caps").unwrap_or_default();
        let mut caps = AddressCaps {
            ipv4: raw.contains('4'),
            ipv6: raw.contains('6'),
            testing: ssu && raw.contains('B'),
            introducer: ssu && raw.contains('C'),
        };
        if let Some(addr) = endpoint {
            caps.ipv4 |= addr.is_ipv4();
            caps.ipv6 |= addr.is_ipv6();
        } else if !caps.ipv4 && !caps.ipv6 {
            if ssu || !raw.is_empty() {
                return Err(Error::InvalidCapabilities);
            }
            caps.ipv4 = true;
        }
        let introducers = introducers(&self.options, now, ssu)?;
        let keys = if ssu {
            let intro_key = get("i").and_then(decode::<32>).ok_or(Error::IntroKey)?;
            let mtu = get("mtu")
                .map(|s| {
                    decimal::<u16>(s)
                        .filter(|v| (1280..=1500).contains(v))
                        .ok_or(Error::Mtu)
                })
                .transpose()?;
            TransportKeys::Ssu2 {
                intro_key,
                mtu,
                introducers,
            }
        } else {
            if get("mtu").is_some() {
                return Err(Error::Mtu);
            }
            let iv = get("i")
                .map(|s| decode::<16>(s).ok_or(Error::Iv))
                .transpose()?;
            if endpoint.is_some() != iv.is_some() {
                return Err(Error::Iv);
            }
            TransportKeys::Ntcp2 { iv }
        };
        Ok(CheckedAddress {
            endpoint,
            static_key,
            caps,
            keys,
        })
    }
}
