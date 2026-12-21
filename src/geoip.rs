//! Offline country attribution for public router/peer endpoints.
//! By default loads a bundled, offline DB-IP Lite country range dataset embedded
//! in the binary; operators may instead supply a local MaxMind GeoLite2 Country
//! CSV directory. No DNS, HTTP or external lookup is performed, and
//! private/reserved addresses always remain `Unknown`.
use flate2::read::GzDecoder;
use std::{
    io::{BufRead, BufReader, Cursor},
    net::IpAddr,
    path::Path,
    sync::{Arc, OnceLock},
};

const BUNDLED_DBIP_GZ: &[u8] = include_bytes!("../contrib/geoip/dbip-country-lite-2026-12.csv.gz");
const BUNDLED_COUNTRIES_TSV: &str = include_str!("../contrib/geoip/countries.tsv");
/// Human-readable label for the embedded offline dataset (also used in
/// `GeoIPStatus` attribution messages).
pub const BUNDLED_LABEL: &str = "DB-IP Lite 2026-12";
static BUNDLED: OnceLock<Result<Arc<GeoIpDb>, Error>> = OnceLock::new();

const MAX_BLOCKS_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LOCATIONS_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 512;
const MAX_BLOCK_LINES: usize = 2_000_000;
const MAX_COUNTRIES: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    MissingFiles,
    TooLarge,
    InvalidFormat,
    Limit,
    Io,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "geoip: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Country {
    pub iso: String,
    pub name: String,
}

#[derive(Debug)]
pub struct GeoIpDb {
    countries: Vec<Country>,
    v4: Vec<Vec<(u32, u16)>>,
    v6: Vec<Vec<(u128, u16)>>,
    // Contiguous range-start indexes for the bundled DB-IP Lite dataset. The
    // rows cover the full IPv4/IPv6 space, so the last start <= address is the
    // containing range; `u16::MAX` marks ranges with no known country (`ZZ`).
    v4_starts: Vec<u32>,
    v4_ranges: Vec<u16>,
    v6_starts: Vec<u128>,
    v6_ranges: Vec<u16>,
    prefixes: usize,
}

fn public_ip(ip: IpAddr) -> bool {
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
            let [a, b, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}

fn csv_fields(line: &str) -> Result<Vec<String>, Error> {
    if line.len() > MAX_LINE_BYTES {
        return Err(Error::InvalidFormat);
    }
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut quoted = false;
    loop {
        match chars.next() {
            Some('"') if !quoted && current.is_empty() => quoted = true,
            Some('"') if quoted => {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    quoted = false;
                }
            }
            Some(',') if !quoted => {
                fields.push(std::mem::take(&mut current));
                if fields.len() > 16 {
                    return Err(Error::InvalidFormat);
                }
            }
            Some(c) if !quoted || c != '\r' => {
                if c == '\r' && line.ends_with('\r') {
                    continue;
                }
                current.push(c);
            }
            None => {
                if quoted {
                    return Err(Error::InvalidFormat);
                }
                fields.push(current);
                return Ok(fields);
            }
            Some(_) => {}
        }
    }
}

fn read_bounded(path: &Path, max: u64) -> Result<String, Error> {
    let metadata = std::fs::metadata(path).map_err(|_| Error::MissingFiles)?;
    if metadata.len() > max {
        return Err(Error::TooLarge);
    }
    std::fs::read_to_string(path).map_err(|_| Error::Io)
}

fn header_index(fields: &[String], name: &str) -> Option<usize> {
    fields.iter().position(|field| field == name)
}

fn load_locations(path: &Path) -> Result<Vec<Country>, Error> {
    let text = read_bounded(path, MAX_LOCATIONS_BYTES)?;
    let mut lines = text.lines();
    let header = csv_fields(lines.next().ok_or(Error::InvalidFormat)?)?;
    let id_col = header_index(&header, "geoname_id").unwrap_or(0);
    let iso_col = header_index(&header, "country_iso_code").ok_or(Error::InvalidFormat)?;
    let name_col = header_index(&header, "country_name").ok_or(Error::InvalidFormat)?;
    let mut countries: Vec<Country> = Vec::new();
    let mut ids = std::collections::BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let fields = csv_fields(line)?;
        let get = |index: usize| fields.get(index).map(String::as_str).unwrap_or("");
        let iso = get(iso_col);
        if iso.len() != 2 || !iso.bytes().all(|byte| byte.is_ascii_uppercase()) {
            continue;
        }
        let name = get(name_col);
        if name.is_empty() || name.len() > 96 || !name.is_ascii() {
            return Err(Error::InvalidFormat);
        }
        let id: u64 = get(id_col).parse().map_err(|_| Error::InvalidFormat)?;
        let index = if let Some(&existing) = ids.get(&id) {
            existing
        } else {
            if countries.len() >= MAX_COUNTRIES {
                return Err(Error::Limit);
            }
            let existing = countries
                .iter()
                .position(|country| country.iso == iso && country.name == name);
            let index = existing.unwrap_or_else(|| {
                countries.push(Country {
                    iso: iso.to_owned(),
                    name: name.to_owned(),
                });
                countries.len() - 1
            }) as u16;
            ids.insert(id, index);
            index
        };
        let _ = index;
    }
    if countries.is_empty() {
        return Err(Error::InvalidFormat);
    }
    Ok(countries)
}

fn parse_cidr(text: &str) -> Result<(IpAddr, u8), Error> {
    let (address, prefix) = text.split_once('/').ok_or(Error::InvalidFormat)?;
    let address: IpAddr = address.parse().map_err(|_| Error::InvalidFormat)?;
    let prefix: u8 = prefix.parse().map_err(|_| Error::InvalidFormat)?;
    match address {
        IpAddr::V4(_) if prefix > 32 => Err(Error::InvalidFormat),
        IpAddr::V6(_) if prefix > 128 => Err(Error::InvalidFormat),
        _ => Ok((address, prefix)),
    }
}

fn load_blocks(
    path: &Path,
    ids: &std::collections::BTreeMap<u64, u16>,
    countries: &[Country],
    v4: &mut [Vec<(u32, u16)>],
    v6: &mut [Vec<(u128, u16)>],
    prefixes: &mut usize,
) -> Result<(), Error> {
    let text = read_bounded(path, MAX_BLOCKS_BYTES)?;
    let mut lines = text.lines();
    let header = csv_fields(lines.next().ok_or(Error::InvalidFormat)?)?;
    let network_col = header_index(&header, "network").unwrap_or(0);
    let geo_col = header_index(&header, "geoname_id").unwrap_or(1);
    let registered_col = header_index(&header, "registered_country_geoname_id").unwrap_or(2);
    let _ = countries;
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_BLOCK_LINES || *prefixes + 1 > MAX_BLOCK_LINES {
            return Err(Error::Limit);
        }
        let fields = csv_fields(line)?;
        let get = |index: usize| fields.get(index).map(String::as_str).unwrap_or("");
        let country = get(geo_col)
            .parse::<u64>()
            .ok()
            .and_then(|id| ids.get(&id).copied())
            .or_else(|| {
                get(registered_col)
                    .parse::<u64>()
                    .ok()
                    .and_then(|id| ids.get(&id).copied())
            });
        let Some(country) = country else {
            continue;
        };
        let (address, prefix) = parse_cidr(get(network_col))?;
        match address {
            IpAddr::V4(address) => {
                let value = u32::from(address);
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(prefix))
                };
                v4[usize::from(prefix)].push((value & mask, country));
                *prefixes += 1;
            }
            IpAddr::V6(address) => {
                let value = u128::from(address);
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(prefix))
                };
                v6[usize::from(prefix)].push((value & mask, country));
                *prefixes += 1;
            }
        }
    }
    Ok(())
}

fn load_bundled_countries() -> Result<Vec<Country>, Error> {
    let mut countries: Vec<Country> = Vec::new();
    for line in BUNDLED_COUNTRIES_TSV.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (iso, name) = line.split_once('\t').ok_or(Error::InvalidFormat)?;
        if iso.len() != 2
            || !iso.bytes().all(|byte| byte.is_ascii_uppercase())
            || name.is_empty()
            || name.len() > 96
            || !name.is_ascii()
        {
            return Err(Error::InvalidFormat);
        }
        if countries.len() >= MAX_COUNTRIES {
            return Err(Error::Limit);
        }
        countries.push(Country {
            iso: iso.to_owned(),
            name: name.to_owned(),
        });
    }
    if countries.is_empty() {
        return Err(Error::InvalidFormat);
    }
    countries.sort_by(|a, b| a.iso.cmp(&b.iso));
    Ok(countries)
}

fn parse_bundled() -> Result<GeoIpDb, Error> {
    let countries = load_bundled_countries()?;
    let mut codes = std::collections::BTreeMap::new();
    for (index, country) in countries.iter().enumerate() {
        let index = u16::try_from(index).map_err(|_| Error::Limit)?;
        codes.insert(country.iso.as_str(), index);
    }
    let decoder = GzDecoder::new(Cursor::new(BUNDLED_DBIP_GZ));
    let mut reader = BufReader::with_capacity(64 * 1024, decoder);
    let mut line = Vec::new();
    let mut v4_starts = Vec::new();
    let mut v4_ranges = Vec::new();
    let mut v6_starts = Vec::new();
    let mut v6_ranges = Vec::new();
    let mut previous_v4: Option<u32> = None;
    let mut previous_v6: Option<u128> = None;
    let mut rows = 0usize;
    let mut decompressed = 0u64;
    loop {
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|_| Error::InvalidFormat)?;
        if read == 0 {
            break;
        }
        decompressed = decompressed.saturating_add(read as u64);
        if decompressed > MAX_BLOCKS_BYTES || line.len() > MAX_LINE_BYTES {
            return Err(Error::InvalidFormat);
        }
        rows += 1;
        if rows > MAX_BLOCK_LINES {
            return Err(Error::Limit);
        }
        let text = std::str::from_utf8(&line).map_err(|_| Error::InvalidFormat)?;
        let text = text.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            continue;
        }
        let mut fields = text.split(',');
        let (Some(start), Some(end), Some(code), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(Error::InvalidFormat);
        };
        let start: IpAddr = start.parse().map_err(|_| Error::InvalidFormat)?;
        let end: IpAddr = end.parse().map_err(|_| Error::InvalidFormat)?;
        let country = if code == "ZZ" {
            u16::MAX
        } else {
            *codes.get(code).ok_or(Error::InvalidFormat)?
        };
        match (start, end) {
            (IpAddr::V4(start), IpAddr::V4(end)) => {
                let start = u32::from(start);
                let end = u32::from(end);
                let expected = match previous_v4 {
                    None if start == 0 => 0,
                    None => return Err(Error::InvalidFormat),
                    Some(previous) => previous.checked_add(1).ok_or(Error::InvalidFormat)?,
                };
                if start != expected || end < start {
                    return Err(Error::InvalidFormat);
                }
                v4_starts.push(start);
                v4_ranges.push(country);
                previous_v4 = Some(end);
            }
            (IpAddr::V6(start), IpAddr::V6(end)) => {
                let start = u128::from(start);
                let end = u128::from(end);
                let expected = match previous_v6 {
                    None if start == 0 => 0,
                    None => return Err(Error::InvalidFormat),
                    Some(previous) => previous.checked_add(1).ok_or(Error::InvalidFormat)?,
                };
                if start != expected || end < start {
                    return Err(Error::InvalidFormat);
                }
                v6_starts.push(start);
                v6_ranges.push(country);
                previous_v6 = Some(end);
            }
            _ => return Err(Error::InvalidFormat),
        }
    }
    if previous_v4 != Some(u32::MAX) || previous_v6 != Some(u128::MAX) {
        return Err(Error::InvalidFormat);
    }
    let prefixes = v4_starts.len() + v6_starts.len();
    if prefixes == 0 || v4_ranges.len() != v4_starts.len() || v6_ranges.len() != v6_starts.len() {
        return Err(Error::InvalidFormat);
    }
    Ok(GeoIpDb {
        countries,
        v4: vec![Vec::new(); 33],
        v6: vec![Vec::new(); 129],
        v4_starts,
        v4_ranges,
        v6_starts,
        v6_ranges,
        prefixes,
    })
}

impl GeoIpDb {
    /// Load the embedded offline DB-IP Lite country dataset. The database is
    /// compiled into the binary and cached per process; no file or network
    /// access occurs.
    pub fn load_bundled() -> Result<Arc<Self>, Error> {
        match BUNDLED.get_or_init(|| parse_bundled().map(Arc::new)) {
            Ok(database) => Ok(Arc::clone(database)),
            Err(error) => Err(*error),
        }
    }

    /// Load `GeoLite2-Country-Locations-en.csv`,
    /// `GeoLite2-Country-Blocks-IPv4.csv` and optionally IPv6 blocks from a
    /// directory. Paths are operator-supplied; no discovery or downloads occur.
    pub fn load(directory: &Path) -> Result<Self, Error> {
        if !directory.is_dir() {
            return Err(Error::MissingFiles);
        }
        let locations = directory.join("GeoLite2-Country-Locations-en.csv");
        let blocks4 = directory.join("GeoLite2-Country-Blocks-IPv4.csv");
        let blocks6 = directory.join("GeoLite2-Country-Blocks-IPv6.csv");
        if !locations.is_file() || !blocks4.is_file() {
            return Err(Error::MissingFiles);
        }
        let countries = load_locations(&locations)?;
        let mut ids = std::collections::BTreeMap::new();
        // Re-read location ids for block mapping.
        {
            let text = read_bounded(&locations, MAX_LOCATIONS_BYTES)?;
            let mut lines = text.lines();
            let header = csv_fields(lines.next().ok_or(Error::InvalidFormat)?)?;
            let id_col = header_index(&header, "geoname_id").unwrap_or(0);
            let iso_col = header_index(&header, "country_iso_code").ok_or(Error::InvalidFormat)?;
            let name_col = header_index(&header, "country_name").ok_or(Error::InvalidFormat)?;
            for line in lines {
                if line.is_empty() {
                    continue;
                }
                let fields = csv_fields(line)?;
                let get = |index: usize| fields.get(index).map(String::as_str).unwrap_or("");
                let iso = get(iso_col);
                if iso.len() != 2 || !iso.bytes().all(|byte| byte.is_ascii_uppercase()) {
                    continue;
                }
                let id: u64 = get(id_col).parse().map_err(|_| Error::InvalidFormat)?;
                if let Some(index) = countries
                    .iter()
                    .position(|country| country.iso == iso && country.name == get(name_col))
                {
                    ids.insert(id, index as u16);
                }
            }
        }
        let mut v4 = vec![Vec::new(); 33];
        let mut v6 = vec![Vec::new(); 129];
        let mut prefixes = 0usize;
        load_blocks(&blocks4, &ids, &countries, &mut v4, &mut v6, &mut prefixes)?;
        if blocks6.is_file() {
            load_blocks(&blocks6, &ids, &countries, &mut v4, &mut v6, &mut prefixes)?;
        }
        for entries in &mut v4 {
            entries.sort_by_key(|entry| entry.0);
            entries.dedup_by_key(|entry| entry.0);
        }
        for entries in &mut v6 {
            entries.sort_by_key(|entry| entry.0);
            entries.dedup_by_key(|entry| entry.0);
        }
        let active_countries = {
            let mut active = std::collections::BTreeSet::new();
            for (_, index) in v4.iter().flatten() {
                active.insert(*index);
            }
            for (_, index) in v6.iter().flatten() {
                active.insert(*index);
            }
            active.len()
        };
        if active_countries > countries.len() {
            return Err(Error::InvalidFormat);
        }
        Ok(Self {
            countries,
            v4,
            v6,
            v4_starts: Vec::new(),
            v4_ranges: Vec::new(),
            v6_starts: Vec::new(),
            v6_ranges: Vec::new(),
            prefixes,
        })
    }

    pub fn lookup_ip(&self, ip: IpAddr) -> Option<&Country> {
        if !public_ip(ip) {
            return None;
        }
        match ip {
            IpAddr::V4(address) => {
                let value = u32::from(address);
                if !self.v4_starts.is_empty() {
                    let position = self.v4_starts.partition_point(|&start| start <= value);
                    let index = *self.v4_ranges.get(position.checked_sub(1)?)?;
                    if index == u16::MAX {
                        return None;
                    }
                    return self.countries.get(usize::from(index));
                }
                for prefix in (0..=32usize).rev() {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    let base = value & mask;
                    if let Ok(position) =
                        self.v4[prefix].binary_search_by_key(&base, |entry| entry.0)
                    {
                        return self.countries.get(usize::from(self.v4[prefix][position].1));
                    }
                }
            }
            IpAddr::V6(address) => {
                let value = u128::from(address);
                if !self.v6_starts.is_empty() {
                    let position = self.v6_starts.partition_point(|&start| start <= value);
                    let index = *self.v6_ranges.get(position.checked_sub(1)?)?;
                    if index == u16::MAX {
                        return None;
                    }
                    return self.countries.get(usize::from(index));
                }
                for prefix in (0..=128usize).rev() {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    let base = value & mask;
                    if let Ok(position) =
                        self.v6[prefix].binary_search_by_key(&base, |entry| entry.0)
                    {
                        return self.countries.get(usize::from(self.v6[prefix][position].1));
                    }
                }
            }
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes == 0
    }
    pub fn prefix_count(&self) -> usize {
        self.prefixes
    }
    pub fn country_count(&self) -> usize {
        let mut active = std::collections::BTreeSet::new();
        for (_, index) in self.v4.iter().flatten() {
            active.insert(*index);
        }
        for (_, index) in self.v6.iter().flatten() {
            active.insert(*index);
        }
        for &index in &self.v4_ranges {
            if index != u16::MAX {
                active.insert(index);
            }
        }
        for &index in &self.v6_ranges {
            if index != u16::MAX {
                active.insert(index);
            }
        }
        active.len()
    }
}
