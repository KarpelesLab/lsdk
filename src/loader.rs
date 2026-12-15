//! App images and sideloading over the secure channel.
//!
//! An [`AppImage`] is built from the app ELF produced by the C or Rust SDK:
//! the loadable segments give the memory image, the `ledger.*` sections the
//! metadata (name, version, flags, API level, target id) and the linker
//! symbols the NVRAM data and install parameters sizes. Intel HEX files are
//! supported too, with the metadata given explicitly.
//!
//! [`install_app`] then streams it over a [`SecureChannel`] opened with the
//! custom CA key: `CREATE_APP`, then per segment `SET_LOAD_OFFSET`, `LOAD`
//! chunks, `FLUSH`, `CRC`, and finally `COMMIT`.

use crate::error::{Error, Result};
use crate::scp::{MAX_COMMAND_DATA, SecureChannel, ins};
use crate::transport::Transport;

/// A contiguous memory area of the image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Area {
    pub address: u32,
    pub data: Vec<u8>,
}

/// An app ready to be installed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct AppImage {
    pub name: String,
    pub version: Option<String>,
    /// API level (sent with `CREATE_APP` when known).
    pub api_level: Option<u8>,
    pub flags: u32,
    /// Target id the app was built for.
    pub target_id: Option<u32>,
    /// NVRAM data size, at the end of the image.
    pub data_size: u32,
    /// Install parameters size (embedded TLVs), after the code.
    pub install_params_size: u32,
    /// Entry point (absolute address).
    pub entry: u32,
    #[cfg_attr(feature = "serde", serde(skip))]
    pub areas: Vec<Area>,
}

fn rd16(b: &[u8], o: usize) -> Result<u16> {
    b.get(o..)
        .and_then(|s| s.get(..2))
        .map(|x| u16::from_le_bytes([x[0], x[1]]))
        .ok_or_else(|| Error::InvalidInput("truncated ELF".into()))
}
fn rd32(b: &[u8], o: usize) -> Result<u32> {
    b.get(o..)
        .and_then(|s| s.get(..4))
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
        .ok_or_else(|| Error::InvalidInput("truncated ELF".into()))
}
fn cstr(b: &[u8], o: usize) -> String {
    let s = b.get(o..).unwrap_or_default();
    let end = s.iter().position(|c| *c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

fn parse_num(s: &str) -> Option<u32> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Merge segments into contiguous areas, sorted by address.
fn merge(mut segs: Vec<Area>) -> Vec<Area> {
    segs.sort_by_key(|a| a.address);
    let mut out: Vec<Area> = Vec::new();
    for s in segs.into_iter().filter(|s| !s.data.is_empty()) {
        if let Some(last) = out.last_mut()
            && last.address as u64 + last.data.len() as u64 == s.address as u64
        {
            last.data.extend(s.data);
            continue;
        }
        out.push(s);
    }
    out
}

/// End of sorted, non-overlapping areas in the device's 32-bit address space.
fn checked_end(areas: &[Area]) -> Result<u32> {
    let mut end = 0;
    for a in areas {
        if a.address < end || a.data.is_empty() {
            return Err(Error::InvalidInput(
                "overlapping, unordered or empty app areas".into(),
            ));
        }
        end = u32::try_from(a.data.len())
            .ok()
            .and_then(|n| a.address.checked_add(n))
            .ok_or_else(|| Error::InvalidInput("app area exceeds address space".into()))?;
    }
    Ok(end)
}

impl AppImage {
    /// Parse an app ELF (32-bit little endian, as built by the SDKs).
    pub fn from_elf(elf: &[u8]) -> Result<Self> {
        if elf.len() < 52 || &elf[..4] != b"\x7fELF" {
            return Err(Error::InvalidInput("not an ELF file".into()));
        }
        if elf[4] != 1 || elf[5] != 1 {
            return Err(Error::InvalidInput(
                "only 32-bit little-endian ELF is supported".into(),
            ));
        }
        let entry = rd32(elf, 0x18)?;
        let phoff = rd32(elf, 0x1c)? as usize;
        let shoff = rd32(elf, 0x20)? as usize;
        let phentsize = rd16(elf, 0x2a)? as usize;
        let phnum = rd16(elf, 0x2c)? as usize;
        let shentsize = rd16(elf, 0x2e)? as usize;
        let shnum = rd16(elf, 0x30)? as usize;
        let shstrndx = rd16(elf, 0x32)? as usize;

        let table = |offset: usize, count: usize, stride: usize, min: usize| -> Result<()> {
            if count != 0 && (stride < min || offset.saturating_add(count * stride) > elf.len()) {
                return Err(Error::InvalidInput("invalid ELF header table".into()));
            }
            Ok(())
        };
        table(phoff, phnum, phentsize, 32)?;
        table(shoff, shnum, shentsize, 40)?;

        // Loadable segments, at their physical (load) address, as objcopy does.
        let mut segs = Vec::new();
        for i in 0..phnum {
            let o = phoff + i * phentsize;
            if rd32(elf, o)? != 1 {
                continue; // PT_LOAD
            }
            let offset = rd32(elf, o + 4)? as usize;
            let paddr = rd32(elf, o + 12)?;
            let filesz = rd32(elf, o + 16)? as usize;
            if filesz == 0 {
                continue;
            }
            // Skip segments loaded into the Cortex-M SRAM aperture. The Nano S
            // link script emits the .data initializer as its own PT_LOAD at its
            // SRAM VMA (0x20000000, filesz > 0), but that copy is not part of
            // the flashed app image: the initializer also lives inside the code
            // image and the app copies it to RAM at startup, so the
            // authoritative loader (ledgerblue) flashes only the code region.
            // Including it would make code_length span from SRAM up to the code
            // VMA (Nano S code is at 0xc0d00000), overflowing CREATE_APP.
            if (0x2000_0000..0x4000_0000).contains(&paddr) {
                continue;
            }
            let data = elf
                .get(offset..)
                .and_then(|s| s.get(..filesz))
                .ok_or_else(|| Error::InvalidInput("ELF segment out of bounds".into()))?;
            segs.push(Area {
                address: paddr,
                data: data.to_vec(),
            });
        }

        // Sections: metadata and symbols.
        let sh = |i: usize| -> Result<(u32, u32, u32, u32, u32)> {
            if i >= shnum {
                return Err(Error::InvalidInput("invalid ELF section index".into()));
            }
            let o = shoff + i * shentsize;
            Ok((
                rd32(elf, o)?,
                rd32(elf, o + 4)?,
                rd32(elf, o + 16)?,
                rd32(elf, o + 20)?,
                rd32(elf, o + 24)?,
            ))
        };
        let shstr_off = if shnum > shstrndx {
            sh(shstrndx)?.2 as usize
        } else {
            0
        };
        let mut meta = std::collections::HashMap::new();
        let mut symbols = std::collections::HashMap::new();
        for i in 0..shnum {
            let (name_off, kind, offset, size, link) = sh(i)?;
            let name = cstr(elf, shstr_off.saturating_add(name_off as usize));
            let content = if kind == 8 {
                // SHT_NOBITS has no file contents.
                &[][..]
            } else {
                elf.get(offset as usize..)
                    .and_then(|s| s.get(..size as usize))
                    .ok_or_else(|| Error::InvalidInput("ELF section out of bounds".into()))?
            };
            if let Some(field) = name
                .strip_prefix("ledger.")
                .or_else(|| name.strip_prefix(".ledger."))
            {
                let v = String::from_utf8_lossy(content);
                let v = v
                    .split(['\n', '\0'])
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                meta.insert(field.to_string(), v);
            }
            if kind == 2 {
                // SHT_SYMTAB
                let (_, _, str_off, _, _) = sh(link as usize)?;
                for k in 0..(size as usize / 16) {
                    let so = offset as usize + k * 16;
                    let sname = cstr(
                        elf,
                        (str_off as usize).saturating_add(rd32(elf, so)? as usize),
                    );
                    symbols.insert(sname, rd32(elf, so + 4)?);
                }
            }
        }
        let sym_diff = |a: &str, b: &str| match (symbols.get(a), symbols.get(b)) {
            (Some(s), Some(e)) => e.saturating_sub(*s),
            _ => 0,
        };
        let name = meta
            .get("app_name")
            .cloned()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| {
                Error::InvalidInput(
                    "ELF has no ledger.app_name section (build it with a recent SDK)".into(),
                )
            })?;
        let areas = merge(segs);
        checked_end(&areas)?;
        Ok(Self {
            name,
            version: meta.get("app_version").cloned().filter(|v| !v.is_empty()),
            api_level: meta.get("api_level").and_then(|v| v.parse().ok()),
            flags: meta
                .get("app_flags")
                .and_then(|v| parse_num(v))
                .unwrap_or(0),
            target_id: meta.get("target_id").and_then(|v| parse_num(v)),
            data_size: sym_diff("_nvram_data", "_envram_data"),
            install_params_size: sym_diff("_install_parameters", "_einstall_parameters"),
            entry,
            areas,
        })
    }

    /// Parse an Intel HEX file; metadata must then be set by the caller
    /// (`name`, `flags`, `api_level`, `data_size`, `install_params_size`).
    pub fn from_ihex(text: &str, name: &str) -> Result<Self> {
        let mut segs = Vec::new();
        let mut base: u32 = 0;
        let mut entry = None;
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let raw = hex::decode(
                line.strip_prefix(':')
                    .ok_or_else(|| Error::InvalidInput(format!("hex line {}", n + 1)))?,
            )
            .map_err(|e| Error::InvalidInput(format!("hex line {}: {e}", n + 1)))?;
            if raw.len() < 5 || raw.len() != 5 + raw[0] as usize {
                return Err(Error::InvalidInput(format!(
                    "hex line {}: bad length",
                    n + 1
                )));
            }
            if raw.iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {
                return Err(Error::InvalidInput(format!(
                    "hex line {}: bad checksum",
                    n + 1
                )));
            }
            let len = raw[0] as usize;
            let addr = u16::from_be_bytes([raw[1], raw[2]]) as u32;
            let data = &raw[4..4 + len];
            match (raw[3], addr, data) {
                (0x00, _, _) => segs.push(Area {
                    address: base + addr,
                    data: data.to_vec(),
                }),
                (0x01, 0, []) => break,
                (0x02, 0, [a, b]) => base = u32::from(u16::from_be_bytes([*a, *b])) << 4,
                (0x03, 0, [a, b, c, d]) => {
                    let cs = u32::from(u16::from_be_bytes([*a, *b]));
                    let ip = u32::from(u16::from_be_bytes([*c, *d]));
                    entry = Some((cs << 4) + ip);
                }
                (0x04, 0, [a, b]) => base = u32::from(u16::from_be_bytes([*a, *b])) << 16,
                (0x05, 0, [a, b, c, d]) => entry = Some(u32::from_be_bytes([*a, *b, *c, *d])),
                _ => {
                    return Err(Error::InvalidInput(format!(
                        "hex line {}: invalid record",
                        n + 1
                    )));
                }
            }
        }
        let areas = merge(segs);
        checked_end(&areas)?;
        let min = areas.first().map(|a| a.address).unwrap_or(0);
        Ok(Self {
            name: name.to_string(),
            version: None,
            api_level: None,
            flags: 0,
            target_id: None,
            data_size: 0,
            install_params_size: 0,
            entry: entry.unwrap_or(min),
            areas,
        })
    }

    /// Lowest address of the image.
    pub fn min_address(&self) -> u32 {
        self.areas.first().map(|a| a.address).unwrap_or(0)
    }

    /// Size of the whole image (code + install params + data).
    pub fn image_size(&self) -> u32 {
        self.areas
            .last()
            .map(|a| a.address.saturating_add(a.data.len() as u32))
            .unwrap_or(0)
            .saturating_sub(self.min_address())
    }

    /// Code length declared to the device.
    pub fn code_length(&self) -> Result<u32> {
        let size = checked_end(&self.areas)? - self.min_address();
        size.checked_sub(self.data_size)
            .and_then(|n| n.checked_sub(self.install_params_size))
            .ok_or_else(|| {
                Error::InvalidInput("image smaller than its data + install params".into())
            })
    }

    /// `CREATE_APP` payload.
    pub fn create_app_params(&self) -> Result<Vec<u8>> {
        let mut d = Vec::new();
        if let Some(l) = self.api_level {
            d.push(l);
        }
        d.extend_from_slice(&self.code_length()?.to_be_bytes());
        d.extend_from_slice(&self.data_size.to_be_bytes());
        d.extend_from_slice(&self.install_params_size.to_be_bytes());
        d.extend_from_slice(&self.flags.to_be_bytes());
        d.extend_from_slice(&((self.entry.wrapping_sub(self.min_address())) | 1).to_be_bytes());
        Ok(d)
    }
}

impl AppImage {
    /// The install parameters block (TLVs at the end of the image).
    pub fn install_params(&self) -> Vec<u8> {
        let n = self.install_params_size.min(self.image_size());
        let start = self.min_address() + (self.image_size() - n);
        let mut params = vec![0; n as usize];
        for area in &self.areas {
            let skip = start.saturating_sub(area.address) as usize;
            if let Some(data) = area.data.get(skip..) {
                let offset = area.address.saturating_sub(start) as usize;
                params[offset..offset + data.len()].copy_from_slice(data);
            }
        }
        params
    }

    /// The icon from the install parameters (tag 3), if any.
    pub fn install_params_icon(&self) -> Option<Vec<u8>> {
        let p = self.install_params();
        let mut i = 0;
        while i + 2 <= p.len() {
            let tag = p[i];
            let (len, hdr) = match p[i + 1] {
                n if n < 0x80 => (n as usize, 2),
                0x81 => (*p.get(i + 2)? as usize, 3),
                0x82 => (
                    u16::from_be_bytes([*p.get(i + 2)?, *p.get(i + 3)?]) as usize,
                    4,
                ),
                _ => return None,
            };
            let v = p.get(i + hdr..i + hdr + len)?;
            if tag == 3 {
                return Some(v.to_vec());
            }
            i += hdr + len;
        }
        None
    }

    /// `CREATE_APP` payload for firmware before 1.4 (e.g. Nano S 1.3.x):
    /// whole length (code and data), flags, name, inline icon and a
    /// derivation restriction (`ff`: any curve, no path), then the version
    /// when known (as ledgerblue's `--appVersion`). Install parameters are
    /// not part of this layout and are left out.
    /// `reserve` extra bytes are declared after the image without being
    /// loaded.
    pub fn create_app_params_pre_1_4(&self, icon: &[u8], reserve: u32) -> Result<Vec<u8>> {
        if icon.len() > 255 || self.name.len() > 255 {
            return Err(Error::InvalidInput("app name or icon too long".into()));
        }
        self.code_length()?;
        let len = (self.image_size() - self.install_params_size)
            .checked_add(reserve)
            .ok_or_else(|| Error::InvalidInput("reserve too large".into()))?;
        let mut d = len.to_be_bytes().to_vec();
        d.extend_from_slice(&self.flags.to_be_bytes());
        d.push(self.name.len() as u8);
        d.extend_from_slice(self.name.as_bytes());
        d.push(icon.len() as u8);
        d.extend_from_slice(icon);
        d.extend_from_slice(&[0x01, 0xff]);
        if let Some(v) = self.version.as_deref().filter(|v| !v.is_empty()) {
            if v.len() > 32 {
                return Err(Error::InvalidInput("app version too long (32 max)".into()));
            }
            d.push(v.len() as u8);
            d.extend_from_slice(v.as_bytes());
        }
        Ok(d)
    }

    /// Firmware 1.4 and later, for an image without install parameters
    /// (e.g. from a HEX): append the TLV block ledgerblue's `loadApp --tlv`
    /// builds, right after the image: app name (tag 1), version (tag 2) when
    /// known, icon (tag 3) when given, derivation path (tag 4, `ff`: any
    /// curve, no path restriction). Images that already have install
    /// parameters are returned unchanged.
    pub fn with_default_install_params(&self, icon: Option<&[u8]>) -> Result<AppImage> {
        // `ff`: any curve, no path restriction.
        self.with_install_params(icon, &[0xff])
    }

    /// As [`with_default_install_params`], but with an explicit derivation
    /// restriction for tag 4 instead of the unrestricted `ff`. `derive` is the
    /// blob ledgerblue builds from `--curve`/`--path`: a curve-mask byte
    /// (secp256k1 `0x01`, secp256r1 `0x02`, ed25519 `0x04`, slip21 `0x08`,
    /// bls12381g1 `0x10`, bls12377g1 `0x20`, jubjub `0x40`; `0xff` for any)
    /// followed by each BIP-32 path as `count || u32be...`
    /// ([`crate::path::DerivationPath::encode`]). Lets HEX/legacy builds that
    /// carry no install parameters be loaded with the same path lock the
    /// original build declared. Images that already have install parameters
    /// are returned unchanged.
    pub fn with_install_params(&self, icon: Option<&[u8]>, derive: &[u8]) -> Result<AppImage> {
        if self.install_params_size > 0 {
            return Ok(self.clone());
        }
        if !self.data_size.is_multiple_of(64) {
            return Err(Error::InvalidInput(
                "data size must be a multiple of 64 to append install parameters".into(),
            ));
        }
        let mut p = tlv(0x01, self.name.as_bytes())?;
        if let Some(v) = self.version.as_deref().filter(|v| !v.is_empty()) {
            p.extend(tlv(0x02, v.as_bytes())?);
        }
        if let Some(i) = icon.filter(|i| !i.is_empty()) {
            p.extend(tlv(0x03, i)?);
        }
        p.extend(tlv(0x04, derive)?);
        let address = checked_end(&self.areas)?;
        address
            .checked_add(p.len() as u32)
            .ok_or_else(|| Error::InvalidInput("install parameters exceed address space".into()))?;
        let mut img = self.clone();
        img.install_params_size = p.len() as u32;
        img.areas.push(Area { address, data: p });
        img.areas = merge(img.areas);
        Ok(img)
    }

    /// Firmware 1.4 and later (and every newer model): the image with
    /// `reserve` more bytes of NVRAM data after its data, the install
    /// parameters moved after them. Code, data and install parameters each
    /// start on a flash page (`page`: [`reserve_page_size`]), per the SDK
    /// linker scripts, so `reserve` must be a multiple of it. The reserved
    /// bytes are not part of any area: they are not loaded.
    pub fn with_data_reserve(&self, reserve: u32, page: u32) -> Result<AppImage> {
        if page == 0 || !reserve.is_multiple_of(page) {
            return Err(Error::InvalidInput(format!(
                "reserve must be a multiple of the {page}-byte flash page"
            )));
        }
        self.code_length()?;
        let end = self.min_address() + self.image_size();
        let ip_start = end - self.install_params_size;
        let shift = |a: u32| {
            a.checked_add(reserve)
                .ok_or_else(|| Error::InvalidInput("reserve too large".into()))
        };
        shift(end)?;
        let mut areas = Vec::new();
        for a in &self.areas {
            let end = a.address + a.data.len() as u32;
            if end <= ip_start {
                areas.push(a.clone());
            } else if a.address >= ip_start {
                areas.push(Area {
                    address: shift(a.address)?,
                    data: a.data.clone(),
                });
            } else {
                let k = (ip_start - a.address) as usize;
                areas.push(Area {
                    address: a.address,
                    data: a.data[..k].to_vec(),
                });
                areas.push(Area {
                    address: shift(ip_start)?,
                    data: a.data[k..].to_vec(),
                });
            }
        }
        let mut img = self.clone();
        img.areas = areas;
        img.data_size = self
            .data_size
            .checked_add(reserve)
            .ok_or_else(|| Error::InvalidInput("reserve too large".into()))?;
        Ok(img)
    }

    /// The image without its install parameters block.
    fn without_install_params(&self) -> AppImage {
        let mut img = self.clone();
        let end = self.min_address() + self.image_size() - self.install_params_size;
        img.areas.retain(|a| a.address < end);
        for a in &mut img.areas {
            let max = (end - a.address) as usize;
            a.data.truncate(max);
        }
        img.install_params_size = 0;
        img
    }

    /// The image as loaded: `min_address..end`, gaps zero-filled.
    pub fn flat_image(&self) -> Vec<u8> {
        let min = self.min_address();
        let mut out = vec![0u8; self.image_size() as usize];
        for a in &self.areas {
            let o = (a.address - min) as usize;
            out[o..o + a.data.len()].copy_from_slice(&a.data);
        }
        out
    }

    // Hash sparse images without allocating a buffer the size of the gaps.
    fn hash_with_prefix(&self, prefix: &[u8]) -> Result<[u8; 32]> {
        use purecrypto::hash::{Digest, Sha256};
        checked_end(&self.areas)?;
        let mut hash = Sha256::new();
        hash.update(prefix);
        let mut pos = self.min_address();
        for area in &self.areas {
            let mut gap = (area.address - pos) as usize;
            while gap != 0 {
                let n = gap.min(4096);
                hash.update(&[0; 4096][..n]);
                gap -= n;
            }
            hash.update(&area.data);
            pos = area.address + area.data.len() as u32;
        }
        Ok(hash.finalize())
    }

    /// Application hash on firmware before 1.4: just `sha256(image bytes)`
    /// — neither the target id nor the CREATE_APP parameters are covered
    /// (per ledgerblue hexLoader.load: createappParams is None there, the
    /// target id is only hashed from 1.4 on).
    pub fn app_hash_pre_1_4(&self) -> Result<[u8; 32]> {
        self.code_length()?;
        self.without_install_params().hash_with_prefix(&[])
    }

    /// Application hash the device accumulates over a 1.4+ load and verifies
    /// the COMMIT signature against: `sha256([target_id] || CREATE_APP params
    /// || image)`. As ledgerblue's `hexLoader.load`, the target id (big-endian,
    /// followed by the — here empty — target version string) is part of the
    /// hash only when `target_id & 0xF > 3`; Nano S 1.4.x is `0x…3` and leaves
    /// it out, so signing it in gives the device a hash that never matches and
    /// COMMIT answers 0x6985.
    pub fn app_hash(&self, target_id: u32) -> Result<[u8; 32]> {
        let mut d = Vec::new();
        if target_id & 0xf > 3 {
            d.extend_from_slice(&target_id.to_be_bytes());
        }
        d.extend(self.create_app_params()?);
        self.hash_with_prefix(&d)
    }
}

/// Flash page size for a target id, which a 1.4+ reserve must be a multiple
/// of (512, the largest, when the model is unknown).
pub fn reserve_page_size(target_id: u32) -> u32 {
    crate::model::DeviceModel::from_target_id(target_id)
        .map(|m| m.flash_page_size())
        .unwrap_or(512)
}

/// BOLOS TLV (as ledgerblue `encodetlv`): tag, BER-style length, value.
fn tlv(tag: u8, v: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![tag];
    match v.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n if n < 0x10000 => {
            out.push(0x82);
            out.extend((n as u16).to_be_bytes());
        }
        _ => return Err(Error::InvalidInput("install parameter too long".into())),
    }
    out.extend_from_slice(v);
    Ok(out)
}

/// CRC-16/CCITT-FALSE, as checked by `SECUREINS_CRC`.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    for b in data {
        crc ^= (*b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Bytes per `LOAD` command (keeps the wrapped APDU within 255 bytes).
const LOAD_CHUNK: usize = 208;
/// The `LOAD` offset is 16 bits: segments are sent in 64 KiB windows.
const WINDOW: usize = 0x10000;

/// Install options.
#[derive(Default)]
pub struct InstallOptions<'a> {
    /// Delete an app with the same name first.
    pub replace: bool,
    /// Sign the app hash with this key (sent with `COMMIT`).
    pub signer: Option<&'a crate::scp::RootKey>,
    /// Icon for firmware before 1.4 (bitmap as `icon.py hexbitmaponly`);
    /// defaults to the icon of the install parameters.
    pub icon: Option<&'a [u8]>,
    /// Extra bytes declared in `CREATE_APP` but not loaded (experimental:
    /// contents are whatever the device leaves there). Before 1.4 they are
    /// added to the single length, after the image; from 1.4 on to the data
    /// length (a multiple of the flash page: 64 on Nano S, 256 on Nano X,
    /// 512 on newer models), before the install parameters (see
    /// [`AppImage::with_data_reserve`]). Without `reserve_pad`, a bare
    /// `SET_LOAD_OFFSET` to the reserved area's last byte is sent after the
    /// image.
    pub reserve: u32,
    /// Bytes actually loaded at the end of the reserved area
    /// (at most `reserve`).
    pub reserve_pad: u32,
    /// Pattern repeated over the reserve pad (zeros when unset).
    pub reserve_pad_pattern: Option<&'a [u8]>,
    /// Experimental: skip `FLUSH` after each window's `LOAD`s.
    pub no_flush: bool,
    /// Experimental: skip the per-window `CRC` check.
    pub no_crc: bool,
}

/// Install an app. See [`install_app_with`] for signing.
/// `on_progress(sent, total)` reports loaded bytes.
pub async fn install_app<T: Transport>(
    chan: &mut SecureChannel<'_, T>,
    image: &AppImage,
    replace: bool,
    on_progress: &mut dyn FnMut(usize, usize),
) -> Result<()> {
    install_app_with(
        chan,
        image,
        &InstallOptions {
            replace,
            ..Default::default()
        },
        on_progress,
    )
    .await
}

/// Validated data for an app install. The payload and hash can be previewed
/// without opening a device or changing its state.
pub struct PreparedInstall {
    /// Unencrypted CREATE_APP payload (without the instruction byte).
    pub create_params: Vec<u8>,
    /// Digest used for signing, when the target is known.
    pub app_hash: Option<[u8; 32]>,
    image: AppImage,
    commit: Vec<u8>,
    reserve_last: Option<u32>,
}

/// Validate a load and prepare all locally generated commands, including the
/// commit signature when requested. Pass the device target id when known.
/// With neither a device id nor an image target, preview the modern layout
/// without signing, hashing or checking target-specific reserve alignment.
pub fn prepare_install(
    image: &AppImage,
    target_id: Option<u32>,
    opts: &InstallOptions<'_>,
) -> Result<PreparedInstall> {
    if let (Some(t), Some(device)) = (image.target_id, target_id)
        && t != device
    {
        return Err(Error::InvalidInput(format!(
            "app built for target 0x{t:08x}, device is 0x{device:08x}"
        )));
    }
    let target = target_id.or(image.target_id);
    let pre_1_4 = target.is_some_and(crate::scp::is_pre_1_4);
    if image.name.is_empty() || image.name.len() > MAX_COMMAND_DATA - 1 {
        return Err(Error::InvalidInput("empty or oversized app name".into()));
    }
    let min = image.min_address();
    let code = image.code_length()?;
    if (image.entry & !1)
        .checked_sub(min)
        .is_none_or(|offset| offset >= code)
    {
        return Err(Error::InvalidInput("app entry point outside code".into()));
    }
    if opts.reserve_pad > opts.reserve {
        return Err(Error::InvalidInput(
            "reserve pad larger than reserve".into(),
        ));
    }
    if let Some(pattern) = opts.reserve_pad_pattern
        && (pattern.is_empty() || opts.reserve_pad == 0)
    {
        return Err(Error::InvalidInput(
            "reserve pad pattern needs a nonzero pad and nonempty pattern".into(),
        ));
    }

    let (mut prepared, create_params, reserve_end) = if pre_1_4 {
        let embedded = opts
            .icon
            .is_none()
            .then(|| image.install_params_icon())
            .flatten();
        let icon = opts.icon.or(embedded.as_deref()).unwrap_or_default();
        let create = image.create_app_params_pre_1_4(icon, opts.reserve)?;
        let stripped = image.without_install_params();
        let end = checked_end(&stripped.areas)?
            .checked_add(opts.reserve)
            .ok_or_else(|| Error::InvalidInput("reserve too large".into()))?;
        (stripped, create, end)
    } else {
        let mut img = image.with_default_install_params(opts.icon)?;
        if opts.reserve != 0 {
            let page = target.map(reserve_page_size).unwrap_or(1);
            img = img.with_data_reserve(opts.reserve, page)?;
        }
        let create = img.create_app_params()?;
        let end = checked_end(&img.areas)? - img.install_params_size;
        (img, create, end)
    };
    if create_params.len() > MAX_COMMAND_DATA {
        return Err(Error::InvalidInput("CREATE_APP parameters too long".into()));
    }
    let mut reserve_last = None;
    if opts.reserve_pad != 0 {
        let pattern = opts.reserve_pad_pattern.unwrap_or(&[0]);
        prepared.areas.push(Area {
            address: reserve_end - opts.reserve_pad,
            data: pattern
                .iter()
                .copied()
                .cycle()
                .take(opts.reserve_pad as usize)
                .collect(),
        });
        prepared.areas.sort_by_key(|a| a.address);
    } else if opts.reserve != 0 {
        reserve_last = Some(reserve_end - min - 1);
    }

    let app_hash = match target {
        Some(_) if pre_1_4 => Some(prepared.hash_with_prefix(&[])?),
        Some(id) => Some(prepared.app_hash(id)?),
        None => None,
    };
    let mut commit = if pre_1_4 {
        // Before 1.4 COMMIT also carries the entry offset.
        ((image.entry - min) | 1).to_be_bytes().to_vec()
    } else {
        Vec::new()
    };
    if let (Some(key), Some(hash)) = (opts.signer, app_hash) {
        let sig = key.sign_digest(&hash)?;
        commit.push(sig.len() as u8);
        commit.extend(sig);
    }
    Ok(PreparedInstall {
        create_params,
        app_hash,
        image: prepared,
        commit,
        reserve_last,
    })
}

/// Install an app with options (replace, signature). All layout, parameter
/// and signing checks run before deleting a previous installation.
pub async fn install_app_with<T: Transport>(
    chan: &mut SecureChannel<'_, T>,
    image: &AppImage,
    opts: &InstallOptions<'_>,
    on_progress: &mut dyn FnMut(usize, usize),
) -> Result<()> {
    let plan = prepare_install(image, Some(chan.version.target_id), opts)?;
    if opts.replace {
        use crate::apdu::StatusWord;
        match chan.delete_app(&image.name).await {
            Ok(())
            | Err(Error::Status(
                StatusWord::APP_NOT_FOUND | StatusWord::REFERENCED_DATA_NOT_FOUND,
            )) => {}
            Err(e) => return Err(e),
        }
    }
    chan.exchange(ins::CREATE_APP, &plan.create_params).await?;
    let min = plan.image.min_address();
    let areas = &plan.image.areas;
    let total: usize = areas.iter().map(|a| a.data.len()).sum();
    let mut sent = 0;
    for area in areas {
        for (w, window) in area.data.chunks(WINDOW).enumerate() {
            let base = area.address - min + (w * WINDOW) as u32;
            chan.exchange(ins::SET_LOAD_OFFSET, &base.to_be_bytes())
                .await?;
            for (c, chunk) in window.chunks(LOAD_CHUNK).enumerate() {
                let mut d = ((c * LOAD_CHUNK) as u16).to_be_bytes().to_vec();
                d.extend_from_slice(chunk);
                chan.exchange(ins::LOAD, &d).await?;
                sent += chunk.len();
                on_progress(sent, total);
            }
            if !opts.no_flush {
                chan.exchange(ins::FLUSH, &[]).await?;
            }
            if !opts.no_crc {
                let mut crc = vec![0, 0];
                crc.extend_from_slice(&(window.len() as u32).to_be_bytes());
                crc.extend_from_slice(&crc16(window).to_be_bytes());
                chan.exchange(ins::CRC, &crc).await?;
            }
        }
    }
    if let Some(last) = plan.reserve_last {
        chan.exchange(ins::SET_LOAD_OFFSET, &last.to_be_bytes())
            .await?;
    }
    chan.exchange(ins::COMMIT, &plan.commit).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc() {
        assert_eq!(crc16(b"123456789"), 0x29b1); // CRC-16/CCITT-FALSE check value
    }

    #[test]
    fn data_reserve() {
        // 128 bytes code, 64 bytes data, 16 bytes install params.
        let mut img = AppImage::from_ihex(":00000001FF\n", "x").unwrap();
        img.areas = vec![Area {
            address: 0x1000,
            data: (0..208u32).map(|i| i as u8).collect(),
        }];
        img.entry = 0x1000;
        img.data_size = 64;
        img.install_params_size = 16;
        assert!(img.with_data_reserve(100, 64).is_err());
        assert!(img.with_data_reserve(256, 512).is_err());
        let r = img.with_data_reserve(256, 64).unwrap();
        assert_eq!(r.code_length().unwrap(), 128);
        assert_eq!(r.data_size, 64 + 256);
        assert_eq!(r.image_size(), 208 + 256);
        assert_eq!(r.areas.len(), 2);
        assert_eq!(r.areas[0].address, 0x1000);
        assert_eq!(r.areas[0].data.len(), 192);
        assert_eq!(r.areas[1].address, 0x1000 + 192 + 256);
        assert_eq!(r.areas[1].data[0], 192);
        assert_eq!(r.install_params(), img.install_params());
    }

    #[test]
    fn default_install_params() {
        let mut img = AppImage::from_ihex(":00000001FF\n", "Flash Scan").unwrap();
        img.areas = vec![Area {
            address: 0x1000,
            data: vec![0xaa; 100],
        }];
        img.version = Some("1.0".into());
        let p = img.with_default_install_params(Some(&[1, 2])).unwrap();
        let want = [
            &[0x01, 10][..],
            b"Flash Scan",
            &[0x02, 3],
            b"1.0",
            &[0x03, 2, 1, 2],
            &[0x04, 1, 0xff],
        ]
        .concat();
        assert_eq!(p.install_params(), want);
        assert_eq!(p.install_params_size as usize, want.len());
        assert_eq!(p.code_length().unwrap(), 100);
        assert_eq!(p.areas.len(), 1);
        // Already there: unchanged.
        assert_eq!(p.with_default_install_params(None).unwrap(), p);
        assert_eq!(tlv(3, &[0; 200]).unwrap()[..3], [3, 0x81, 200]);
    }

    #[test]
    fn ihex() {
        let h = ":020000040004F6\n:10000000000102030405060708090A0B0C0D0E0F78\n:0400000500041235AC\n:00000001FF\n";
        let img = AppImage::from_ihex(h, "x").unwrap();
        assert_eq!(img.min_address(), 0x40000);
        assert_eq!(img.areas[0].data.len(), 16);
        assert_eq!(img.entry, 0x41235);
    }

    #[test]
    fn malformed_ihex_record_lengths() {
        for line in [
            ":00000002FE",
            ":00000004FC",
            ":00000005FB",
            ":0100000200FD",
            ":020000050000F9",
            ":03000004000000F9",
        ] {
            assert!(AppImage::from_ihex(line, "x").is_err(), "{line}");
        }
    }

    fn sample() -> AppImage {
        AppImage::from_ihex(":0400000000010203F6\n:00000001FF", "Test").unwrap()
    }

    #[test]
    fn preflight_rejects_invalid_layouts() {
        let opts = InstallOptions::default();
        for target in [None, Some(0x3110_0002), Some(0x3110_0004)] {
            let mut img = sample();
            img.data_size = u32::MAX;
            img.install_params_size = 2;
            assert!(prepare_install(&img, target, &opts).is_err());
            let mut img = sample();
            img.entry = 4;
            assert!(prepare_install(&img, target, &opts).is_err());
            let mut img = sample();
            img.areas.push(img.areas[0].clone());
            assert!(prepare_install(&img, target, &opts).is_err());
            let mut img = sample();
            img.areas[0].address = u32::MAX - 2;
            assert!(prepare_install(&img, target, &opts).is_err());
            let reserve = InstallOptions {
                reserve: u32::MAX,
                ..Default::default()
            };
            assert!(prepare_install(&sample(), target, &reserve).is_err());
        }
        let opts = InstallOptions {
            icon: Some(&[0; 230]),
            ..Default::default()
        };
        assert!(prepare_install(&sample(), Some(0x3110_0002), &opts).is_err());
    }

    #[test]
    fn preflight_hash_includes_pad_and_gaps() {
        let opts = InstallOptions {
            reserve: 512,
            reserve_pad: 3,
            reserve_pad_pattern: Some(&[0xaa, 0xbb]),
            ..Default::default()
        };
        for target in [0x3110_0002u32, 0x3110_0003, 0x3110_0004] {
            let plan = prepare_install(&sample(), Some(target), &opts).unwrap();
            let mut expected = Vec::new();
            if target & 15 > 3 {
                expected.extend(target.to_be_bytes());
            }
            if target & 15 > 2 {
                expected.extend(&plan.create_params);
            }
            expected.extend([0, 1, 2, 3]);
            expected.extend([0; 509]);
            expected.extend([0xaa, 0xbb, 0xaa]);
            if target & 15 > 2 {
                expected.extend(
                    sample()
                        .with_default_install_params(None)
                        .unwrap()
                        .install_params(),
                );
            }
            assert_eq!(plan.app_hash, Some(purecrypto::hash::sha256(&expected)));
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn invalid_replacement_sends_no_secure_commands() {
        use crate::transport::keyfile::KeyFileTransport;
        use crate::{Device, scp::RootKey};

        let ini = format!(
            "[device_key]\nd={}\n[certificate]\nheader=0102\n[signature]\nder=3045\n",
            "07".repeat(32)
        );
        let device = Device::new(KeyFileTransport::parse(&ini).unwrap());
        let host = RootKey::from_bytes(&[3u8; 32]).unwrap();
        let mut chan = SecureChannel::open(&device, &host, &mut |_| {})
            .await
            .unwrap();
        let img = sample();
        let opts = InstallOptions {
            replace: true,
            reserve: 512,
            reserve_pad: 513,
            ..Default::default()
        };
        assert!(
            install_app_with(&mut chan, &img, &opts, &mut |_, _| {})
                .await
                .is_err()
        );
        assert!(device.transport().take_firmware_stream().is_none());

        let opts = InstallOptions {
            reserve_pad: 1,
            reserve_pad_pattern: Some(&[]),
            ..opts
        };
        assert!(
            install_app_with(&mut chan, &img, &opts, &mut |_, _| {})
                .await
                .is_err()
        );
        assert!(device.transport().take_firmware_stream().is_none());

        let opts = InstallOptions {
            reserve_pad_pattern: Some(&[0x42]),
            signer: Some(&host),
            ..opts
        };
        let plan = prepare_install(&img, Some(chan.version.target_id), &opts).unwrap();
        install_app_with(&mut chan, &img, &opts, &mut |_, _| {})
            .await
            .unwrap();
        let stream = device.transport().take_firmware_stream().unwrap();
        assert!(stream.contains(&format!("CREATE_APP {}", hex::encode(plan.create_params))));
        assert!(stream.contains("LOAD 000042"));
        assert!(stream.contains("COMMIT"));
    }

    #[test]
    fn create_params() {
        let img = AppImage {
            name: "x".into(),
            version: None,
            api_level: Some(22),
            flags: 0x200,
            target_id: None,
            data_size: 64,
            install_params_size: 64,
            entry: 0xc0de0101,
            areas: vec![Area {
                address: 0xc0de0000,
                data: vec![0; 1024],
            }],
        };
        let p = img.create_app_params().unwrap();
        assert_eq!(p[0], 22);
        assert_eq!(&p[1..5], &(1024u32 - 128).to_be_bytes());
        assert_eq!(&p[17..21], &0x101u32.to_be_bytes());
    }
}
