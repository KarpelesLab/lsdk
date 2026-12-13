//! BIP-370 adapter. OutScript handles the shared BIP-174 fields and
//! finalization using a temporary v0 view. Keep the original v2 maps for
//! the app and signature insertion, including proprietary data and locktimes.

use std::collections::BTreeSet;

use outscript::BtcVarInt;
use outscript::psbt::{MAGIC, MAX_MAP_RECORDS, Psbt};

use super::{PsbtMap, PsbtV2Maps, ps_err, varint};
use crate::error::{Error, Result};

fn invalid(reason: &str) -> Error {
    Error::InvalidInput(format!("psbt v2: {reason}"))
}

fn compact(data: &mut &[u8]) -> Result<usize> {
    let (value, n) = BtcVarInt::decode(data).ok_or_else(|| invalid("missing CompactSize"))?;
    if n != value.len() {
        return Err(invalid("non-canonical CompactSize"));
    }
    *data = &data[n..];
    usize::try_from(value.0).map_err(|_| invalid("CompactSize out of range"))
}

fn take_bytes<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = compact(data)?;
    let (bytes, rest) = data
        .split_at_checked(len)
        .ok_or_else(|| invalid("truncated field"))?;
    *data = rest;
    Ok(bytes)
}

fn read_map(data: &mut &[u8], singleton: fn(u8) -> bool) -> Result<PsbtMap> {
    let mut keys = BTreeSet::new();
    let mut map = Vec::new();
    loop {
        let key = take_bytes(data)?;
        if key.is_empty() {
            return Ok(map);
        }
        if singleton(key[0]) && key.len() != 1 {
            return Err(invalid("unexpected key data"));
        }
        if !keys.insert(key) {
            return Err(invalid("duplicate key"));
        }
        if keys.len() > MAX_MAP_RECORDS {
            return Err(invalid("too many records"));
        }
        map.push((key.to_vec(), take_bytes(data)?.to_vec()));
    }
}

fn write_record(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    for field in [key, value] {
        out.extend(varint::encode(field.len() as u64));
        out.extend_from_slice(field);
    }
}

fn write_map(out: &mut Vec<u8>, map: &PsbtMap, skip: fn(u8) -> bool) {
    for (k, v) in map {
        if !skip(k[0]) {
            write_record(out, k, v);
        }
    }
    out.push(0);
}

// The fields that move into the unsigned transaction or disappear in v0.
fn global_v2(key: u8) -> bool {
    matches!(key, 0x02..=0x06 | 0xfb)
}

fn input_v2(key: u8) -> bool {
    matches!(key, 0x0e..=0x12)
}

fn output_v2(key: u8) -> bool {
    matches!(key, 0x03 | 0x04)
}

fn get(map: &PsbtMap, key: u8) -> Option<&[u8]> {
    map.iter()
        .find(|(k, _)| k == &[key])
        .map(|(_, v)| v.as_slice())
}

fn required(map: &PsbtMap, key: u8) -> Result<&[u8]> {
    get(map, key).ok_or_else(|| invalid(&format!("missing field 0x{key:02x}")))
}

fn fixed<const N: usize>(v: &[u8]) -> Result<[u8; N]> {
    v.try_into().map_err(|_| invalid("incorrect field size"))
}

fn number(map: &PsbtMap, key: u8) -> Result<Option<u32>> {
    get(map, key)
        .map(|v| fixed(v).map(u32::from_le_bytes))
        .transpose()
}

fn count(map: &PsbtMap, key: u8) -> Result<usize> {
    let mut v = required(map, key)?;
    let n = compact(&mut v)?;
    if !v.is_empty() {
        return Err(invalid("trailing bytes after count"));
    }
    Ok(n)
}

// Each input with a locktime requirement must support the chosen type.
// Prefer height when every constrained input supports both.
fn locktime(inputs: &[PsbtMap], fallback: u32) -> Result<u32> {
    let (mut height, mut time) = (Some(0), Some(0));
    for input in inputs {
        let t = number(input, 0x11)?;
        let h = number(input, 0x12)?;
        if t.is_none() && h.is_none() {
            continue;
        }
        if t.is_some_and(|v| v < 500_000_000) || h.is_some_and(|v| !(1..500_000_000).contains(&v)) {
            return Err(invalid("invalid required locktime"));
        }
        height = height.zip(h).map(|(a, b)| a.max(b));
        time = time.zip(t).map(|(a, b)| a.max(b));
    }
    match height.or(time) {
        Some(0) => Ok(fallback),
        Some(n) => Ok(n),
        None => Err(invalid("incompatible locktime requirements")),
    }
}

impl PsbtV2Maps {
    fn decode(mut data: &[u8]) -> Result<Self> {
        let global = read_map(&mut data, global_v2)?;
        if number(&global, 0xfb)? != Some(2) || get(&global, 0).is_some() {
            return Err(invalid("expected version 2 without unsigned transaction"));
        }
        if let Some(flags) = get(&global, 0x06) {
            fixed::<1>(flags)?;
        }
        let n_in = count(&global, 0x04)?;
        let n_out = count(&global, 0x05)?;
        // Never reserve memory based on unverified map counts.
        let mut inputs = Vec::new();
        let mut outputs = Vec::new();
        for _ in 0..n_in {
            inputs.push(read_map(&mut data, input_v2)?);
        }
        for _ in 0..n_out {
            outputs.push(read_map(&mut data, output_v2)?);
        }
        if !data.is_empty() {
            return Err(invalid("trailing data"));
        }
        Ok(Self {
            global,
            inputs,
            outputs,
        })
    }

    fn unsigned_tx(&self) -> Result<Vec<u8>> {
        let version = fixed::<4>(required(&self.global, 0x02)?)?;
        let fallback = number(&self.global, 0x03)?.unwrap_or_default();
        let mut tx = version.to_vec();
        tx.extend(varint::encode(self.inputs.len() as u64));
        for m in &self.inputs {
            // Previous txids are already in wire order.
            tx.extend(fixed::<32>(required(m, 0x0e)?)?);
            tx.extend(fixed::<4>(required(m, 0x0f)?)?);
            tx.push(0); // empty scriptSig
            tx.extend(number(m, 0x10)?.unwrap_or(u32::MAX).to_le_bytes());
        }
        tx.extend(varint::encode(self.outputs.len() as u64));
        for m in &self.outputs {
            tx.extend(fixed::<8>(required(m, 0x03)?)?);
            let script = required(m, 0x04)?;
            tx.extend(varint::encode(script.len() as u64));
            tx.extend_from_slice(script);
        }
        tx.extend(locktime(&self.inputs, fallback)?.to_le_bytes());
        Ok(tx)
    }

    fn validated_v0(&self) -> Result<Vec<u8>> {
        let mut out = MAGIC.to_vec();
        write_record(&mut out, &[0], &self.unsigned_tx()?);
        write_map(&mut out, &self.global, global_v2);
        for m in &self.inputs {
            write_map(&mut out, m, input_v2);
        }
        for m in &self.outputs {
            write_map(&mut out, m, output_v2);
        }
        Psbt::parse(&out).map_err(ps_err)?;
        Ok(out)
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for m in std::iter::once(&self.global)
            .chain(&self.inputs)
            .chain(&self.outputs)
        {
            write_map(&mut out, m, |_| false);
        }
        out
    }

    // Called after OutScript has validated the record against the v0 view.
    pub(super) fn insert(&mut self, input: usize, key: Vec<u8>, sig: Vec<u8>) -> Result<()> {
        let map = self
            .inputs
            .get_mut(input)
            .ok_or_else(|| invalid("bad input index"))?;
        let hash_type = if key[0] != 0x02 && sig.len() == 64 {
            0 // Taproot SIGHASH_DEFAULT
        } else {
            *sig.last().ok_or_else(|| invalid("empty signature"))?
        };
        set(map, key, sig)?;
        let mut flags = get(&self.global, 0x06).map_or(0, |v| v[0]);
        if hash_type & 0x80 == 0 {
            // without SIGHASH_ANYONECANPAY
            flags &= !1;
        }
        if hash_type & 0x1f != 2 {
            // without SIGHASH_NONE
            flags &= !2;
        }
        if hash_type & 0x1f == 3 {
            // SIGHASH_SINGLE
            flags |= 4;
        }
        if flags != 0 || get(&self.global, 0x06).is_some() {
            set(&mut self.global, vec![0x06], vec![flags])?;
        }
        Ok(())
    }
}

fn set(map: &mut PsbtMap, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
    if let Some((_, slot)) = map.iter_mut().find(|(k, _)| *k == key) {
        *slot = value;
    } else if map.len() >= MAX_MAP_RECORDS {
        return Err(invalid("too many records"));
    } else {
        map.push((key, value));
    }
    Ok(())
}

/// Parse either version. For v2, preserve all maps and supply a validated v0
/// view for OutScript's signature updater and finalizer.
pub(super) fn parse(bytes: &[u8]) -> Result<(std::borrow::Cow<'_, [u8]>, Option<PsbtV2Maps>)> {
    match Psbt::parse(bytes) {
        Ok(_) => Ok((bytes.into(), None)),
        Err(outscript::Error::UnsupportedPsbtVersion | outscript::Error::InvalidRecordKey) => {
            let maps = PsbtV2Maps::decode(&bytes[MAGIC.len()..])?;
            let v0 = maps.validated_v0()?;
            Ok((v0.into(), Some(maps)))
        }
        Err(e) => Err(ps_err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::btc::psbt::{PartialSignature, insert_signatures, v2_maps};

    // BIP 370, "PSBTv2 with required fields only".
    const REQUIRED: &str = concat!(
        "70736274ff01020402000000010401010105010201fb040200000000",
        "010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f040000000000",
        "0103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00",
        "0103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300"
    );

    #[test]
    fn required_fields_and_explicit_v0() {
        let bytes = hex::decode(REQUIRED).unwrap();
        let maps = v2_maps(&bytes).unwrap();
        assert_eq!(maps.encode(), bytes);
        let mut v0 = maps.validated_v0().unwrap();
        let tx = Psbt::parse(&v0).unwrap().unsigned_tx();
        assert_eq!(tx.locktime(), 0);
        assert_eq!(tx.inputs().next().unwrap().sequence, u32::MAX);
        assert_eq!(tx.outputs().next().unwrap().amount, 800_000_000);
        v0.splice(5..5, [1, 0xfb, 4, 0, 0, 0, 0]);
        let converted = v2_maps(&v0).unwrap();
        assert_eq!(
            converted.validated_v0().unwrap(),
            maps.validated_v0().unwrap()
        );
        assert_eq!(
            v2_maps(&converted.encode()).unwrap().global,
            converted.global
        );
    }

    #[test]
    fn malformed_v2_rejected() {
        let bytes = hex::decode(REQUIRED).unwrap();
        for n in 0..bytes.len() {
            assert!(v2_maps(&bytes[..n]).is_err());
        }
        for extra in [
            vec![1, 0, 0],                // v0 unsigned tx
            vec![1, 2, 4, 2, 0, 0, 0],    // duplicate tx version
            vec![2, 3, 1, 4, 0, 0, 0, 0], // fallback with key data
            vec![1, 6, 0],                // empty modifiable flags
            vec![0xfd, 1, 0, 6, 1, 0],    // non-canonical length
        ] {
            let mut bad = bytes.clone();
            bad.splice(5..5, extra);
            assert!(v2_maps(&bad).is_err());
        }
        let mut maps = v2_maps(&bytes).unwrap();
        maps.inputs[0].pop();
        assert!(v2_maps(&maps.encode()).is_err());
        let mut maps = v2_maps(&bytes).unwrap();
        set(&mut maps.global, vec![4], vec![0xfd, 1, 0]).unwrap();
        assert!(v2_maps(&maps.encode()).is_err());
        let mut maps = v2_maps(&bytes).unwrap();
        set(&mut maps.outputs[0], vec![3], vec![0; 7]).unwrap();
        assert!(v2_maps(&maps.encode()).is_err());
    }

    #[test]
    fn locktime_selection() {
        let time = (vec![0x11], 500_000_001u32.to_le_bytes().to_vec());
        let height = (vec![0x12], 100u32.to_le_bytes().to_vec());
        let both = vec![time.clone(), height.clone()];
        assert_eq!(locktime(&[vec![]], 99).unwrap(), 99);
        assert_eq!(locktime(&[both.clone(), vec![]], 99).unwrap(), 100);
        assert_eq!(
            locktime(&[both, vec![time.clone()]], 99).unwrap(),
            500_000_001
        );
        let higher = (vec![0x12], 101u32.to_le_bytes().to_vec());
        assert_eq!(
            locktime(&[vec![height.clone()], vec![higher]], 99).unwrap(),
            101
        );
        assert!(locktime(&[vec![time], vec![height]], 99).is_err());
        assert!(locktime(&[vec![(vec![0x12], vec![0; 4])]], 99).is_err());
    }

    #[test]
    fn signer_preserves_metadata_and_updates_modifiable_flags() {
        let mut maps = v2_maps(&hex::decode(REQUIRED).unwrap()).unwrap();
        maps.global.push((vec![6], vec![3]));
        let custom = (vec![0xfc, 1, b'x', 0], vec![42]);
        maps.inputs[0].push(custom.clone());
        for (hash_type, expected) in [(0x01, 0), (0x82, 3), (0x03, 4), (0x83, 5)] {
            let sig = PartialSignature::Schnorr {
                input: 0,
                pubkey: "02".repeat(32),
                leaf_hash: None,
                signature: format!("{}{hash_type:02x}", "01".repeat(64)),
            };
            let signed = insert_signatures(&maps.encode(), &[sig]).unwrap();
            let out = v2_maps(&signed).unwrap();
            assert!(out.inputs[0].contains(&custom));
            assert_eq!(get(&out.global, 6), Some([expected].as_slice()));
        }
    }
}
