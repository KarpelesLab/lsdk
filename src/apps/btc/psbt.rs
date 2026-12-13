//! PSBT helpers: v0 to v2 maps for the app, building, and signature insertion.
//!
//! BIP-174 records and finalization use [`outscript::psbt::Psbt`]. The
//! BIP-370 adapter retains v2 metadata when inserting device signatures.

mod v2;

use outscript::btctx::{BtcTx, BtcTxInput};
use outscript::psbt::Psbt;

use super::bip32::{Xpub, hash160};
use super::varint;
use super::wallet::AddressType;
use crate::error::{Error, Result};

pub type PsbtMap = Vec<(Vec<u8>, Vec<u8>)>;

fn ps_err(e: outscript::Error) -> Error {
    Error::InvalidInput(format!("psbt: {e:?}"))
}

/// The global / input / output maps in PSBTv2 form, as the app wants them.
pub struct PsbtV2Maps {
    pub global: PsbtMap,
    pub inputs: Vec<PsbtMap>,
    pub outputs: Vec<PsbtMap>,
}

/// Convert a (v0 or v2) PSBT to v2 maps.
pub fn v2_maps(bytes: &[u8]) -> Result<PsbtV2Maps> {
    let (v0, maps) = v2::parse(bytes)?;
    if let Some(maps) = maps {
        return Ok(maps);
    }
    let psbt = Psbt::parse(&v0).map_err(ps_err)?;
    let collect = |m: outscript::psbt::Map<'_>| -> PsbtMap {
        m.records()
            .map(|r| (r.key.to_vec(), r.value.to_vec()))
            .collect()
    };
    let mut global = collect(psbt.global());
    let mut inputs: Vec<PsbtMap> = psbt.inputs().map(|i| collect(i.map())).collect();
    let mut outputs: Vec<PsbtMap> = psbt.outputs().map(|o| collect(o.map())).collect();
    let tx = psbt.unsigned_tx();
    // Replace an explicit version-zero record as well as the unsigned tx.
    global.retain(|(k, _)| !matches!(k.as_slice(), [0x00] | [0xfb]));
    // OutScript has already rejected all v2-only fields in this v0 PSBT.
    global.extend([
        (vec![0x02], tx.version().to_le_bytes().to_vec()),
        (vec![0x03], tx.locktime().to_le_bytes().to_vec()),
        (vec![0x04], varint::encode(tx.input_count() as u64)),
        (vec![0x05], varint::encode(tx.output_count() as u64)),
        (vec![0xfb], 2u32.to_le_bytes().to_vec()),
    ]);
    for (m, txin) in inputs.iter_mut().zip(tx.inputs()) {
        let mut txid = txin.txid;
        txid.reverse(); // internal byte order
        m.push((vec![0x0e], txid.to_vec()));
        m.push((vec![0x0f], txin.vout.to_le_bytes().to_vec()));
        m.push((vec![0x10], txin.sequence.to_le_bytes().to_vec()));
    }
    for (m, txout) in outputs.iter_mut().zip(tx.outputs()) {
        m.push((vec![0x03], txout.amount.to_le_bytes().to_vec()));
        m.push((vec![0x04], txout.script.to_vec()));
    }
    Ok(PsbtV2Maps {
        global,
        inputs,
        outputs,
    })
}

/// A signature produced by the app for one input.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase", tag = "kind"))]
pub enum PartialSignature {
    /// ECDSA: compressed pubkey and DER signature (with sighash byte).
    Ecdsa {
        input: usize,
        pubkey: String,
        signature: String,
    },
    /// Schnorr (taproot): x-only key, optional leaf hash, 64/65 byte signature.
    Schnorr {
        input: usize,
        pubkey: String,
        leaf_hash: Option<String>,
        signature: String,
    },
    /// Other yielded objects (MuSig2 nonces / partial signatures), raw.
    Other { input: usize, data: String },
}

/// Parse one yielded value of `SIGN_PSBT`.
pub fn parse_yielded(data: &[u8]) -> Result<PartialSignature> {
    let (tag, n) =
        varint::decode(data).ok_or_else(|| Error::InvalidResponse("bad yield".into()))?;
    if tag == 0xffff_ffff || tag == 0xffff_fffe {
        let (input, m) =
            varint::decode(&data[n..]).ok_or_else(|| Error::InvalidResponse("bad yield".into()))?;
        return Ok(PartialSignature::Other {
            input: input as usize,
            data: hex::encode(&data[n + m..]),
        });
    }
    let input = tag as usize;
    let rest = &data[n..];
    let (&aug, rest) = rest
        .split_first()
        .ok_or_else(|| Error::InvalidResponse("bad yield".into()))?;
    let aug = aug as usize;
    if aug >= rest.len() {
        return Err(Error::InvalidResponse("bad key augment length".into()));
    }
    let (key, sig) = rest.split_at(aug);
    Ok(match aug {
        64 => PartialSignature::Schnorr {
            input,
            pubkey: hex::encode(&key[..32]),
            leaf_hash: Some(hex::encode(&key[32..])),
            signature: hex::encode(sig),
        },
        32 => PartialSignature::Schnorr {
            input,
            pubkey: hex::encode(key),
            leaf_hash: None,
            signature: hex::encode(sig),
        },
        _ => PartialSignature::Ecdsa {
            input,
            pubkey: hex::encode(key),
            signature: hex::encode(sig),
        },
    })
}

/// Insert signatures into a PSBT (`PSBT_IN_PARTIAL_SIG`, `PSBT_IN_TAP_KEY_SIG`,
/// `PSBT_IN_TAP_SCRIPT_SIG`). Preserves the PSBT version and updates the
/// BIP-370 transaction modification flags for newly signed v2 inputs.
pub fn insert_signatures(psbt: &[u8], sigs: &[PartialSignature]) -> Result<Vec<u8>> {
    let (v0, mut maps) = v2::parse(psbt)?;
    let mut cur = v0.into_owned();
    let decode = |s: &str| {
        hex::decode(s).map_err(|_| Error::InvalidInput("invalid signature record hex".into()))
    };
    for s in sigs {
        let (input, key, value) = match s {
            PartialSignature::Ecdsa {
                input,
                pubkey,
                signature,
            } => {
                let mut k = vec![0x02];
                k.extend(decode(pubkey)?);
                (*input, k, decode(signature)?)
            }
            PartialSignature::Schnorr {
                input,
                pubkey,
                leaf_hash: None,
                signature,
            } => {
                let _ = pubkey;
                (*input, vec![0x13], decode(signature)?)
            }
            PartialSignature::Schnorr {
                input,
                pubkey,
                leaf_hash: Some(leaf),
                signature,
            } => {
                let mut k = vec![0x14];
                k.extend(decode(pubkey)?);
                k.extend(decode(leaf)?);
                (*input, k, decode(signature)?)
            }
            PartialSignature::Other { .. } => continue,
        };
        cur = Psbt::parse(&cur)
            .map_err(ps_err)?
            .set_input_record_to_vec(input, &key, &value)
            .map_err(ps_err)?;
        if let Some(maps) = &mut maps {
            maps.insert(input, key, value)?;
        }
    }
    Ok(maps.map_or(cur, |m| m.encode()))
}

/// Finalize every input and extract the network transaction.
pub fn finalize_and_extract(psbt: &[u8]) -> Result<Vec<u8>> {
    let (v0, _) = v2::parse(psbt)?;
    let (fin, _) = Psbt::parse(&v0)
        .map_err(ps_err)?
        .finalize_to_vec()
        .map_err(ps_err)?;
    Psbt::parse(&fin)
        .map_err(ps_err)?
        .extract_tx_to_vec()
        .map_err(ps_err)
}

/// A coin to spend.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Utxo {
    /// Txid in display (big endian) hex.
    pub txid: String,
    pub vout: u32,
    /// Amount in satoshis.
    pub amount: u64,
    /// `0` = receive, `1` = change.
    pub change: u32,
    /// Address index.
    pub index: u32,
    /// Full previous transaction (hex), recommended for non-taproot inputs.
    #[cfg_attr(feature = "serde", serde(default))]
    pub prev_tx: Option<String>,
}

/// A payment output.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize))]
pub struct Payment {
    pub address: String,
    pub amount: u64,
}

/// What to build.
#[derive(Clone, Debug)]
pub struct SpendRequest<'a> {
    pub kind: AddressType,
    pub testnet: bool,
    pub master_fingerprint: [u8; 4],
    /// Account path, e.g. `m/84'/0'/0'`.
    pub account_path: &'a [u32],
    /// Account xpub (at `account_path`).
    pub account_xpub: &'a Xpub,
    pub utxos: &'a [Utxo],
    pub payments: &'a [Payment],
    /// Change output `(index, amount)` on the internal chain, if any.
    pub change: Option<(u32, u64)>,
    /// Signal RBF.
    pub rbf: bool,
}

fn network(testnet: bool) -> &'static str {
    if testnet {
        "bitcoin-testnet"
    } else {
        "bitcoin"
    }
}

/// Script and address of the account key at `change/index`.
pub fn derive_script(
    xpub: &Xpub,
    kind: AddressType,
    testnet: bool,
    change: u32,
    index: u32,
) -> Result<(Vec<u8>, String, [u8; 33])> {
    if change > 1 {
        return Err(Error::InvalidInput(
            "expected receive (0) or change (1)".into(),
        ));
    }
    let child = xpub.derive_path(&[change, index])?;
    let pk = outscript::crypto::secp256k1::SecpPublicKey::from_sec1(&child.public_key)
        .map_err(|_| Error::App("bad derived key".into()))?;
    let s = outscript::Script::new(pk);
    let fmt = kind.script_format();
    let script = s.generate(fmt).map_err(|e| Error::App(format!("{e:?}")))?;
    let addr = s
        .address(fmt, &[network(testnet)])
        .map_err(|e| Error::App(format!("{e:?}")))?;
    Ok((script, addr, child.public_key))
}

fn derivation_value(fpr: [u8; 4], path: &[u32]) -> Vec<u8> {
    let mut v = fpr.to_vec();
    for c in path {
        v.extend_from_slice(&c.to_le_bytes());
    }
    v
}

// P2SH-P2WPKH spends reveal the inner witness program as their redeem script.
fn nested_redeem(pk: &[u8; 33]) -> [u8; 22] {
    let mut program = [0; 22];
    program[1] = 20;
    program[2..].copy_from_slice(&hash160(pk));
    program
}

/// Build an unsigned PSBT (v0) with the UTXO and BIP-32 information the app needs.
///
/// Supplied previous transactions must match the outpoint, amount and derived
/// script. For witness-only inputs, verify amounts with a trusted source.
pub fn build_psbt(req: &SpendRequest<'_>) -> Result<Vec<u8>> {
    if req.utxos.is_empty() {
        return Err(Error::InvalidInput("no inputs".into()));
    }
    if req.payments.is_empty() && req.change.is_none() {
        return Err(Error::InvalidInput("no outputs".into()));
    }
    let input: u128 = req.utxos.iter().map(|u| u128::from(u.amount)).sum();
    let output = req
        .payments
        .iter()
        .map(|p| u128::from(p.amount))
        .sum::<u128>()
        + u128::from(req.change.map_or(0, |(_, amount)| amount));
    if input > 21_000_000 * 100_000_000 || output > input {
        return Err(Error::InvalidInput("invalid input or output total".into()));
    }
    let mut tx = BtcTx {
        version: 2,
        ..Default::default()
    };
    let sequence = if req.rbf { 0xffff_fffd } else { 0xffff_ffff };
    let mut outpoints = std::collections::HashSet::new();
    for u in req.utxos {
        let raw = hex::decode(&u.txid)
            .map_err(|_| Error::InvalidInput(format!("bad txid {}", u.txid)))?;
        let txid: [u8; 32] = raw
            .try_into()
            .map_err(|_| Error::InvalidInput(format!("bad txid {}", u.txid)))?;
        if !outpoints.insert((txid, u.vout)) {
            return Err(Error::InvalidInput("duplicate input".into()));
        }
        tx.inputs.push(BtcTxInput {
            txid,
            vout: u.vout,
            sequence,
            ..Default::default()
        });
    }
    for p in req.payments {
        tx.add_net_output(network(req.testnet), &p.address, p.amount)
            .map_err(|e| Error::InvalidInput(format!("{}: {e:?}", p.address)))?;
    }
    let change_out = match req.change {
        Some((index, amount)) => {
            let (_, addr, pk) = derive_script(req.account_xpub, req.kind, req.testnet, 1, index)?;
            tx.add_net_output(network(req.testnet), &addr, amount)
                .map_err(|e| Error::App(format!("{e:?}")))?;
            Some((tx.outputs.len() - 1, index, pk))
        }
        None => None,
    };
    let mut psbt = tx.to_psbt().map_err(ps_err)?;
    let is_tap = req.kind == AddressType::Taproot;
    for (i, u) in req.utxos.iter().enumerate() {
        let (script, _, pk) =
            derive_script(req.account_xpub, req.kind, req.testnet, u.change, u.index)?;
        let mut path = req.account_path.to_vec();
        path.extend_from_slice(&[u.change, u.index]);
        if let Some(prev) = &u.prev_tx {
            let prev =
                hex::decode(prev).map_err(|_| Error::InvalidInput("bad prev tx hex".into()))?;
            psbt = Psbt::parse(&psbt)
                .map_err(ps_err)?
                .set_input_record_to_vec(i, &[0x00], &prev)
                .map_err(ps_err)?;
            let spent = Psbt::parse(&psbt)
                .map_err(ps_err)?
                .utxo(i)
                .map_err(ps_err)?;
            if spent.amount != u.amount || spent.script != script {
                return Err(Error::InvalidInput(format!(
                    "input {i} does not match previous output"
                )));
            }
        } else if req.kind == AddressType::Legacy {
            return Err(Error::InvalidInput(
                "legacy inputs need the previous transaction".into(),
            ));
        }
        if req.kind != AddressType::Legacy {
            psbt = Psbt::parse(&psbt)
                .map_err(ps_err)?
                .set_witness_utxo_to_vec(i, u.amount, &script)
                .map_err(ps_err)?;
        }
        if req.kind == AddressType::NestedSegwit {
            psbt = Psbt::parse(&psbt)
                .map_err(ps_err)?
                .set_input_record_to_vec(i, &[0x04], &nested_redeem(&pk))
                .map_err(ps_err)?;
        }
        let p = Psbt::parse(&psbt).map_err(ps_err)?;
        psbt = if is_tap {
            let mut key = vec![0x16];
            key.extend_from_slice(&pk[1..]);
            let mut v = varint::encode(0);
            v.extend(derivation_value(req.master_fingerprint, &path));
            let tmp = p.set_input_record_to_vec(i, &key, &v).map_err(ps_err)?;
            Psbt::parse(&tmp)
                .map_err(ps_err)?
                .set_input_record_to_vec(i, &[0x17], &pk[1..])
                .map_err(ps_err)?
        } else {
            p.add_input_bip32_derivation_to_vec(i, &pk, req.master_fingerprint, &path)
                .map_err(ps_err)?
        };
    }
    if let Some((out_idx, index, pk)) = change_out {
        let mut path = req.account_path.to_vec();
        path.extend_from_slice(&[1, index]);
        if req.kind == AddressType::NestedSegwit {
            psbt = Psbt::parse(&psbt)
                .map_err(ps_err)?
                .set_output_record_to_vec(out_idx, &[0x00], &nested_redeem(&pk))
                .map_err(ps_err)?;
        }
        let p = Psbt::parse(&psbt).map_err(ps_err)?;
        psbt = if is_tap {
            let mut key = vec![0x07];
            key.extend_from_slice(&pk[1..]);
            let mut v = varint::encode(0);
            v.extend(derivation_value(req.master_fingerprint, &path));
            let tmp = p
                .set_output_record_to_vec(out_idx, &key, &v)
                .map_err(ps_err)?;
            Psbt::parse(&tmp)
                .map_err(ps_err)?
                .set_output_record_to_vec(out_idx, &[0x05], &pk[1..])
                .map_err(ps_err)?
        } else {
            let mut key = vec![0x02];
            key.extend_from_slice(&pk);
            p.set_output_record_to_vec(
                out_idx,
                &key,
                &derivation_value(req.master_fingerprint, &path),
            )
            .map_err(ps_err)?
        };
    }
    Ok(psbt)
}

/// Rough virtual size estimate to compute fees.
pub fn estimate_vsize(kind: AddressType, n_inputs: usize, n_outputs: usize) -> u64 {
    let (input, output) = match kind {
        AddressType::Legacy => (148.0, 34.0),
        AddressType::NestedSegwit => (91.0, 32.0),
        AddressType::NativeSegwit => (68.0, 31.0),
        AddressType::Taproot => (57.5, 43.0),
    };
    (10.5 + input * n_inputs as f64 + output * n_outputs as f64).ceil() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic account (private key [1; 32], chain code [22; 32]) and its
    // private child at /0/3. No wallet or hardware is needed for these tests.
    const XPUB: &str = "xpub6BemYiVNp19ZzMN2SN53miALayRQtTvr24SRp6vHknxVZyV56nT9pcSoBVQ7KZ3jvo6wT4b9jxpuKeNCKLQsDn8jbJyZdUc6sioHdPpCFqD";
    const CHILD: [u8; 32] = [
        229, 222, 243, 134, 149, 179, 130, 183, 255, 232, 82, 98, 186, 79, 110, 195, 184, 102, 12,
        171, 31, 198, 44, 86, 224, 43, 253, 90, 174, 16, 101, 85,
    ];

    #[test]
    fn build_sign_and_finalize() {
        use outscript::{btcscript, crypto::secp256k1::SecpPrivateKey};
        let sk = SecpPrivateKey::from_bytes(&CHILD).unwrap();
        let xpub = Xpub::parse(XPUB).unwrap();
        for kind in [
            AddressType::Legacy,
            AddressType::NativeSegwit,
            AddressType::Taproot,
            AddressType::NestedSegwit,
        ] {
            let (_, dest, _) = derive_script(&xpub, kind, false, 0, 7).unwrap();
            let (_, origin, _) = derive_script(&xpub, kind, false, 0, 3).unwrap();
            let mut prev = BtcTx {
                version: 2,
                inputs: vec![BtcTxInput::default()],
                ..Default::default()
            };
            prev.add_net_output("bitcoin", &origin, 50_000).unwrap();
            let utxos = [Utxo {
                txid: hex::encode(prev.hash()),
                vout: 0,
                amount: 50_000,
                change: 0,
                index: 3,
                prev_tx: (kind != AddressType::Taproot).then(|| hex::encode(prev.bytes())),
            }];
            let payments = [Payment {
                address: dest,
                amount: 20_000,
            }];
            let path = kind.account_path(false, 0);
            let req = SpendRequest {
                kind,
                testnet: false,
                master_fingerprint: [1, 2, 3, 4],
                account_path: path.components(),
                account_xpub: &xpub,
                utxos: &utxos,
                payments: &payments,
                change: Some((0, 29_000)),
                rbf: true,
            };
            let psbt = build_psbt(&req).unwrap();
            let maps = v2_maps(&psbt).unwrap();
            assert_eq!(maps.inputs.len(), 1);
            assert_eq!(maps.outputs.len(), 2);
            let txid = maps.inputs[0].iter().find(|(k, _)| k == &[0x0e]).unwrap();
            let mut expected = prev.hash();
            expected.reverse();
            assert_eq!(txid.1, expected);
            let tap = kind == AddressType::Taproot;
            assert!(
                maps.inputs[0]
                    .iter()
                    .any(|(k, _)| k[0] == if tap { 0x16 } else { 0x06 })
            );
            assert!(
                maps.outputs[1]
                    .iter()
                    .any(|(k, _)| k[0] == if tap { 0x07 } else { 0x02 })
            );
            let unsigned = Psbt::parse(&psbt).unwrap();
            if kind == AddressType::NestedSegwit {
                let (redeem, _, _) =
                    derive_script(&xpub, AddressType::NativeSegwit, false, 1, 0).unwrap();
                assert_eq!(
                    unsigned.output(1).unwrap().map().get_type(0),
                    Some(redeem.as_slice())
                );
            }
            let signed = unsigned.sign_input_to_vec(0, &sk).unwrap();
            let raw = finalize_and_extract(&signed).unwrap();
            // Simulate the app yielding the locally generated signature.
            // Inserting it into either PSBT version must yield the same tx.
            let sig = Psbt::parse(&signed)
                .unwrap()
                .input(0)
                .unwrap()
                .map()
                .records_of(if tap { 0x13 } else { 0x02 })
                .next()
                .unwrap();
            let mut data = vec![0];
            let pk = sk.public_key().serialize_compressed();
            let key = if tap { &pk[1..] } else { &pk[..] };
            data.push(key.len() as u8);
            data.extend(key);
            data.extend(sig.value);
            let sigs = [parse_yielded(&data).unwrap()];
            for bytes in [&psbt, &maps.encode()] {
                let updated = insert_signatures(bytes, &sigs).unwrap();
                assert_eq!(finalize_and_extract(&updated).unwrap(), raw);
            }
            let tx = BtcTx::from_bytes(&raw).unwrap();
            let spent = unsigned.utxo(0).unwrap();
            tx.with_raw(|t| {
                btcscript::verify_tx(t, &[spent], btcscript::STANDARD_SCRIPT_VERIFY_FLAGS)
            })
            .unwrap();

            let mut altered = utxos.clone();
            altered[0].amount += 1;
            if !tap {
                assert!(
                    build_psbt(&SpendRequest {
                        utxos: &altered,
                        ..req.clone()
                    })
                    .is_err()
                );
            }
            assert!(
                build_psbt(&SpendRequest {
                    change: Some((0, 31_000)),
                    ..req.clone()
                })
                .is_err()
            );
            assert!(
                build_psbt(&SpendRequest {
                    utxos: &[utxos[0].clone(), utxos[0].clone()],
                    ..req
                })
                .is_err()
            );
        }
    }

    #[test]
    fn yielded() {
        let mut y = vec![0x00, 33];
        y.extend_from_slice(&[2; 33]);
        y.extend_from_slice(&[0x30, 0x01, 0x01]);
        assert!(matches!(
            parse_yielded(&y).unwrap(),
            PartialSignature::Ecdsa { input: 0, .. }
        ));
        let mut y = vec![0x01, 32];
        y.extend_from_slice(&[2; 32]);
        y.extend_from_slice(&[9; 64]);
        assert!(matches!(
            parse_yielded(&y).unwrap(),
            PartialSignature::Schnorr {
                input: 1,
                leaf_hash: None,
                ..
            }
        ));
    }
}
