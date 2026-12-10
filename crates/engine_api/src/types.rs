use flux_profiler::timed;
use hex_simd::Out;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use silver_common::{
    ForkName, FrameOut, PayloadFrame,
    ssz_hash_gloas::RequestsLayout,
    ssz_view::{
        BEACON_BLOCK_BODY_FIXED, BYTES_PER_BLOB, BeaconBlockBodyFuluView,
        ExecutionPayloadEnvelopeView, ExecutionPayloadView, NUMBER_OF_COLUMNS,
        SIGNED_BEACON_BLOCK_MIN, SignedBeaconBlockView, SignedExecutionPayloadEnvelopeView,
    },
};
use simd_json::{
    prelude::{TypedScalarValue, ValueAsScalar, ValueIntoString},
    value::tape::{Array as TapeArray, Value as TapeValue},
};

pub type B256 = [u8; 32];
pub type ExecutionAddress = [u8; 20];

// Engine API wire-format helpers: binary ↔ "0x<hex>" JSON.
// Each submodule is a serde `with` target.
mod wire {
    use super::*;

    fn decode_hex_into<const N: usize>(s: &str) -> Result<[u8; N], String> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let mut out = [0u8; N];
        hex::decode_to_slice(s, &mut out).map_err(|e| e.to_string())?;
        Ok(out)
    }

    // 32-byte hash/root ↔ "0x<64 hex>"
    pub mod b256 {
        use super::*;
        pub fn serialize<S: Serializer>(v: &B256, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&format!("0x{}", hex::encode(v)))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<B256, D::Error> {
            decode_hex_into::<32>(&String::deserialize(d)?).map_err(serde::de::Error::custom)
        }
    }

    // Option<B256>: null or "0x<64 hex>"
    pub mod opt_b256 {
        use super::*;
        pub fn serialize<S: Serializer>(v: &Option<B256>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(b) => s.serialize_str(&format!("0x{}", hex::encode(b))),
                None => s.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<B256>, D::Error> {
            match Option::<String>::deserialize(d)? {
                None => Ok(None),
                Some(s) => decode_hex_into::<32>(&s).map(Some).map_err(serde::de::Error::custom),
            }
        }
    }

    // 20-byte execution address ↔ "0x<40 hex>"
    pub mod addr {
        use super::*;
        pub fn serialize<S: Serializer>(v: &ExecutionAddress, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&format!("0x{}", hex::encode(v)))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ExecutionAddress, D::Error> {
            decode_hex_into::<20>(&String::deserialize(d)?).map_err(serde::de::Error::custom)
        }
    }

    // u64 ↔ Ethereum QUANTITY ("0x0", "0x1a", ...)
    pub mod quantity {
        use super::*;
        pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&format!("0x{:x}", v))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
            let s = String::deserialize(d)?;
            let s = s.strip_prefix("0x").unwrap_or(&s);
            u64::from_str_radix(s, 16).map_err(serde::de::Error::custom)
        }
    }

    // Option<[u8; 8]> ↔ null or "0x<16 hex>" (payloadId)
    pub mod opt_payload_id {
        use super::*;
        pub fn serialize<S: Serializer>(v: &Option<[u8; 8]>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(b) => s.serialize_str(&format!("0x{}", hex::encode(b))),
                None => s.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 8]>, D::Error> {
            match Option::<String>::deserialize(d)? {
                None => Ok(None),
                Some(s) => decode_hex_into::<8>(&s).map(Some).map_err(serde::de::Error::custom),
            }
        }
    }
}

// --- forkchoiceUpdated ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForkchoiceState {
    #[serde(with = "wire::b256")]
    pub head_block_hash: B256,
    #[serde(with = "wire::b256")]
    pub safe_block_hash: B256,
    #[serde(with = "wire::b256")]
    pub finalized_block_hash: B256,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadAttributesV3 {
    #[serde(with = "wire::quantity")]
    pub timestamp: u64,
    #[serde(with = "wire::b256")]
    pub prev_randao: B256,
    #[serde(with = "wire::addr")]
    pub suggested_fee_recipient: ExecutionAddress,
    pub withdrawals: Vec<Withdrawal>,
    #[serde(with = "wire::b256")]
    pub parent_beacon_block_root: B256,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadAttributesV4 {
    #[serde(flatten)]
    pub base: PayloadAttributesV3,
    #[serde(with = "wire::quantity")]
    pub slot_number: u64,
    #[serde(with = "wire::quantity")]
    pub target_gas_limit: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum PayloadAttributes {
    V3(PayloadAttributesV3),
    V4(PayloadAttributesV4),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForkchoiceUpdatedResult {
    pub payload_status: PayloadStatus,
    #[serde(with = "wire::opt_payload_id")]
    pub payload_id: Option<[u8; 8]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadStatus {
    pub status: String,
    #[serde(with = "wire::opt_b256")]
    pub latest_valid_hash: Option<B256>,
    pub validation_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Withdrawal {
    #[serde(with = "wire::quantity")]
    pub index: u64,
    #[serde(with = "wire::quantity")]
    pub validator_index: u64,
    #[serde(with = "wire::addr")]
    pub address: ExecutionAddress,
    #[serde(with = "wire::quantity")]
    pub amount: u64,
}

const PAYLOAD_FIXED_LEN: usize = 528;
const PAYLOAD_FIXED_LEN_GLOAS: usize = 540;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn append_hex(bytes: &[u8], out: &mut Vec<u8>) {
    let base = out.len();
    out.resize(base + bytes.len() * 2, 0);
    hex::encode_to_slice(bytes, &mut out[base..]).expect("hex encode_to_slice");
}

fn append_quantity_u64(v: u64, out: &mut Vec<u8>) {
    out.extend_from_slice(b"\"0x");
    if v == 0 {
        out.push(b'0');
    } else {
        let mut buf = [0u8; 16];
        let mut n = 0usize;
        let mut tmp = v;
        while tmp > 0 {
            buf[15 - n] = HEX_LOWER[(tmp & 0xf) as usize];
            tmp >>= 4;
            n += 1;
        }
        out.extend_from_slice(&buf[16 - n..]);
    }
    out.push(b'"');
}

fn append_u256_le_quantity(le: &[u8; 32], out: &mut Vec<u8>) {
    let mut be = *le;
    be.reverse();
    let sig = be.iter().position(|&b| b != 0);
    out.extend_from_slice(b"\"0x");
    match sig {
        None => out.push(b'0'),
        Some(start) => {
            let first = be[start];
            if first >> 4 == 0 {
                out.push(HEX_LOWER[(first & 0xf) as usize]);
                append_hex(&be[start + 1..], out);
            } else {
                append_hex(&be[start..], out);
            }
        }
    }
    out.push(b'"');
}

fn write_txs_json(data: &[u8], out: &mut Vec<u8>) -> Result<(), crate::EngineError> {
    if data.is_empty() {
        return Ok(());
    }
    if data.len() < 4 {
        return Err(crate::EngineError::Ssz("tx list header too short".into()));
    }
    let first_off = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    if first_off < 4 || !first_off.is_multiple_of(4) {
        return Err(crate::EngineError::Ssz("invalid tx first offset".into()));
    }
    let n = first_off / 4;
    if data.len() < n * 4 {
        return Err(crate::EngineError::Ssz("tx offsets exceed data".into()));
    }
    for i in 0..n {
        if i > 0 {
            out.push(b',');
        }
        let start = u32::from_le_bytes(data[i * 4..i * 4 + 4].try_into().unwrap()) as usize;
        let end = if i + 1 < n {
            u32::from_le_bytes(data[(i + 1) * 4..(i + 1) * 4 + 4].try_into().unwrap()) as usize
        } else {
            data.len()
        };
        if start > data.len() || end > data.len() || start > end {
            return Err(crate::EngineError::Ssz("tx slice out of bounds".into()));
        }
        out.extend_from_slice(b"\"0x");
        append_hex(&data[start..end], out);
        out.push(b'"');
    }
    Ok(())
}

fn write_withdrawals_json(data: &[u8], out: &mut Vec<u8>) -> Result<(), crate::EngineError> {
    for (i, chunk) in data.chunks(44).enumerate() {
        if chunk.len() != 44 {
            return Err(crate::EngineError::Ssz("withdrawal chunk not 44 bytes".into()));
        }
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"index\":");
        append_quantity_u64(u64::from_le_bytes(chunk[0..8].try_into().unwrap()), out);
        out.extend_from_slice(b",\"validatorIndex\":");
        append_quantity_u64(u64::from_le_bytes(chunk[8..16].try_into().unwrap()), out);
        out.extend_from_slice(b",\"address\":\"0x");
        append_hex(&chunk[16..36], out);
        out.extend_from_slice(b"\",\"amount\":");
        append_quantity_u64(u64::from_le_bytes(chunk[36..44].try_into().unwrap()), out);
        out.push(b'}');
    }
    Ok(())
}

/// Emit the `,[ "0x..", .. ]` versionedHashes JSON array element.
fn write_versioned_hashes_json(out: &mut Vec<u8>, hashes: impl Iterator<Item = [u8; 32]>) {
    out.extend_from_slice(b",[");
    for (i, h) in hashes.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"\"0x");
        append_hex(&h, out);
        out.push(b'"');
    }
    out.push(b']');
}

pub(crate) fn write_new_payload_params_fulu(
    data: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), crate::EngineError> {
    if data.len() < SIGNED_BEACON_BLOCK_MIN {
        return Err(crate::EngineError::Ssz(format!(
            "block too short: {} < {SIGNED_BEACON_BLOCK_MIN}",
            data.len()
        )));
    }
    let body = SignedBeaconBlockView::body(data);
    if body.len() < BEACON_BLOCK_BODY_FIXED {
        return Err(crate::EngineError::Ssz(format!(
            "body too short: {} < {BEACON_BLOCK_BODY_FIXED}",
            body.len()
        )));
    }
    let execution_payload_offset: usize =
        BeaconBlockBodyFuluView::execution_payload_offset(body) as usize;
    let bls_to_execution_changes: usize =
        BeaconBlockBodyFuluView::bls_to_execution_changes_offset(body) as usize;
    let blob_kzg_off: usize = BeaconBlockBodyFuluView::blob_kzg_commitments_offset(body) as usize;
    let execution_requests_offset: usize =
        BeaconBlockBodyFuluView::execution_requests_offset(body) as usize;
    if execution_payload_offset < BEACON_BLOCK_BODY_FIXED ||
        bls_to_execution_changes < execution_payload_offset ||
        blob_kzg_off < bls_to_execution_changes ||
        execution_requests_offset < blob_kzg_off ||
        body.len() < execution_requests_offset
    {
        return Err(crate::EngineError::Ssz("invalid body variable offsets".into()));
    }
    let execution_payload = &body[execution_payload_offset..bls_to_execution_changes];

    // params array open
    out.push(b'[');
    write_execution_payload_obj(execution_payload, out, false)?;

    // versionedHashes — derived from blob_kzg_commitments
    let blob_kzg_data =
        BeaconBlockBodyFuluView::blob_kzg_commitments(body).expect("offsets validated above");
    // blob_kzg_data is a flat list of 48-byte KZG commitments (no SSZ list offsets,
    // because each element is fixed-size, so SSZ encodes it as a plain
    // concatenation).
    if !blob_kzg_data.len().is_multiple_of(48) {
        return Err(crate::EngineError::Ssz(
            "blob_kzg_commitments length not multiple of 48".into(),
        ));
    }
    write_versioned_hashes_json(
        out,
        blob_kzg_data.chunks(48).map(|commitment| {
            use sha2::{Digest, Sha256};
            let mut h = [0u8; 32];
            h.copy_from_slice(&Sha256::digest(commitment));
            h[0] = 0x01;
            h
        }),
    );

    out.extend_from_slice(b",\"0x");
    append_hex(SignedBeaconBlockView::parent_root(data), out);
    out.push(b'"');

    write_execution_requests_json::<3>(&body[execution_requests_offset..], out)?;

    out.push(b']');

    Ok(())
}

/// `engine_newPayloadV5` params for a Gloas `SignedExecutionPayloadEnvelope`:
/// `[executionPayload, versionedHashes, parentBeaconBlockRoot,
/// executionRequests]`. The payload / parent root / requests come from the
/// envelope; the versioned hashes are supplied by the caller (derived from the
/// committed bid, which the envelope does not carry).
pub(crate) fn write_new_payload_params_gloas(
    data: &[u8],
    versioned_hashes: &[[u8; 32]],
    out: &mut Vec<u8>,
) -> Result<(), crate::EngineError> {
    if !SignedExecutionPayloadEnvelopeView::check_size(data) {
        return Err(crate::EngineError::Ssz("execution payload envelope malformed".into()));
    }
    let envelope = SignedExecutionPayloadEnvelopeView::message(data);
    if !ExecutionPayloadEnvelopeView::check_size(envelope) {
        return Err(crate::EngineError::Ssz("execution payload envelope malformed".into()));
    }
    let execution_payload = ExecutionPayloadEnvelopeView::payload(envelope);

    out.push(b'[');
    write_execution_payload_obj(execution_payload, out, true)?;

    write_versioned_hashes_json(out, versioned_hashes.iter().copied());

    out.extend_from_slice(b",\"0x");
    append_hex(ExecutionPayloadEnvelopeView::parent_beacon_block_root(envelope), out);
    out.push(b'"');

    let requests = ExecutionPayloadEnvelopeView::execution_requests(envelope);
    match RequestsLayout::of(requests) {
        Some(RequestsLayout::Gloas) => {
            write_execution_requests_json::<{ RequestsLayout::Gloas.list_count() }>(requests, out)?
        }
        Some(RequestsLayout::Heze) => {
            write_execution_requests_json::<{ RequestsLayout::Heze.list_count() }>(requests, out)?
        }
        None => return Err(crate::EngineError::Ssz("execution_requests has no layout".into())),
    }

    out.push(b']');

    Ok(())
}

/// The EL `ExecutionPayload` JSON object (field order matches serde
/// declaration order). Shared by the block and envelope newPayload encoders;
/// `gloas` selects the 540-byte fixed layout with the trailing
/// `blockAccessList` / `slotNumber` fields (EIP-7928 / EIP-7843).
fn write_execution_payload_obj(
    execution_payload: &[u8],
    out: &mut Vec<u8>,
    gloas: bool,
) -> Result<(), crate::EngineError> {
    let fixed_len = if gloas { PAYLOAD_FIXED_LEN_GLOAS } else { PAYLOAD_FIXED_LEN };
    if execution_payload.len() < fixed_len {
        return Err(crate::EngineError::Ssz(format!(
            "execution_payload too short: {} < {fixed_len}",
            execution_payload.len()
        )));
    }
    let extra_off: usize = ExecutionPayloadView::extra_data_offset(execution_payload) as usize;
    let txs_off: usize = ExecutionPayloadView::transactions_offset(execution_payload) as usize;
    let wd_off: usize = ExecutionPayloadView::withdrawals_offset(execution_payload) as usize;
    let wd_end: usize = if gloas {
        ExecutionPayloadView::block_access_list_offset(execution_payload) as usize
    } else {
        execution_payload.len()
    };
    if extra_off < fixed_len ||
        txs_off < extra_off ||
        wd_off < txs_off ||
        wd_end < wd_off ||
        execution_payload.len() < wd_end
    {
        return Err(crate::EngineError::Ssz("invalid execution_payload variable offsets".into()));
    }
    if !(wd_end - wd_off).is_multiple_of(44) {
        return Err(crate::EngineError::Ssz("withdrawals length not multiple of 44".into()));
    }

    out.extend_from_slice(b"{\"parentHash\":\"0x");
    append_hex(ExecutionPayloadView::parent_hash(execution_payload), out);
    out.extend_from_slice(b"\",\"feeRecipient\":\"0x");
    append_hex(ExecutionPayloadView::fee_recipient(execution_payload), out);
    out.extend_from_slice(b"\",\"stateRoot\":\"0x");
    append_hex(ExecutionPayloadView::state_root(execution_payload), out);
    out.extend_from_slice(b"\",\"receiptsRoot\":\"0x");
    append_hex(ExecutionPayloadView::receipts_root(execution_payload), out);
    out.extend_from_slice(b"\",\"logsBloom\":\"0x");
    append_hex(ExecutionPayloadView::logs_bloom(execution_payload), out);
    out.extend_from_slice(b"\",\"prevRandao\":\"0x");
    append_hex(ExecutionPayloadView::prev_randao(execution_payload), out);
    out.extend_from_slice(b"\",\"blockNumber\":");
    append_quantity_u64(ExecutionPayloadView::block_number(execution_payload), out);
    out.extend_from_slice(b",\"gasLimit\":");
    append_quantity_u64(ExecutionPayloadView::gas_limit(execution_payload), out);
    out.extend_from_slice(b",\"gasUsed\":");
    append_quantity_u64(ExecutionPayloadView::gas_used(execution_payload), out);
    out.extend_from_slice(b",\"timestamp\":");
    append_quantity_u64(ExecutionPayloadView::timestamp(execution_payload), out);
    out.extend_from_slice(b",\"extraData\":\"0x");
    append_hex(&execution_payload[extra_off..txs_off], out);
    out.extend_from_slice(b"\",\"baseFeePerGas\":");
    append_u256_le_quantity(ExecutionPayloadView::base_fee_per_gas(execution_payload), out);
    out.extend_from_slice(b",\"blockHash\":\"0x");
    append_hex(ExecutionPayloadView::block_hash(execution_payload), out);
    out.extend_from_slice(b"\",\"transactions\":[");
    write_txs_json(&execution_payload[txs_off..wd_off], out)?;
    out.extend_from_slice(b"],\"withdrawals\":[");
    write_withdrawals_json(&execution_payload[wd_off..wd_end], out)?;
    out.extend_from_slice(b"],\"blobGasUsed\":");
    append_quantity_u64(ExecutionPayloadView::blob_gas_used(execution_payload), out);
    out.extend_from_slice(b",\"excessBlobGas\":");
    append_quantity_u64(ExecutionPayloadView::excess_blob_gas(execution_payload), out);
    if gloas {
        out.extend_from_slice(b",\"blockAccessList\":\"0x");
        append_hex(&execution_payload[wd_end..], out);
        out.extend_from_slice(b"\",\"slotNumber\":");
        append_quantity_u64(ExecutionPayloadView::slot_number(execution_payload), out);
    }
    out.push(b'}');
    Ok(())
}

/// The EIP-7685 `executionRequests` JSON array (per EIP-7685: only non-empty
/// request types included, type byte prepended). Shared by the block and
/// envelope newPayload encoders. `N` is the request-list count — the type
/// byte is the list's position: fulu has 3 (deposits 0x00, withdrawals 0x01,
/// consolidations 0x02), gloas 5 (EIP-8282 adds builder_deposits 0x03 and
/// builder_exits 0x04), heze 7 (EIP-8483 adds validator_pq_registrations 0x05
/// and builder_pq_registrations 0x06).
fn write_execution_requests_json<const N: usize>(
    er: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), crate::EngineError> {
    if er.len() < 4 * N {
        return Err(crate::EngineError::Ssz("execution_requests too short".into()));
    }
    let mut offs = [0usize; N];
    for (i, off) in offs.iter_mut().enumerate() {
        *off = u32::from_le_bytes(er[4 * i..4 * i + 4].try_into().unwrap()) as usize;
    }
    let in_order = offs.windows(2).all(|w| w[0] <= w[1]);
    if offs[0] < 4 * N || !in_order || offs[N - 1] > er.len() {
        return Err(crate::EngineError::Ssz("invalid execution_requests offsets".into()));
    }

    out.extend_from_slice(b",[");
    let mut first = true;
    for i in 0..N {
        let type_byte = i as u8;
        let data = &er[offs[i]..offs.get(i + 1).copied().unwrap_or(er.len())];
        if data.is_empty() {
            continue;
        }
        if !first {
            out.push(b',');
        }
        first = false;
        out.extend_from_slice(b"\"0x");
        append_hex(&[type_byte], out);
        append_hex(data, out);
        out.push(b'"');
    }
    out.push(b']');
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON → TCache frame converters for engine_getPayloadV5 and engine_getBlobsV3
//
// Both walk a simd_json tape of the full JSON-RPC envelope; string values
// borrow from the input. Hex fields are decoded directly into the frame.
// ---------------------------------------------------------------------------

/// Covers the frame bytes that do not decode from hex: the frame header, the
/// payload's fixed part, list offsets and withdrawals.
pub(crate) const FRAME_SLACK: usize = 16 * 1024;

// SIMD: blob hex is most of a getBlobs or getPayload response. The scalar
// `hex` crate took 7.7 ms for 21 blobs, this takes 1.1 ms (with the tape).
fn decode_hex(s: &str, out: &mut [u8]) -> Result<(), crate::EngineError> {
    if s.len() != 2 * out.len() {
        return Err(crate::EngineError::Ssz("hex length mismatch".into()));
    }
    hex_simd::decode(s.as_bytes(), Out::from_slice(out))
        .map(drop)
        .map_err(|e| crate::EngineError::Ssz(e.to_string()))
}

fn hex_to_fixed<const N: usize>(s: &str) -> Result<[u8; N], crate::EngineError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let mut out = [0u8; N];
    decode_hex(s, &mut out)?;
    Ok(out)
}

// Append decoded bytes of hex string `s` to `out`.
fn hex_extend(s: &str, out: &mut FrameOut<'_>) -> Result<(), crate::EngineError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let tail = out.grow(s.len() / 2).unwrap_or_default();
    decode_hex(s, tail)
}

// Append exactly N bytes: decode up to N bytes from hex, zero-pad remainder.
fn hex_extend_clamped<const N: usize>(
    s: &str,
    out: &mut FrameOut<'_>,
) -> Result<(), crate::EngineError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let n = (s.len() / 2).min(N);
    let mut buf = [0u8; N];
    if n > 0 {
        decode_hex(&s[..n * 2], &mut buf[..n])?;
    }
    out.extend_from_slice(&buf);
    Ok(())
}

fn array_items<'tape, 'input>(
    array: Option<TapeArray<'tape, 'input>>,
) -> impl Iterator<Item = TapeValue<'tape, 'input>> {
    array.into_iter().flat_map(|array| array.iter())
}

fn parse_quantity(s: &str) -> Result<u64, crate::EngineError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(s, 16).map_err(|e| crate::EngineError::Ssz(e.to_string()))
}

// Parse Ethereum QUANTITY "0x..." to [u8; 32] little-endian (uint256).
fn parse_u256_le(s: &str) -> Result<[u8; 32], crate::EngineError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() > 64 {
        return Err(crate::EngineError::Ssz("u256 too large".into()));
    }
    let mut padded = [b'0'; 64];
    padded[64 - s.len()..].copy_from_slice(s.as_bytes());
    let mut arr = [0u8; 32];
    hex::decode_to_slice(padded, &mut arr).map_err(|e| crate::EngineError::Ssz(e.to_string()))?;
    arr.reverse();
    Ok(arr)
}

fn fstr<'input>(v: TapeValue<'_, 'input>, field: &str) -> Result<&'input str, crate::EngineError> {
    v.get(field)
        .and_then(|f| f.into_string())
        .ok_or_else(|| crate::EngineError::Ssz(format!("missing field: {field}")))
}

// Write SSZ transaction list (offset header + tx bytes) from JSON hex-string
// array.
#[timed]
fn encode_txs_json(
    arr: TapeArray<'_, '_>,
    out: &mut FrameOut<'_>,
) -> Result<(), crate::EngineError> {
    if arr.is_empty() {
        return Ok(());
    }
    let n = arr.len();
    let header_base = out.len();
    out.zeroed(n * 4);
    let mut offset = (n * 4) as u32;
    for (i, tx) in arr.iter().enumerate() {
        let s =
            tx.into_string().ok_or_else(|| crate::EngineError::Ssz("tx not a string".into()))?;
        out[header_base + i * 4..header_base + i * 4 + 4].copy_from_slice(&offset.to_le_bytes());
        offset += (s.strip_prefix("0x").unwrap_or(s).len() / 2) as u32;
    }
    for tx in arr.iter() {
        let s =
            tx.into_string().ok_or_else(|| crate::EngineError::Ssz("tx not a string".into()))?;
        hex_extend(s, out)?;
    }
    Ok(())
}

fn encode_withdrawals_json(
    arr: TapeArray<'_, '_>,
    out: &mut FrameOut<'_>,
) -> Result<(), crate::EngineError> {
    for w in arr.iter() {
        out.extend_from_slice(&parse_quantity(fstr(w, "index")?)?.to_le_bytes());
        out.extend_from_slice(&parse_quantity(fstr(w, "validatorIndex")?)?.to_le_bytes());
        out.extend_from_slice(&hex_to_fixed::<20>(fstr(w, "address")?)?);
        out.extend_from_slice(&parse_quantity(fstr(w, "amount")?)?.to_le_bytes());
    }
    Ok(())
}

/// The request's fork selects the SSZ layout, including when the response
/// crosses a fork boundary.
#[timed]
pub(crate) fn json_get_payload_to_tcache(
    root: TapeValue<'_, '_>,
    out: &mut FrameOut<'_>,
    fork: ForkName,
) -> Result<(), crate::EngineError> {
    debug_assert!(out.is_empty());
    let is_gloas = fork.since_gloas();

    if root.get("error").is_some() {
        return Err(crate::EngineError::Ssz("rpc error in getPayload response".into()));
    }
    let result = root.get("result").ok_or(crate::EngineError::MissingResult)?;

    let ep = result
        .get("executionPayload")
        .ok_or_else(|| crate::EngineError::Ssz("missing executionPayload".into()))?;
    let bb = result
        .get("blobsBundle")
        .ok_or_else(|| crate::EngineError::Ssz("missing blobsBundle".into()))?;
    let block_value = parse_u256_le(
        result
            .get("blockValue")
            .and_then(|v| v.into_string())
            .ok_or_else(|| crate::EngineError::Ssz("missing blockValue".into()))?,
    )?;
    let should_override =
        result.get("shouldOverrideBuilder").and_then(|v| v.as_bool()).unwrap_or(false);
    let exec_requests = result.get("executionRequests").and_then(|v| v.as_array());

    out.zeroed(PayloadFrame::HEADER_LEN);

    let ssz_start = out.len();
    let f = ssz_start;
    out.zeroed(if is_gloas { PAYLOAD_FIXED_LEN_GLOAS } else { PAYLOAD_FIXED_LEN });

    out[f..f + 32].copy_from_slice(&hex_to_fixed::<32>(fstr(ep, "parentHash")?)?);
    out[f + 32..f + 52].copy_from_slice(&hex_to_fixed::<20>(fstr(ep, "feeRecipient")?)?);
    out[f + 52..f + 84].copy_from_slice(&hex_to_fixed::<32>(fstr(ep, "stateRoot")?)?);
    out[f + 84..f + 116].copy_from_slice(&hex_to_fixed::<32>(fstr(ep, "receiptsRoot")?)?);
    out[f + 116..f + 372].copy_from_slice(&hex_to_fixed::<256>(fstr(ep, "logsBloom")?)?);
    out[f + 372..f + 404].copy_from_slice(&hex_to_fixed::<32>(fstr(ep, "prevRandao")?)?);
    out[f + 404..f + 412].copy_from_slice(&parse_quantity(fstr(ep, "blockNumber")?)?.to_le_bytes());
    out[f + 412..f + 420].copy_from_slice(&parse_quantity(fstr(ep, "gasLimit")?)?.to_le_bytes());
    out[f + 420..f + 428].copy_from_slice(&parse_quantity(fstr(ep, "gasUsed")?)?.to_le_bytes());
    out[f + 428..f + 436].copy_from_slice(&parse_quantity(fstr(ep, "timestamp")?)?.to_le_bytes());
    // [f+436..f+440] extra_data offset — patched below
    out[f + 440..f + 472].copy_from_slice(&parse_u256_le(fstr(ep, "baseFeePerGas")?)?);
    out[f + 472..f + 504].copy_from_slice(&hex_to_fixed::<32>(fstr(ep, "blockHash")?)?);
    // [f+504..f+508] transactions offset — patched below
    // [f+508..f+512] withdrawals offset — patched below
    out[f + 512..f + 520].copy_from_slice(&parse_quantity(fstr(ep, "blobGasUsed")?)?.to_le_bytes());
    out[f + 520..f + 528]
        .copy_from_slice(&parse_quantity(fstr(ep, "excessBlobGas")?)?.to_le_bytes());
    if is_gloas {
        out[f + 532..f + 540]
            .copy_from_slice(&parse_quantity(fstr(ep, "slotNumber")?)?.to_le_bytes());
    }

    // Variable fields — patch offsets into fixed section as we go.
    let extra_off = (out.len() - ssz_start) as u32;
    out[f + 436..f + 440].copy_from_slice(&extra_off.to_le_bytes());
    hex_extend(fstr(ep, "extraData")?, out)?;

    let txs_off = (out.len() - ssz_start) as u32;
    out[f + 504..f + 508].copy_from_slice(&txs_off.to_le_bytes());
    let txs = ep
        .get("transactions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| crate::EngineError::Ssz("missing transactions".into()))?;
    encode_txs_json(txs, out)?;

    let ws_off = (out.len() - ssz_start) as u32;
    out[f + 508..f + 512].copy_from_slice(&ws_off.to_le_bytes());
    let ws = ep
        .get("withdrawals")
        .and_then(|v| v.as_array())
        .ok_or_else(|| crate::EngineError::Ssz("missing withdrawals".into()))?;
    encode_withdrawals_json(ws, out)?;

    if is_gloas {
        let bal_off = (out.len() - ssz_start) as u32;
        out[f + 528..f + 532].copy_from_slice(&bal_off.to_le_bytes());
        hex_extend(fstr(ep, "blockAccessList")?, out)?;
    }

    let payload_len = out.len() - ssz_start;

    // BlobsBundleV2: `proofs` holds every blob's cell proofs, blob by blob, so
    // each array copies into the frame as one contiguous run.
    let commitments = bb.get("commitments").and_then(|v| v.as_array());
    let proofs = bb.get("proofs").and_then(|v| v.as_array());
    let blobs = bb.get("blobs").and_then(|v| v.as_array());
    let len = |array: Option<TapeArray<'_, '_>>| array.map_or(0, |array| array.len());
    let blob_count = u8::try_from(len(blobs))
        .ok()
        .filter(|_| len(commitments) == len(blobs))
        .filter(|_| len(proofs) == len(blobs) * NUMBER_OF_COLUMNS)
        .ok_or_else(|| crate::EngineError::Ssz("inconsistent blobsBundle lengths".into()))?;

    let kzg_bytes = |value: TapeValue<'_, '_>| {
        value
            .into_string()
            .ok_or_else(|| crate::EngineError::Ssz("blobsBundle entry is not a string".into()))
            .and_then(hex_to_fixed::<48>)
    };
    for commitment in array_items(commitments) {
        out.extend_from_slice(&kzg_bytes(commitment)?);
    }

    let requests_at = out.len();
    if fork.since_heze() {
        encode_execution_requests::<{ RequestsLayout::Heze.list_count() }>(exec_requests, out)?;
    } else if is_gloas {
        encode_execution_requests::<{ RequestsLayout::Gloas.list_count() }>(exec_requests, out)?;
    } else {
        encode_execution_requests::<3>(exec_requests, out)?;
    }
    let requests_len = out.len() - requests_at;

    for proof in array_items(proofs) {
        out.extend_from_slice(&kzg_bytes(proof)?);
    }
    for blob in array_items(blobs) {
        let blob = blob.into_string().unwrap_or("0x");
        if blob.strip_prefix("0x").unwrap_or(blob).len() != 2 * BYTES_PER_BLOB {
            return Err(crate::EngineError::Ssz("blob is not BYTES_PER_BLOB long".into()));
        }
        hex_extend(blob, out)?;
    }

    PayloadFrame::write_header(
        &mut out[..PayloadFrame::HEADER_LEN],
        payload_len,
        requests_len,
        blob_count,
        should_override,
        &block_value,
    );
    Ok(())
}

fn encode_execution_requests<const N: usize>(
    requests: Option<TapeArray<'_, '_>>,
    out: &mut FrameOut<'_>,
) -> Result<(), crate::EngineError> {
    let invalid = |why: &str| crate::EngineError::Ssz(format!("executionRequests: {why}"));

    let mut data = [""; N];
    let mut previous_type = None;
    for request in array_items(requests) {
        let hex = request
            .into_string()
            .and_then(|s| s.strip_prefix("0x"))
            .ok_or_else(|| invalid("not hex"))?;
        if hex.len() <= 2 {
            return Err(invalid("empty request"));
        }
        let request_type =
            u8::from_str_radix(&hex[..2], 16).map_err(|_| invalid("bad request type"))?;
        if request_type as usize >= N {
            return Err(invalid("unknown request type"));
        }
        if previous_type.is_some_and(|previous| request_type <= previous) {
            return Err(invalid("request types out of order"));
        }
        previous_type = Some(request_type);
        data[request_type as usize] = &hex[2..];
    }

    let container = out.len();
    out.zeroed(4 * N);
    for (i, hex) in data.iter().enumerate() {
        let offset = (out.len() - container) as u32;
        out[container + 4 * i..container + 4 * i + 4].copy_from_slice(&offset.to_le_bytes());
        hex_extend(hex, out)?;
    }
    Ok(())
}

/// Wire layout: [u32 count] [u8 present] [u8 proof_count] [proof_count*48B]
/// [u32 blob_len] [blob bytes]. Returns how many entries are non-null.
pub(crate) fn json_get_blobs_to_tcache(
    root: TapeValue<'_, '_>,
    out: &mut FrameOut<'_>,
) -> Result<u8, crate::EngineError> {
    debug_assert!(out.is_empty());

    let result = root.get("result").ok_or(crate::EngineError::MissingResult)?;

    if result.is_null() {
        out.extend_from_slice(&0u32.to_le_bytes());
        return Ok(0);
    }

    let items = result
        .as_array()
        .ok_or_else(|| crate::EngineError::Ssz("getBlobsV3 result not array".into()))?;
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());

    let mut blobs_present = 0u8;
    for item in items.iter() {
        if item.is_null() {
            out.push(0);
            continue;
        }
        out.push(1);
        blobs_present = blobs_present.saturating_add(1);

        let proofs = item
            .get("proofs")
            .and_then(|v| v.as_array())
            .ok_or_else(|| crate::EngineError::Ssz("missing proofs".into()))?;
        let proof_count = proofs.len().min(255) as u8;
        out.push(proof_count);
        for p in proofs.iter().take(proof_count as usize) {
            let s = p
                .into_string()
                .ok_or_else(|| crate::EngineError::Ssz("proof not a string".into()))?;
            hex_extend_clamped::<48>(s, out)?;
        }

        let blob_s = item
            .get("blob")
            .and_then(|v| v.into_string())
            .ok_or_else(|| crate::EngineError::Ssz("missing blob".into()))?;
        let blob_s = blob_s.strip_prefix("0x").unwrap_or(blob_s);
        let blob_len = blob_s.len() / 2;
        out.extend_from_slice(&(blob_len as u32).to_le_bytes());
        let tail = out.grow(blob_len).unwrap_or_default();
        decode_hex(blob_s, tail)?;
    }

    Ok(blobs_present)
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use silver_common::{TCache, TCacheId, TCacheProducer, TProducer, TapeScratch};
    use simd_json::{
        owned::to_value,
        prelude::{ValueAsArray, ValueAsMutObject, ValueAsScalar, ValueObjectAccess},
    };

    use super::*;

    const SAMPLE_PAYLOAD_SSZ: &[u8] = include_bytes!("../testdata/sample_payload.ssz");
    // EF spec-test fixture (decompressed):
    // mainnet/fulu/ssz_static/SignedBeaconBlock/ssz_random/case_4.
    const SIGNED_BLOCK_SSZ: &[u8] = include_bytes!("../testdata/signed_block.ssz");
    // Expected newPayload params for the block above, derived independently
    // from the case's value.yaml.
    const SIGNED_BLOCK_PARAMS: &[u8] = include_bytes!("../testdata/signed_block_params.json");
    const EMPTY_VAR_PAYLOAD_SSZ: &[u8] = include_bytes!("../testdata/empty_var_payload.ssz");
    const MANY_TX_PAYLOAD_SSZ: &[u8] = include_bytes!("../testdata/many_tx_payload.ssz");
    const TX_SINGLE: &[u8] = include_bytes!("../testdata/tx_single.bin");
    const TX_MULTI: &[u8] = include_bytes!("../testdata/tx_multi.bin");
    const WITHDRAWALS: &[u8] = include_bytes!("../testdata/withdrawals.bin");

    // Wraps a bare ExecutionPayload SSZ in a minimal SignedBeaconBlock SSZ:
    // zeroed fixed fields, the five early body lists empty, empty
    // bls_to_execution_changes. `requests` are the raw bytes of the three
    // ExecutionRequests lists (deposits, withdrawals, consolidations).
    fn make_signed_block(
        payload_ssz: &[u8],
        kzg_commitments: &[[u8; 48]],
        requests: [&[u8]; 3],
        parent_root: [u8; 32],
    ) -> Vec<u8> {
        let mut out = vec![0u8; 184 + BEACON_BLOCK_BODY_FIXED];
        out[0..4].copy_from_slice(&100u32.to_le_bytes()); // message offset
        out[116..148].copy_from_slice(&parent_root);
        out[180..184].copy_from_slice(&84u32.to_le_bytes()); // body offset

        let fixed = BEACON_BLOCK_BODY_FIXED as u32;
        let ep_off = fixed;
        let bls_off = ep_off + payload_ssz.len() as u32;
        let kzg_off = bls_off;
        let er_off = kzg_off + 48 * kzg_commitments.len() as u32;
        for (pos, val) in [
            (200, fixed),
            (204, fixed),
            (208, fixed),
            (212, fixed),
            (216, fixed),
            (380, ep_off),
            (384, bls_off),
            (388, kzg_off),
            (392, er_off),
        ] {
            out[184 + pos..184 + pos + 4].copy_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(payload_ssz);
        for c in kzg_commitments {
            out.extend_from_slice(c);
        }
        let mut off = 12u32;
        for r in &requests {
            out.extend_from_slice(&off.to_le_bytes());
            off += r.len() as u32;
        }
        for r in &requests {
            out.extend_from_slice(r);
        }
        out
    }

    // Gloas ExecutionPayload SSZ: fulu's 528-byte fixed part extended by the
    // block_access_list offset (EIP-7928) and slot_number (EIP-7843) to 540,
    // then the extra_data / transactions / withdrawals / BAL tails
    // (extra_data and transactions kept empty).
    fn make_gloas_payload(withdrawals: &[u8], bal: &[u8], slot_number: u64) -> Vec<u8> {
        const GLOAS_PAYLOAD_FIXED: u32 = 540;
        let mut out = vec![0u8; GLOAS_PAYLOAD_FIXED as usize];
        let bal_off = GLOAS_PAYLOAD_FIXED + withdrawals.len() as u32;
        for (pos, val) in [
            (436, GLOAS_PAYLOAD_FIXED), // extra_data
            (504, GLOAS_PAYLOAD_FIXED), // transactions
            (508, GLOAS_PAYLOAD_FIXED), // withdrawals
            (528, bal_off),             // block_access_list
        ] {
            out[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
        }
        out[532..540].copy_from_slice(&slot_number.to_le_bytes());
        out.extend_from_slice(withdrawals);
        out.extend_from_slice(bal);
        out
    }

    // Wraps a payload + 5-list gloas ExecutionRequests in a
    // SignedExecutionPayloadEnvelope (zeroed signature and roots).
    fn make_signed_envelope<const LISTS: usize>(
        payload: &[u8],
        requests: [&[u8]; LISTS],
    ) -> Vec<u8> {
        let mut out = vec![0u8; 100];
        out[0..4].copy_from_slice(&100u32.to_le_bytes());

        let msg = out.len();
        out.resize(msg + 80, 0);
        out[msg..msg + 4].copy_from_slice(&80u32.to_le_bytes());
        let requests_off = 80 + payload.len() as u32;
        out[msg + 4..msg + 8].copy_from_slice(&requests_off.to_le_bytes());
        out.extend_from_slice(payload);

        let mut off = 4 * LISTS as u32;
        for r in &requests {
            out.extend_from_slice(&off.to_le_bytes());
            off += r.len() as u32;
        }
        for r in &requests {
            out.extend_from_slice(r);
        }
        out
    }

    /// Blob `i`'s cell proof `j` is 48 bytes of `0xd0 + i` then `j`.
    fn cell_proof(blob: u8, cell: usize) -> [u8; 48] {
        let mut proof = [0xd0 + blob; 48];
        proof[47] = cell as u8;
        proof
    }

    // Constructs the getPayload JSON whose payload encodes to
    // sample_payload.ssz.
    fn get_payload_json() -> Vec<u8> {
        let logs_bloom = "55".repeat(256);
        let commitment0 = "c0".repeat(48);
        let blob0 = "b0".repeat(BYTES_PER_BLOB);
        let commitment1 = "c1".repeat(48);
        let blob1 = "b1".repeat(BYTES_PER_BLOB);
        let withdrawal = "aa".repeat(76);
        let consolidation = "bb".repeat(116);
        let proofs = (0..2u8)
            .flat_map(|blob| (0..NUMBER_OF_COLUMNS).map(move |cell| cell_proof(blob, cell)))
            .map(|proof| format!("\"0x{}\"", hex::encode(proof)))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"executionPayload":{{"parentHash":"0x1111111111111111111111111111111111111111111111111111111111111111","feeRecipient":"0x2222222222222222222222222222222222222222","stateRoot":"0x3333333333333333333333333333333333333333333333333333333333333333","receiptsRoot":"0x4444444444444444444444444444444444444444444444444444444444444444","logsBloom":"0x{logs_bloom}","prevRandao":"0x6666666666666666666666666666666666666666666666666666666666666666","blockNumber":"0x3039","gasLimit":"0x1c9c380","gasUsed":"0x5208","timestamp":"0x6553f100","extraData":"0x6578747261","baseFeePerGas":"0x7777777777777777777777777777777777777777777777777777777777777777","blockHash":"0x8888888888888888888888888888888888888888888888888888888888888888","transactions":["0x010203","0x0405060708"],"withdrawals":[{{"index":"0x1","validatorIndex":"0x2a","address":"0x9999999999999999999999999999999999999999","amount":"0x3e8"}},{{"index":"0x2","validatorIndex":"0x2b","address":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","amount":"0x7d0"}}],"blobGasUsed":"0x20000","excessBlobGas":"0x40000"}},"blobsBundle":{{"commitments":["0x{commitment0}","0x{commitment1}"],"proofs":[{proofs}],"blobs":["0x{blob0}","0x{blob1}"]}},"blockValue":"0x1bc16d674ec80000","shouldOverrideBuilder":false,"executionRequests":["0x01{withdrawal}","0x02{consolidation}"]}}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn ssz_variable_offsets_at_correct_positions() {
        let ssz = SAMPLE_PAYLOAD_SSZ;

        let extra_off = u32::from_le_bytes(ssz[436..440].try_into().unwrap()) as usize;
        let tx_off = u32::from_le_bytes(ssz[504..508].try_into().unwrap()) as usize;
        let wd_off = u32::from_le_bytes(ssz[508..512].try_into().unwrap()) as usize;

        assert_eq!(extra_off, 528, "extra_data offset must point past fixed section");
        assert_eq!(tx_off, 528 + 5); // extra_data = b"extra" (5 bytes)
        // withdrawals follow the SSZ transaction list
        assert!(wd_off > tx_off);
        assert_eq!(wd_off, ssz.len() - 2 * 44); // 2 withdrawals × 44 bytes each
    }

    // -----------------------------------------------------------------------
    // Wire format: serialize ↔ deserialize round-trips
    // -----------------------------------------------------------------------

    #[test]
    fn wire_b256_round_trip() {
        let state = ForkchoiceState {
            head_block_hash: [0xab; 32],
            safe_block_hash: [0x00; 32],
            finalized_block_hash: [0xff; 32],
        };
        let json: ForkchoiceState = {
            let mut bytes = simd_json::to_vec(&state).unwrap();
            simd_json::from_slice(&mut bytes).unwrap()
        };
        assert_eq!(state.head_block_hash, json.head_block_hash);
        assert_eq!(state.safe_block_hash, json.safe_block_hash);
        assert_eq!(state.finalized_block_hash, json.finalized_block_hash);
    }

    #[test]
    fn wire_b256_correct_hex_encoding() {
        let state = ForkchoiceState {
            head_block_hash: [0xab; 32],
            safe_block_hash: [0; 32],
            finalized_block_hash: [0; 32],
        };
        let json = to_value(&mut simd_json::to_vec(&state).unwrap()).unwrap();
        let hex = json["headBlockHash"].as_str().unwrap();
        assert!(hex.starts_with("0x"));
        assert_eq!(hex.len(), 2 + 64);
        assert_eq!(&hex[2..4], "ab");
    }

    #[test]
    fn wire_quantity_round_trip() {
        // Withdrawal uses quantity for all numeric fields
        let w = Withdrawal { index: 0, validator_index: 0xdeadbeef, address: [0; 20], amount: 0 };
        let json: Withdrawal = {
            let mut bytes = simd_json::to_vec(&w).unwrap();
            simd_json::from_slice(&mut bytes).unwrap()
        };
        assert_eq!(w.validator_index, json.validator_index);
    }

    #[test]
    fn wire_opt_b256_none_round_trip() {
        let v: PayloadStatus = {
            let mut bytes =
                br#"{"status":"VALID","latestValidHash":null,"validationError":null}"#.to_vec();
            simd_json::from_slice(&mut bytes).unwrap()
        };
        assert_eq!(v.latest_valid_hash, None);
        let v2: PayloadStatus = {
            let mut bytes = simd_json::to_vec(&v).unwrap();
            simd_json::from_slice(&mut bytes).unwrap()
        };
        assert_eq!(v2.latest_valid_hash, None);
    }

    #[test]
    fn wire_opt_payload_id_round_trip() {
        let fcu_json = r#"{"payloadStatus":{"status":"VALID","latestValidHash":null,"validationError":null},"payloadId":"0x0102030405060708"}"#;
        let fcu: ForkchoiceUpdatedResult = {
            let mut bytes = fcu_json.as_bytes().to_vec();
            simd_json::from_slice(&mut bytes).unwrap()
        };
        assert_eq!(fcu.payload_id, Some([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]));
        let roundtrip: ForkchoiceUpdatedResult = {
            let mut bytes = simd_json::to_vec(&fcu).unwrap();
            simd_json::from_slice(&mut bytes).unwrap()
        };
        assert_eq!(fcu.payload_id, roundtrip.payload_id);
    }

    #[test]
    fn wire_opt_b256_some_round_trip() {
        let hash = "ab".repeat(32);
        let mut bytes =
            format!(r#"{{"status":"VALID","latestValidHash":"0x{hash}","validationError":null}}"#)
                .into_bytes();
        let v: PayloadStatus = simd_json::from_slice(&mut bytes).unwrap();
        assert_eq!(v.latest_valid_hash, Some([0xab; 32]));
    }

    #[test]
    fn wire_addr_round_trip() {
        let w = Withdrawal { index: 1, validator_index: 2, address: [0xab; 20], amount: 3 };
        let rt: Withdrawal = {
            let mut bytes = simd_json::to_vec(&w).unwrap();
            simd_json::from_slice(&mut bytes).unwrap()
        };
        assert_eq!(w.address, rt.address);
        let json = to_value(&mut simd_json::to_vec(&w).unwrap()).unwrap();
        let addr = json["address"].as_str().unwrap();
        assert!(addr.starts_with("0x"));
        assert_eq!(addr.len(), 2 + 40);
        assert_eq!(&addr[2..4], "ab");
    }

    // ---------------------------------------------------------------------------
    // append_hex
    // ---------------------------------------------------------------------------

    #[test]
    fn append_hex_empty() {
        let mut out = Vec::new();
        append_hex(&[], &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn append_hex_bytes() {
        let mut out = Vec::new();
        append_hex(&[0xde, 0xad, 0xbe, 0xef], &mut out);
        assert_eq!(out, b"deadbeef");
    }

    #[test]
    fn append_hex_appends_to_existing() {
        let mut out = b"prefix".to_vec();
        append_hex(&[0x01], &mut out);
        assert_eq!(out, b"prefix01");
    }

    // ---------------------------------------------------------------------------
    // append_quantity_u64
    // ---------------------------------------------------------------------------

    #[test]
    fn quantity_u64_zero() {
        let mut out = Vec::new();
        append_quantity_u64(0, &mut out);
        assert_eq!(out, b"\"0x0\"");
    }

    #[test]
    fn quantity_u64_small() {
        let mut out = Vec::new();
        append_quantity_u64(0xdeadbeef, &mut out);
        assert_eq!(out, b"\"0xdeadbeef\"");
    }

    #[test]
    fn quantity_u64_max() {
        let mut out = Vec::new();
        append_quantity_u64(u64::MAX, &mut out);
        assert_eq!(out, b"\"0xffffffffffffffff\"");
    }

    #[test]
    fn quantity_u64_single_nibble() {
        let mut out = Vec::new();
        append_quantity_u64(0xf, &mut out);
        assert_eq!(out, b"\"0xf\"");
    }

    // ---------------------------------------------------------------------------
    // append_u256_le_quantity
    // ---------------------------------------------------------------------------

    #[test]
    fn u256_le_zero() {
        let mut out = Vec::new();
        append_u256_le_quantity(&[0u8; 32], &mut out);
        assert_eq!(out, b"\"0x0\"");
    }

    #[test]
    fn u256_le_one() {
        let mut le = [0u8; 32];
        le[0] = 1;
        let mut out = Vec::new();
        append_u256_le_quantity(&le, &mut out);
        assert_eq!(out, b"\"0x1\"");
    }

    #[test]
    fn u256_le_single_byte() {
        let mut le = [0u8; 32];
        le[0] = 0xff;
        let mut out = Vec::new();
        append_u256_le_quantity(&le, &mut out);
        assert_eq!(out, b"\"0xff\"");
    }

    #[test]
    fn u256_le_leading_nibble_stripped() {
        // 0x0a LE → BE has leading nibble 0, must be stripped → "0xa"
        let mut le = [0u8; 32];
        le[0] = 0x0a;
        let mut out = Vec::new();
        append_u256_le_quantity(&le, &mut out);
        assert_eq!(out, b"\"0xa\"");
    }

    #[test]
    fn u256_le_multi_byte() {
        // le[0]=0x02, le[1]=0x01 → BE = 0x0102 → "0x102"
        let mut le = [0u8; 32];
        le[0] = 0x02;
        le[1] = 0x01;
        let mut out = Vec::new();
        append_u256_le_quantity(&le, &mut out);
        assert_eq!(out, b"\"0x102\"");
    }

    #[test]
    fn u256_le_all_bytes_set() {
        let le = [0x77u8; 32];
        let mut out = Vec::new();
        append_u256_le_quantity(&le, &mut out);
        assert_eq!(out, b"\"0x7777777777777777777777777777777777777777777777777777777777777777\"");
    }

    // ---------------------------------------------------------------------------
    // write_txs_json
    // ---------------------------------------------------------------------------

    #[test]
    fn write_txs_json_empty() {
        let mut out = Vec::new();
        write_txs_json(&[], &mut out).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn write_txs_json_single() {
        // tx_single.bin: [u32 LE 4][deadbeef] → one tx: 0xdeadbeef
        let mut out = Vec::new();
        write_txs_json(TX_SINGLE, &mut out).unwrap();
        assert_eq!(out, b"\"0xdeadbeef\"");
    }

    #[test]
    fn write_txs_json_multi() {
        // tx_multi.bin: 5 txs of increasing length
        let mut out = Vec::new();
        write_txs_json(TX_MULTI, &mut out).unwrap();
        assert_eq!(
            out,
            b"\"0x010101\",\"0x020202020202\",\"0x030303030303030303\",\"0x040404040404040404040404\",\"0x050505050505050505050505050505\""
        );
    }

    #[test]
    fn write_txs_json_header_too_short() {
        let mut out = Vec::new();
        assert!(write_txs_json(&[0x01, 0x02], &mut out).is_err());
    }

    #[test]
    fn write_txs_json_invalid_first_offset() {
        // first_off=3: not a multiple of 4
        let mut out = Vec::new();
        assert!(write_txs_json(&[3, 0, 0, 0, 0xde, 0xad], &mut out).is_err());
    }

    // ---------------------------------------------------------------------------
    // write_withdrawals_json
    // ---------------------------------------------------------------------------

    #[test]
    fn write_withdrawals_json_empty() {
        let mut out = Vec::new();
        write_withdrawals_json(&[], &mut out).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn write_withdrawals_json_two() {
        // withdrawals.bin: [0] index=10 vi=20 addr=0101..01 amount=500
        //                  [1] index=11 vi=21 addr=0202..02 amount=600
        let mut out = Vec::new();
        write_withdrawals_json(WITHDRAWALS, &mut out).unwrap();
        let mut arr = format!("[{}]", std::str::from_utf8(&out).unwrap()).into_bytes();
        let val = simd_json::to_borrowed_value(&mut arr).unwrap();
        let items = val.as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].get("index").and_then(|v| v.as_str()), Some("0xa"));
        assert_eq!(items[0].get("validatorIndex").and_then(|v| v.as_str()), Some("0x14"));
        assert_eq!(
            items[0].get("address").and_then(|v| v.as_str()),
            Some("0x0101010101010101010101010101010101010101")
        );
        assert_eq!(items[0].get("amount").and_then(|v| v.as_str()), Some("0x1f4"));
        assert_eq!(items[1].get("index").and_then(|v| v.as_str()), Some("0xb"));
        assert_eq!(items[1].get("amount").and_then(|v| v.as_str()), Some("0x258"));
    }

    #[test]
    fn write_withdrawals_json_bad_chunk() {
        // 43 bytes: not a multiple of 44
        let mut out = Vec::new();
        assert!(write_withdrawals_json(&[0u8; 43], &mut out).is_err());
    }

    // ---------------------------------------------------------------------------
    // write_new_payload_params
    // ---------------------------------------------------------------------------

    #[test]
    fn write_new_payload_params_sample_fields() {
        let block = make_signed_block(
            SAMPLE_PAYLOAD_SSZ,
            &[[0xaau8; 48], [0xbbu8; 48]],
            [&[], &[], &[]],
            [0xccu8; 32],
        );
        let mut out = Vec::new();
        write_new_payload_params_fulu(&block, &mut out).unwrap();

        let val = simd_json::to_borrowed_value(&mut out).unwrap();
        let params = val.as_array().unwrap();
        assert_eq!(params.len(), 4);

        let ep = &params[0];
        assert_eq!(
            ep.get("parentHash").and_then(|v| v.as_str()),
            Some("0x1111111111111111111111111111111111111111111111111111111111111111")
        );
        assert_eq!(ep.get("blockNumber").and_then(|v| v.as_str()), Some("0x3039"));
        assert_eq!(ep.get("gasLimit").and_then(|v| v.as_str()), Some("0x1c9c380"));
        assert_eq!(ep.get("gasUsed").and_then(|v| v.as_str()), Some("0x5208"));
        assert_eq!(ep.get("timestamp").and_then(|v| v.as_str()), Some("0x6553f100"));
        assert_eq!(ep.get("extraData").and_then(|v| v.as_str()), Some("0x6578747261"));
        assert_eq!(
            ep.get("baseFeePerGas").and_then(|v| v.as_str()),
            Some("0x7777777777777777777777777777777777777777777777777777777777777777")
        );
        assert_eq!(ep.get("blobGasUsed").and_then(|v| v.as_str()), Some("0x20000"));
        assert_eq!(ep.get("excessBlobGas").and_then(|v| v.as_str()), Some("0x40000"));

        let txs = ep.get("transactions").and_then(|v| v.as_array()).unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].as_str(), Some("0x010203"));
        assert_eq!(txs[1].as_str(), Some("0x0405060708"));

        let wds = ep.get("withdrawals").and_then(|v| v.as_array()).unwrap();
        assert_eq!(wds.len(), 2);
        assert_eq!(wds[0].get("index").and_then(|v| v.as_str()), Some("0x1"));
        assert_eq!(wds[0].get("amount").and_then(|v| v.as_str()), Some("0x3e8"));
        assert_eq!(wds[1].get("index").and_then(|v| v.as_str()), Some("0x2"));
        assert_eq!(wds[1].get("amount").and_then(|v| v.as_str()), Some("0x7d0"));

        // sha256 of 48×0xaa / 48×0xbb with first byte forced to 0x01
        let vh = params[1].as_array().unwrap();
        assert_eq!(vh.len(), 2);
        assert_eq!(
            vh[0].as_str(),
            Some("0x01659f8a49133759d495ee5d15262cdc0050f9027e20c7bed3e0599e27adec4b")
        );
        assert_eq!(
            vh[1].as_str(),
            Some("0x018fc9d98c32189fe8232b46db86446b16895b4e2a911803d4b9c1d229838914")
        );

        assert_eq!(
            params[2].as_str(),
            Some("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
        );

        let reqs = params[3].as_array().unwrap();
        assert!(reqs.is_empty());
    }

    #[test]
    fn write_new_payload_params_exec_requests() {
        let block = make_signed_block(SAMPLE_PAYLOAD_SSZ, &[], [&[], &[0x02], &[0x03]], [0u8; 32]);
        let mut out = Vec::new();
        write_new_payload_params_fulu(&block, &mut out).unwrap();

        let val = simd_json::to_borrowed_value(&mut out).unwrap();
        let reqs = val.as_array().unwrap()[3].as_array().unwrap();
        // empty deposit list skipped; type byte prepended to the others
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].as_str(), Some("0x0102"));
        assert_eq!(reqs[1].as_str(), Some("0x0203"));
    }

    #[test]
    fn write_new_payload_params_gloas_bal_payload() {
        // A real gloas payload always carries the BAL offset and slot_number;
        // the encoder must not fold the BAL bytes into the withdrawals slice.
        let mut wd = Vec::new();
        wd.extend_from_slice(&1u64.to_le_bytes());
        wd.extend_from_slice(&42u64.to_le_bytes());
        wd.extend_from_slice(&[0x99u8; 20]);
        wd.extend_from_slice(&1000u64.to_le_bytes());
        let payload = make_gloas_payload(&wd, &[0xAA, 0xBB, 0xCC], 12345);
        let envelope = make_signed_envelope(&payload, [&[], &[], &[], &[], &[]]);

        let mut out = Vec::new();
        write_new_payload_params_gloas(&envelope, &[], &mut out).unwrap();

        let val = simd_json::to_borrowed_value(&mut out).unwrap();
        let ep = &val.as_array().unwrap()[0];
        assert_eq!(ep.get("transactions").and_then(|v| v.as_array()).map(|a| a.len()), Some(0));
        let wds = ep.get("withdrawals").and_then(|v| v.as_array()).unwrap();
        assert_eq!(wds.len(), 1);
        assert_eq!(wds[0].get("validatorIndex").and_then(|v| v.as_str()), Some("0x2a"));
        assert_eq!(wds[0].get("amount").and_then(|v| v.as_str()), Some("0x3e8"));
        // engine_newPayloadV5 (Amsterdam): RLP BAL as DATA, slotNumber as QUANTITY.
        assert_eq!(ep.get("blockAccessList").and_then(|v| v.as_str()), Some("0xaabbcc"));
        assert_eq!(ep.get("slotNumber").and_then(|v| v.as_str()), Some("0x3039"));
    }

    #[test]
    fn write_new_payload_params_gloas_five_request_types() {
        // Gloas ExecutionRequests has five lists (EIP-8282 adds
        // builder_deposits 0x03 and builder_exits 0x04); each non-empty list
        // becomes its own type-prefixed entry.
        let payload = make_gloas_payload(&[], &[], 1);
        let envelope =
            make_signed_envelope(&payload, [&[0x11], &[0x22], &[0x33], &[0x44], &[0x55]]);

        let mut out = Vec::new();
        write_new_payload_params_gloas(&envelope, &[], &mut out).unwrap();

        let val = simd_json::to_borrowed_value(&mut out).unwrap();
        let reqs = val.as_array().unwrap()[3].as_array().unwrap();
        assert_eq!(reqs.len(), 5);
        assert_eq!(reqs[0].as_str(), Some("0x0011"));
        assert_eq!(reqs[1].as_str(), Some("0x0122"));
        assert_eq!(reqs[2].as_str(), Some("0x0233"));
        assert_eq!(reqs[3].as_str(), Some("0x0344"));
        assert_eq!(reqs[4].as_str(), Some("0x0455"));
    }

    #[test]
    fn write_new_payload_params_heze_seven_request_types() {
        let payload = make_gloas_payload(&[], &[], 1);
        let envelope =
            make_signed_envelope(&payload, [&[0x11], &[], &[], &[], &[0x55], &[0x66], &[0x77]]);

        let mut out = Vec::new();
        write_new_payload_params_gloas(&envelope, &[], &mut out).unwrap();

        let val = simd_json::to_borrowed_value(&mut out).unwrap();
        let reqs = val.as_array().unwrap()[3].as_array().unwrap();
        assert_eq!(reqs.len(), 4);
        assert_eq!(reqs[0].as_str(), Some("0x0011"));
        assert_eq!(reqs[1].as_str(), Some("0x0455"));
        assert_eq!(reqs[2].as_str(), Some("0x0566"));
        assert_eq!(reqs[3].as_str(), Some("0x0677"));
    }

    #[test]
    fn write_new_payload_params_gloas_empty_builder_requests_skipped() {
        let payload = make_gloas_payload(&[], &[], 1);
        let envelope = make_signed_envelope(&payload, [&[0x11], &[], &[], &[], &[0x55]]);

        let mut out = Vec::new();
        write_new_payload_params_gloas(&envelope, &[], &mut out).unwrap();

        let val = simd_json::to_borrowed_value(&mut out).unwrap();
        let reqs = val.as_array().unwrap()[3].as_array().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].as_str(), Some("0x0011"));
        assert_eq!(reqs[1].as_str(), Some("0x0455"));
    }

    #[test]
    fn write_new_payload_params_spec_block() {
        let mut json = Vec::new();
        write_new_payload_params_fulu(SIGNED_BLOCK_SSZ, &mut json).unwrap();
        let actual = simd_json::to_owned_value(&mut json).unwrap();
        let expected = simd_json::to_owned_value(&mut SIGNED_BLOCK_PARAMS.to_vec()).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn write_new_payload_params_empty_variable_fields() {
        let block = make_signed_block(EMPTY_VAR_PAYLOAD_SSZ, &[], [&[], &[], &[]], [0u8; 32]);
        let mut out = Vec::new();
        write_new_payload_params_fulu(&block, &mut out).unwrap();

        let val = simd_json::to_borrowed_value(&mut out).unwrap();
        let ep = &val.as_array().unwrap()[0];
        assert_eq!(ep.get("extraData").and_then(|v| v.as_str()), Some("0x"));
        assert_eq!(ep.get("transactions").and_then(|v| v.as_array()).map(|a| a.len()), Some(0));
        assert_eq!(ep.get("withdrawals").and_then(|v| v.as_array()).map(|a| a.len()), Some(0));
    }

    #[test]
    fn write_new_payload_params_many_txs() {
        let block = make_signed_block(MANY_TX_PAYLOAD_SSZ, &[], [&[], &[], &[]], [0u8; 32]);
        let mut out = Vec::new();
        write_new_payload_params_fulu(&block, &mut out).unwrap();

        let val = simd_json::to_borrowed_value(&mut out).unwrap();
        let txs =
            val.as_array().unwrap()[0].get("transactions").and_then(|v| v.as_array()).unwrap();
        assert_eq!(txs.len(), 21);
        assert_eq!(txs[0].as_str(), Some("0x00"));
        assert_eq!(txs[20].as_str(), Some("0x141414141414141414141414141414141414141414"));
    }

    #[test]
    fn write_new_payload_params_too_short() {
        assert!(write_new_payload_params_fulu(&[0u8; 4], &mut Vec::new()).is_err());
    }

    #[test]
    fn write_new_payload_params_truncated_payload() {
        // body offsets point past the truncated end
        let block = make_signed_block(SAMPLE_PAYLOAD_SSZ, &[], [&[], &[], &[]], [0u8; 32]);
        let truncated = &block[..block.len() - 200];
        assert!(write_new_payload_params_fulu(truncated, &mut Vec::new()).is_err());
    }

    // ---------------------------------------------------------------------------
    // json_get_payload_to_tcache
    // ---------------------------------------------------------------------------

    fn frames() -> TProducer {
        TCache::producer(TCacheId::BoundaryProcessing, 1 << 24)
    }

    fn encode<T>(
        scratch: &mut TapeScratch,
        producer: &mut TProducer,
        json: &mut [u8],
        to_frame: impl FnMut(TapeValue<'_, '_>, &mut FrameOut<'_>) -> Result<T, crate::EngineError>,
    ) -> Result<(T, Vec<u8>), crate::EngineError> {
        let (encoded, read) =
            scratch.encode(json, producer, to_frame)?.expect("the tcache has room");
        Ok((encoded, producer.read_buffer(read).unwrap().to_vec()))
    }

    fn payload_frame(json: &mut [u8]) -> Result<Vec<u8>, crate::EngineError> {
        payload_frame_for_fork(json, false)
    }

    fn payload_frame_for_fork(
        json: &mut [u8],
        is_gloas: bool,
    ) -> Result<Vec<u8>, crate::EngineError> {
        let (mut scratch, mut producer) = (TapeScratch::new(FRAME_SLACK), frames());
        encode(&mut scratch, &mut producer, json, |root, out| {
            json_get_payload_to_tcache(
                root,
                out,
                if is_gloas { ForkName::Gloas } else { ForkName::Fulu },
            )
        })
        .map(|((), f)| f)
    }

    fn heze_payload_frame(json: &mut [u8]) -> Result<Vec<u8>, crate::EngineError> {
        let (mut scratch, mut producer) = (TapeScratch::new(FRAME_SLACK), frames());
        encode(&mut scratch, &mut producer, json, |root, out| {
            json_get_payload_to_tcache(root, out, ForkName::Heze)
        })
        .map(|((), f)| f)
    }

    fn blobs_frame(json: &mut [u8]) -> Result<(u8, Vec<u8>), crate::EngineError> {
        let (mut scratch, mut producer) = (TapeScratch::new(FRAME_SLACK), frames());
        encode(&mut scratch, &mut producer, json, json_get_blobs_to_tcache)
    }

    #[test]
    fn json_get_payload_to_tcache_matches_fixture() {
        let mut json = get_payload_json();
        let out = payload_frame(&mut json).unwrap();

        let requests_len = 12 + 76 + 116;
        let mut block_value = [0; 32];
        block_value[..8].copy_from_slice(&2_000_000_000_000_000_000u64.to_le_bytes());
        let mut expected = vec![0; PayloadFrame::HEADER_LEN];
        PayloadFrame::write_header(
            &mut expected,
            SAMPLE_PAYLOAD_SSZ.len(),
            requests_len,
            2,
            false,
            &block_value,
        );
        expected.extend_from_slice(SAMPLE_PAYLOAD_SSZ);
        for blob in 0..2u8 {
            expected.extend_from_slice(&[0xc0 + blob; 48]);
        }
        for offset in [12u32, 12, 12 + 76] {
            expected.extend_from_slice(&offset.to_le_bytes());
        }
        expected.extend_from_slice(&[0xaa; 76]);
        expected.extend_from_slice(&[0xbb; 116]);
        let tail_at = expected.len();
        for blob in 0..2u8 {
            for cell in 0..NUMBER_OF_COLUMNS {
                expected.extend_from_slice(&cell_proof(blob, cell));
            }
        }
        for blob in 0..2u8 {
            expected.extend_from_slice(&[0xb0 + blob; BYTES_PER_BLOB]);
        }
        assert_eq!(out, expected);

        let frame = PayloadFrame::parse(&out).expect("the frame parses");
        assert_eq!(frame.execution_payload, SAMPLE_PAYLOAD_SSZ);
        assert_eq!(frame.blob_count, 2);
        assert_eq!(frame.commitments, [[0xc0; 48], [0xc1; 48]].as_flattened());
        assert_eq!(frame.execution_requests.len(), requests_len);
        let after_payload = PayloadFrame::HEADER_LEN + SAMPLE_PAYLOAD_SSZ.len();
        assert_eq!(frame.after_payload, &expected[after_payload..]);
        assert_eq!(
            expected.len() - tail_at,
            2 * (PayloadFrame::CELL_PROOFS_PER_BLOB_LEN + BYTES_PER_BLOB)
        );
        assert_eq!(frame.cell_proofs.len(), 2 * PayloadFrame::CELL_PROOFS_PER_BLOB_LEN);
        assert_eq!(frame.block_value, block_value);
    }

    fn gloas_payload_json() -> Vec<u8> {
        let mut json = get_payload_json();
        let mut root = simd_json::to_owned_value(&mut json).unwrap();
        let payload = root["result"]["executionPayload"].as_object_mut().unwrap();
        payload.insert("blockAccessList".into(), "0xc20102".into());
        payload.insert("slotNumber".into(), "0x1234".into());
        root["result"]["executionRequests"] = simd_json::json!([
            format!("0x01{}", "aa".repeat(76)),
            format!("0x02{}", "bb".repeat(116)),
            format!("0x03{}", "cc".repeat(184)),
            format!("0x04{}", "dd".repeat(68)),
        ]);
        simd_json::to_vec(&root).unwrap()
    }

    #[test]
    fn get_payload_lays_requests_out_for_the_requested_fork() {
        let mut json = gloas_payload_json();
        let mut root = simd_json::to_owned_value(&mut json).unwrap();
        root["result"]["executionRequests"] = simd_json::json!([
            format!("0x04{}", "dd".repeat(68)),
            format!("0x05{}", "ee".repeat(132)),
            format!("0x06{}", "ff".repeat(100)),
        ]);
        let mut json = simd_json::to_vec(&root).unwrap();

        let bytes = heze_payload_frame(&mut json.clone()).unwrap();
        let frame = PayloadFrame::parse(&bytes).unwrap();
        let mut requests = [28u32, 28, 28, 28, 28, 96, 228]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        for (byte, len) in [(0xdd, 68), (0xee, 132), (0xff, 100)] {
            requests.extend(std::iter::repeat_n(byte, len));
        }
        assert_eq!(frame.execution_requests, requests);

        // Gloas has no PQ registration lists.
        assert!(payload_frame_for_fork(&mut json, true).is_err());
    }

    #[test]
    fn get_payload_v6_preserves_gloas_fields_and_builder_requests() {
        let bytes = payload_frame_for_fork(&mut gloas_payload_json(), true).unwrap();
        let frame = PayloadFrame::parse(&bytes).unwrap();

        // Shift the independent Fulu fixture's variable section by the new fields'
        // size.
        let mut expected = SAMPLE_PAYLOAD_SSZ[..528].to_vec();
        for at in [436, 504, 508] {
            let offset = u32::from_le_bytes(expected[at..at + 4].try_into().unwrap());
            expected[at..at + 4].copy_from_slice(&(offset + 12).to_le_bytes());
        }
        expected.extend_from_slice(&((SAMPLE_PAYLOAD_SSZ.len() + 12) as u32).to_le_bytes());
        expected.extend_from_slice(&0x1234u64.to_le_bytes());
        expected.extend_from_slice(&SAMPLE_PAYLOAD_SSZ[528..]);
        expected.extend_from_slice(&[0xc2, 1, 2]);
        assert_eq!(frame.execution_payload, expected);

        let mut requests =
            [20u32, 20, 96, 212, 396].into_iter().flat_map(u32::to_le_bytes).collect::<Vec<_>>();
        for (byte, len) in [(0xaa, 76), (0xbb, 116), (0xcc, 184), (0xdd, 68)] {
            requests.extend(std::iter::repeat_n(byte, len));
        }
        assert_eq!(frame.execution_requests, requests);

        let fulu = payload_frame(&mut get_payload_json()).unwrap();
        let fulu = PayloadFrame::parse(&fulu).unwrap();
        assert_eq!(frame.commitments, fulu.commitments);
        assert_eq!(frame.cell_proofs, fulu.cell_proofs);
        assert_eq!(frame.blobs, fulu.blobs);
        assert_eq!(frame.block_value, fulu.block_value);
    }

    #[test]
    fn get_payload_v6_requires_both_new_fields() {
        for field in ["slotNumber", "blockAccessList"] {
            let mut json = gloas_payload_json();
            let mut root = simd_json::to_owned_value(&mut json).unwrap();
            root["result"]["executionPayload"][field] = simd_json::OwnedValue::from(());
            let result = payload_frame_for_fork(&mut simd_json::to_vec(&root).unwrap(), true);
            assert!(result.is_err(), "{field} cannot be null");
        }
        assert!(payload_frame_for_fork(&mut get_payload_json(), true).is_err());
    }

    #[test]
    fn get_payload_v6_empty_execution_requests_still_has_five_lists() {
        let mut json = gloas_payload_json();
        let mut root = simd_json::to_owned_value(&mut json).unwrap();
        root["result"]["executionRequests"] = simd_json::json!([]);
        let bytes = payload_frame_for_fork(&mut simd_json::to_vec(&root).unwrap(), true).unwrap();
        let frame = PayloadFrame::parse(&bytes).unwrap();
        assert_eq!(frame.execution_requests, [20u32.to_le_bytes(); 5].as_flattened());
    }

    #[test]
    fn get_payload_rejects_request_types_from_a_different_fork() {
        assert!(payload_frame(&mut gloas_payload_json()).is_err());
        for requests in [
            simd_json::json!(["0x0500"]),
            simd_json::json!(["0x0300", "0x0300"]),
            simd_json::json!(["0x0400", "0x0300"]),
            simd_json::json!(["0x03"]),
        ] {
            let mut json = gloas_payload_json();
            let mut root = simd_json::to_owned_value(&mut json).unwrap();
            root["result"]["executionRequests"] = requests;
            assert!(payload_frame_for_fork(&mut simd_json::to_vec(&root).unwrap(), true).is_err());
        }
    }

    #[test]
    fn tape_scratch_is_reused_across_responses_and_errors() {
        let expected = payload_frame(&mut get_payload_json()).unwrap();
        let (mut scratch, mut producer) = (TapeScratch::new(FRAME_SLACK), frames());
        for _ in 0..2 {
            let mut missing_result = br#"{"jsonrpc":"2.0","id":1}"#.to_vec();
            let failed = encode(&mut scratch, &mut producer, &mut missing_result, |root, out| {
                json_get_payload_to_tcache(root, out, ForkName::Fulu)
            });
            assert!(failed.is_err());
            let mut json = get_payload_json();
            let encoded = encode(&mut scratch, &mut producer, &mut json, |root, out| {
                json_get_payload_to_tcache(root, out, ForkName::Fulu)
            });
            assert_eq!(encoded.unwrap().1, expected);
        }
    }

    #[test]
    fn json_get_payload_to_tcache_rejects_invalid_execution_requests() {
        let valid = format!("\"0x01{}\",\"0x02{}\"", "aa".repeat(76), "bb".repeat(116));
        for requests in [
            format!("\"0x02{}\",\"0x01{}\"", "bb".repeat(116), "aa".repeat(76)),
            format!("\"0x01{0}\",\"0x01{0}\"", "aa".repeat(76)),
            format!("\"0x03{}\"", "cc".repeat(8)),
            "\"0x01\"".to_owned(),
        ] {
            let json = String::from_utf8(get_payload_json()).unwrap().replace(&valid, &requests);
            let result = payload_frame(&mut json.into_bytes());
            assert!(result.is_err(), "{requests}");
        }
    }

    #[test]
    fn json_get_payload_to_tcache_rejects_a_short_blob() {
        let json = String::from_utf8(get_payload_json()).unwrap();
        let short = json.replacen(&"b1".repeat(BYTES_PER_BLOB), &"b1".repeat(64), 1);
        assert!(payload_frame(&mut short.into_bytes()).is_err());
    }

    #[test]
    fn json_get_payload_to_tcache_rejects_one_proof_per_blob() {
        let mut json = String::from_utf8(get_payload_json()).unwrap();
        let start = json.find("\"proofs\":[").unwrap() + "\"proofs\":[".len();
        let end = start + json[start..].find(']').unwrap();
        let two_proofs = format!("\"0x{}\",\"0x{}\"", "d0".repeat(48), "d1".repeat(48));
        json.replace_range(start..end, &two_proofs);
        assert!(payload_frame(&mut json.into_bytes()).is_err());
    }

    #[test]
    fn json_get_payload_to_tcache_rejects_a_misframed_commitment_or_proof() {
        let json = String::from_utf8(get_payload_json()).unwrap();
        let commitment = "c0".repeat(48);
        let first_proof = json.find("\"proofs\":[\"0x").unwrap() + "\"proofs\":[\"0x".len();
        for bad in [
            json.replacen(&commitment, &"c0".repeat(47), 1),
            json.replacen(&commitment, &"c0".repeat(49), 1),
            {
                let mut short_proof = json.clone();
                short_proof.replace_range(first_proof..first_proof + 2, "");
                short_proof
            },
        ] {
            assert!(payload_frame(&mut bad.into_bytes()).is_err());
        }
    }

    #[test]
    fn json_get_payload_to_tcache_rpc_error() {
        let mut json =
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"internal"}}"#.to_vec();
        assert!(payload_frame(&mut json).is_err());
    }

    #[test]
    fn json_get_payload_to_tcache_missing_result() {
        let mut json = br#"{"jsonrpc":"2.0","id":1}"#.to_vec();
        assert!(payload_frame(&mut json).is_err());
    }

    // ---------------------------------------------------------------------------
    // json_get_blobs_to_tcache
    // ---------------------------------------------------------------------------

    #[test]
    fn json_get_blobs_null_result() {
        let mut json = br#"{"jsonrpc":"2.0","id":1,"result":null}"#.to_vec();
        let (present, out) = blobs_frame(&mut json).unwrap();
        assert_eq!(present, 0);
        assert_eq!(out, 0u32.to_le_bytes());
    }

    #[test]
    fn json_get_blobs_with_items() {
        let proof = "a0".repeat(48);
        let blob_hex = "b0".repeat(32);
        let mut json =
            format!(r#"{{"result":[{{"proofs":["0x{proof}"],"blob":"0x{blob_hex}"}},null]}}"#)
                .into_bytes();
        let (present, out) = blobs_frame(&mut json).unwrap();
        assert_eq!(present, 1, "one of two present");

        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), 2);
        // item 0: present=1, proof_count=1, 48 proof bytes, blob_len=32, 32 blob bytes
        assert_eq!(out[4], 1);
        assert_eq!(out[5], 1);
        assert_eq!(&out[6..54], &[0xa0u8; 48]);
        assert_eq!(u32::from_le_bytes(out[54..58].try_into().unwrap()), 32);
        assert_eq!(&out[58..90], &[0xb0u8; 32]);
        // item 1: null → present=0
        assert_eq!(out[90], 0);
    }

    #[test]
    fn json_get_blobs_preserves_missing_positions() {
        let mut json =
            br#"{"result":[null,{"proofs":[],"blob":"0x01"},null,{"proofs":[],"blob":"0x02"},null]}"#
                .to_vec();
        let (present, out) = blobs_frame(&mut json).unwrap();
        assert_eq!(present, 2);
        assert_eq!(out, [5, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 2, 0]);
    }

    /// Each `"0x"` proof pads to 48 bytes, so two such items outgrow half
    /// the response by more than the slack.
    #[test]
    fn frame_past_the_tight_bound_is_rewritten_under_the_loose_one() {
        let item = format!(
            r#"{{"proofs":[{}],"blob":"0x{}"}}"#,
            vec![r#""0x""#; 255].join(","),
            "b0".repeat(BYTES_PER_BLOB)
        );
        let mut json = format!(r#"{{"result":[{item},{item}]}}"#).into_bytes();
        let item_len = 2 + 255 * 48 + 4 + BYTES_PER_BLOB;
        assert!(4 + 2 * item_len > json.len() / 2 + FRAME_SLACK, "premise: past the tight bound");

        let (present, out) = blobs_frame(&mut json).unwrap();

        assert_eq!(present, 2);
        assert_eq!(out.len(), 4 + 2 * item_len);
    }

    #[test]
    fn json_get_blobs_all_missing() {
        let mut json = br#"{"result":[null,null,null]}"#.to_vec();
        let (present, out) = blobs_frame(&mut json).unwrap();
        assert_eq!(present, 0);
        assert_eq!(out, [3, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn json_get_blobs_missing_result() {
        let mut json = br#"{"jsonrpc":"2.0","id":1}"#.to_vec();
        assert!(blobs_frame(&mut json).is_err());
    }
}
