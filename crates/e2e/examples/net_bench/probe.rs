//! Probe payload carried in a gossip publish frame. The payload is an
//! uncompressed snappy literal, so its fields sit at a fixed offset inside the
//! frame and can be read or patched without decompression.

use buffa::encoding::{decode_varint, encode_varint, varint_len};
use silver_common::{P2pStreamId, RelayFrame};
use silver_e2e::inject::{InjectError, build_local_frame, build_publish_frame};
use silver_relay_pool::GossipWriter;

pub const PROBE_LEN: usize = 3 * size_of::<u64>();
const SEQ: usize = 0;
const SCHEDULED: usize = 8;
const TURNAROUND: usize = 16;
// RPC.publish and Message.data are both field 2, length-delimited.
const PUBLISH_TAG: u8 = 2 << 3 | 2;
const DATA_TAG: u8 = 2 << 3 | 2;

#[derive(Clone, Copy, Debug)]
pub struct Probe {
    pub seq: u64,
    pub scheduled_ns: u64,
    pub turnaround_ns: u64,
}

impl Probe {
    fn read(payload: &[u8]) -> Self {
        let field = |at: usize| u64::from_le_bytes(payload[at..at + 8].try_into().unwrap());
        Self { seq: field(SEQ), scheduled_ns: field(SCHEDULED), turnaround_ns: field(TURNAROUND) }
    }
}

/// Reusable snappy-literal payload: `varint(len) | literal tag | payload`.
pub struct ProbeEncoder {
    snappy: Vec<u8>,
    payload_at: usize,
    wire_topic: String,
}

impl ProbeEncoder {
    pub fn new(payload_size: usize, wire_topic: String) -> Self {
        assert!(payload_size >= PROBE_LEN, "payload must hold the probe fields");
        let mut snappy = Vec::with_capacity(payload_size + 16);
        encode_varint(payload_size as u64, &mut snappy);
        let literal_len = payload_size - 1;
        match literal_len {
            0..60 => snappy.push((literal_len as u8) << 2),
            _ => {
                let bytes = (literal_len.ilog2() / 8 + 1) as usize;
                snappy.push((59 + bytes as u8) << 2);
                snappy.extend_from_slice(&literal_len.to_le_bytes()[..bytes]);
            }
        }
        let payload_at = snappy.len();
        snappy.resize(payload_at + payload_size, 0);
        Self { snappy, payload_at, wire_topic }
    }

    pub fn publish(
        &mut self,
        outbound: &mut GossipWriter,
        seq: u64,
        scheduled_ns: u64,
    ) -> Result<RelayFrame, InjectError> {
        let payload = &mut self.snappy[self.payload_at..];
        payload[SEQ..SEQ + 8].copy_from_slice(&seq.to_le_bytes());
        payload[SCHEDULED..SCHEDULED + 8].copy_from_slice(&scheduled_ns.to_le_bytes());
        payload[TURNAROUND..TURNAROUND + 8].fill(0);
        build_publish_frame(outbound, &self.wire_topic, &self.snappy)
    }
}

/// An inbound NetworkIngress frame: `P2pStreamId | RPC`.
pub struct InboundFrame<'a> {
    rpc: &'a [u8],
    payload_at: usize,
}

impl<'a> InboundFrame<'a> {
    pub fn parse(frame: &'a [u8]) -> Option<Self> {
        let rpc = frame.get(size_of::<P2pStreamId>()..)?;
        let payload_at = probe_offset(rpc)?;
        (rpc.len() >= payload_at + PROBE_LEN).then_some(Self { rpc, payload_at })
    }

    pub fn probe(&self) -> Probe {
        Probe::read(&self.rpc[self.payload_at..])
    }

    /// Copies the RPC body into `outbound` with the turnaround field set.
    pub fn echo(
        &self,
        outbound: &mut GossipWriter,
        turnaround_ns: u64,
    ) -> Result<RelayFrame, InjectError> {
        let rpc_len = self.rpc.len();
        let prefix_len = buffa::encoding::varint_len(rpc_len as u64);
        let total = prefix_len + rpc_len;
        build_local_frame(outbound, total, |mut cursor| {
            encode_varint(rpc_len as u64, &mut cursor);
            cursor.copy_from_slice(self.rpc);
            let at = self.payload_at + TURNAROUND;
            cursor[at..at + 8].copy_from_slice(&turnaround_ns.to_le_bytes());
        })
    }
}

/// Offset of the literal payload within an RPC holding one publish.
fn probe_offset(rpc: &[u8]) -> Option<usize> {
    let mut cursor = rpc.strip_prefix(&[PUBLISH_TAG])?;
    let message_len = usize::try_from(decode_varint(&mut cursor).ok()?).ok()?;
    let mut message = cursor.get(..message_len)?;
    let data = loop {
        let (&tag, rest) = message.split_first()?;
        message = rest;
        let len = usize::try_from(decode_varint(&mut message).ok()?).ok()?;
        let (field, rest) = message.split_at_checked(len)?;
        if tag == DATA_TAG {
            break field;
        }
        message = rest;
    };
    let mut snappy = data;
    let payload_len = decode_varint(&mut snappy).ok()?;
    let (&literal, _) = snappy.split_first()?;
    // Literal tags carry kind 0; tags 60..=63 append 1..=4 length bytes.
    if literal & 3 != 0 {
        return None;
    }
    let extra = (literal >> 2).saturating_sub(59) as usize;
    let header = varint_len(payload_len) + 1 + extra;
    Some(data.as_ptr() as usize - rpc.as_ptr() as usize + header)
}

#[cfg(test)]
mod tests {
    use super::*;

    // GossipReadState consumes the wire prefix and prepends the stream id.
    fn ingress(mut wire: &[u8]) -> Vec<u8> {
        let len = decode_varint(&mut wire).unwrap();
        assert_eq!(len, wire.len() as u64);
        let mut frame = vec![0; size_of::<P2pStreamId>()];
        frame.extend_from_slice(wire);
        frame
    }

    #[test]
    fn publishing_and_echoing_use_local_capacity_until_network_finishes_the_batch() {
        // Each frame exceeds the full 1 KiB control budget.
        let mut writer = GossipWriter::new(8 << 10);
        let deliveries = writer.deliveries();
        let mut encoder = ProbeEncoder::new(2048, "/eth2/abcd1234/beacon_block/ssz_snappy".into());
        let publish = encoder.publish(&mut writer, 1, 2).unwrap();
        let bytes = deliveries.claim(publish.ticket).unwrap();
        let incoming = ingress(&bytes);
        let echo = InboundFrame::parse(&incoming).unwrap().echo(&mut writer, 3).unwrap();
        assert_eq!(publish.ticket.instance, echo.ticket.instance);
        assert_eq!(writer.next_seq(), 0, "no control IDs consumed");
        writer.finish_pass(2);
        deliveries.complete_through(1);
        writer.reclaim();
        let reply = deliveries.claim(echo.ticket).expect("second send still queued");
        deliveries.complete_through(2);
        writer.reclaim();
        assert!(deliveries.claim(publish.ticket).is_none());
        assert!(deliveries.claim(echo.ticket).is_none());
        assert_eq!(InboundFrame::parse(&ingress(&reply)).unwrap().probe().turnaround_ns, 3);
    }

    #[test]
    fn frames_round_trip_and_echo_patches_only_the_turnaround() {
        for payload_size in [PROBE_LEN, 59, 60, 300, 70_000] {
            let mut outbound = GossipWriter::new(1 << 23);
            let reader = outbound.deliveries();
            let mut encoder = ProbeEncoder::new(payload_size, "/eth2/abcd1234/x/ssz_snappy".into());
            let read = encoder.publish(&mut outbound, 7, 1234).unwrap();
            let acquired = reader.claim_owner(read.ticket).unwrap();
            let frame = ingress(acquired.as_ref());

            let inbound = InboundFrame::parse(&frame).unwrap();
            let probe = inbound.probe();
            assert_eq!((probe.seq, probe.scheduled_ns, probe.turnaround_ns), (7, 1234, 0));
            let data = snap::raw::Decoder::new().decompress_vec(&encoder.snappy).unwrap();
            assert_eq!(data.len(), payload_size);

            let echoed = inbound.echo(&mut outbound, 99).unwrap();
            let acquired = reader.claim_owner(echoed.ticket).unwrap();
            let frame = ingress(acquired.as_ref());
            let probe = InboundFrame::parse(&frame).unwrap().probe();
            assert_eq!((probe.seq, probe.scheduled_ns, probe.turnaround_ns), (7, 1234, 99));
        }
    }
}
