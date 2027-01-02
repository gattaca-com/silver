use flux_profiler::timed;
use silver_beacon_state_data::{Slot, SpecConfig};
use silver_common::{
    BeaconApiRequest, BidPolicy, PayloadFrame, ProduceBlockFailure, ProducedBlock,
    json_fields::{parse_hex, parse_uint64},
    merkle::sha256,
    routes, typed,
};
use silver_pbs::BuilderConfig;

use crate::{
    ctx::ApiCtx,
    http::{
        response::Response,
        router::{Outcome, Request, SSZ_MEDIA_TYPE},
    },
};

pub(crate) fn produce_block_v3(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    let Some(slot) = proposal_slot(req, resp) else {
        return;
    };
    if ctx.spec.gloas_active_at_slot(slot) {
        return resp.error(400, "produceBlockV3 serves forks through Fulu; use produceBlockV4");
    }
    if ctx.node_status.execution_optimistic() {
        return resp.error(503, "the head is optimistic, and validators must not propose on it");
    }
    let Some((randao_reveal, graffiti)) = proposal_query(req, resp) else {
        return;
    };
    let builder_boost_factor = match req.query_value("builder_boost_factor") {
        None => BidPolicy::default().builder_boost_factor,
        Some(text) => match parse_uint64(&text) {
            Some(factor) => factor,
            None => return resp.error(400, "builder_boost_factor is a uint64 query parameter"),
        },
    };
    // Without a sidecar the block must not wait for a bid.
    let builder_boost_factor = if ctx.has_sidecar { builder_boost_factor } else { 0 };
    let bid_policy = BidPolicy { builder_boost_factor, ..BidPolicy::default() };
    resp.defer(Outcome::AwaitingProducedBlock(ProduceBlockRequest {
        slot,
        randao_reveal,
        graffiti: ctx.graffiti.stamp(graffiti),
        bid_policy,
        builder_config: None,
        include_payload: true,
    }));
}

pub(crate) fn produce_block_v4(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    let Some(slot) = proposal_slot(req, resp) else {
        return;
    };
    if !ctx.spec.gloas_active_at_slot(slot) {
        return resp.error(400, "produceBlockV4 serves Gloas onward; use produceBlockV3");
    }
    if ctx.node_status.execution_optimistic() {
        return resp.error(503, "the head is optimistic, and validators must not propose on it");
    }
    if req.eth_consensus_version != Some(ctx.spec.fork_at_slot(slot)) {
        return resp.error(400, "Eth-Consensus-Version must name the slot's fork");
    }
    let include_payload = match req.query_value("include_payload").as_deref() {
        Some("true") => true,
        Some("false") => false,
        _ => return resp.error(400, "include_payload is a required boolean query parameter"),
    };
    let Some((randao_reveal, graffiti)) = proposal_query(req, resp) else {
        return;
    };
    if !req.body_is_ssz() {
        return resp.error(415, "only an SSZ BuilderConfig body is read");
    }
    let Some(builder_config) = BuilderConfig::parse(req.body) else {
        return resp.error(400, "invalid BuilderConfig");
    };
    let bid_policy = BidPolicy {
        min_bid: builder_config.min_bid(),
        builder_boost_factor: builder_config.builder_boost_factor(),
    };
    // Held for the boundary tile's bid requests and the winner's URL.
    let builder_config = builder_config.entries().next().is_some().then(|| req.body.into());
    resp.defer(Outcome::AwaitingProducedBlock(ProduceBlockRequest {
        slot,
        randao_reveal,
        graffiti: ctx.graffiti.stamp(graffiti),
        bid_policy,
        builder_config,
        include_payload,
    }));
}

fn proposal_slot(req: &Request<'_>, resp: &mut Response<'_>) -> Option<Slot> {
    if !req.accepts_ssz() {
        resp.error(406, "only application/octet-stream is served");
        return None;
    }
    let slot = req.params.get("slot").expect("{slot} in the route pattern");
    let slot = parse_uint64(slot);
    if slot.is_none() {
        resp.error(400, "invalid slot");
    }
    slot
}

fn proposal_query(req: &Request<'_>, resp: &mut Response<'_>) -> Option<([u8; 96], [u8; 32])> {
    let Some(randao_reveal) = req.query_value("randao_reveal").and_then(|text| parse_hex(&text))
    else {
        resp.error(400, "randao_reveal is a required BLSSignature query parameter");
        return None;
    };
    let graffiti = match req.query_value("graffiti") {
        None => [0; 32],
        Some(text) => match parse_graffiti(&text) {
            Some(graffiti) => graffiti,
            None => {
                resp.error(400, "invalid graffiti");
                return None;
            }
        },
    };
    Some((randao_reveal, graffiti))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProduceBlockRequest {
    slot: Slot,
    randao_reveal: [u8; 96],
    graffiti: [u8; 32],
    bid_policy: BidPolicy,
    /// The SSZ `BuilderConfig`, when it names a builder.
    builder_config: Option<Box<[u8]>>,
    include_payload: bool,
}

impl ProduceBlockRequest {
    pub(crate) fn state_request(&self, request_id: u64) -> BeaconApiRequest {
        BeaconApiRequest::ProduceBlock {
            request_id,
            slot: self.slot,
            randao_reveal: self.randao_reveal,
            graffiti: self.graffiti,
            bid_policy: self.bid_policy,
            builder_config_hash: self.builder_config.as_deref().map(sha256),
        }
    }

    pub(crate) fn builder_config(&self) -> Option<BuilderConfig<'_>> {
        BuilderConfig::parse(self.builder_config.as_deref()?)
    }

    /// Only a URL that is a valid header value is echoed.
    fn builder_url(&self, entry: u32) -> Option<&str> {
        let url = self.builder_config()?.entries().nth(entry as usize)?.url();
        url.iter().all(u8::is_ascii_graphic).then(|| str::from_utf8(url).expect("ascii"))
    }

    #[timed]
    pub(crate) fn respond(
        &self,
        resp: &mut Response<'_>,
        block: Result<ProducedBlock, ProduceBlockFailure>,
        reader: &mut typed::Reader<routes::BeaconApi>,
        spec: &SpecConfig,
    ) {
        let block = match block {
            Ok(block) => block,
            Err(ProduceBlockFailure::SlotNotProposable) => {
                return resp.error(400, "the slot does not follow the head");
            }
            Err(ProduceBlockFailure::InvalidRandaoReveal) => {
                return resp.error(400, "randao_reveal is not the proposer's signature");
            }
            Err(ProduceBlockFailure::NoFeeRecipient) => {
                return resp.error(400, "no fee recipient was prepared for the slot's proposer");
            }
            Err(ProduceBlockFailure::PayloadUnavailable) => {
                return resp.error(503, "the execution client built no payload");
            }
            Err(ProduceBlockFailure::Invalid | ProduceBlockFailure::Internal) => {
                return resp.error(500, "the block could not be produced");
            }
        };
        if spec.gloas_active_at_slot(self.slot) && !self.include_payload {
            return self.respond_without_payload(resp, &block, reader, spec);
        }
        let Some(payload) = block.payload else {
            return self.respond_without_payload(resp, &block, reader, spec);
        };
        let header = reader.acquire_in::<routes::BeaconStateHandoff>(block.header);
        let payload = reader.acquire_in::<routes::BoundaryProcessing>(payload);
        let (Ok((head, _)), Ok((payload, _))) = (header.buffer(), payload.buffer()) else {
            silver_log::warn!(slot = self.slot, "produced block unavailable");
            return resp.error(500, "the block could not be read");
        };
        let Some(payload) = PayloadFrame::parse(payload) else {
            silver_log::error!(slot = self.slot, "produced block's payload frame is misframed");
            return resp.error(500, "the block could not be read");
        };
        if spec.gloas_active_at_slot(self.slot) {
            let Some(envelope) = &block.envelope_header else {
                return resp.error(500, "the local envelope is unavailable");
            };
            let envelope_at = 4 * 4 + head.len();
            let proofs_at = envelope_at +
                envelope.len() +
                payload.execution_payload.len() +
                payload.execution_requests.len();
            let blobs_at = proofs_at + payload.cell_proofs.len();
            let offsets = [16u32, envelope_at as u32, proofs_at as u32, blobs_at as u32]
                .map(u32::to_le_bytes)
                .concat();
            let payload_value = wei_decimal(&block.execution_payload_value);
            let block_value = wei_decimal(&block.consensus_block_value);
            let headers = [
                ("Eth-Consensus-Version", spec.fork_at_slot(self.slot).name()),
                ("Eth-Execution-Payload-Included", "true"),
                ("Eth-Execution-Payload-Value", payload_value.as_str()),
                ("Eth-Consensus-Block-Value", block_value.as_str()),
            ];
            return resp.send(200, Some(SSZ_MEDIA_TYPE), &headers, &[
                &offsets,
                head,
                envelope,
                payload.execution_payload,
                payload.execution_requests,
                payload.cell_proofs,
                payload.blobs,
            ]);
        }
        let Some((before_payload, bls_changes)) = head.split_at_checked(block.payload_at as usize)
        else {
            silver_log::error!(
                slot = self.slot,
                "produced block is shorter than its payload offset"
            );
            return resp.error(500, "the block could not be read");
        };
        let payload_value = wei_decimal(&block.execution_payload_value);
        let block_value = wei_decimal(&block.consensus_block_value);
        let headers = [
            ("Eth-Consensus-Version", spec.fork_at_slot(self.slot).name()),
            ("Eth-Execution-Payload-Blinded", "false"),
            ("Eth-Execution-Payload-Value", payload_value.as_str()),
            ("Eth-Consensus-Block-Value", block_value.as_str()),
        ];
        let parts = [before_payload, payload.execution_payload, bls_changes, payload.after_payload];
        resp.send(200, Some(SSZ_MEDIA_TYPE), &headers, &parts);
    }
}

impl ProduceBlockRequest {
    /// A Fulu `BlindedBeaconBlock` or a Gloas `BeaconBlock`: a bid commits to
    /// the payload, which is not included.
    fn respond_without_payload(
        &self,
        resp: &mut Response<'_>,
        block: &ProducedBlock,
        reader: &mut typed::Reader<routes::BeaconApi>,
        spec: &SpecConfig,
    ) {
        let acquired = reader.acquire_in::<routes::BeaconStateHandoff>(block.header);
        let Ok((beacon_block, _)) = acquired.buffer() else {
            silver_log::warn!(slot = self.slot, "produced block unavailable");
            return resp.error(500, "the block could not be read");
        };
        let payload_value = wei_decimal(&block.execution_payload_value);
        let block_value = wei_decimal(&block.consensus_block_value);
        let payload_header = if spec.gloas_active_at_slot(self.slot) {
            ("Eth-Execution-Payload-Included", "false")
        } else {
            ("Eth-Execution-Payload-Blinded", "true")
        };
        let builder_url = block.builder_entry.and_then(|entry| self.builder_url(entry));
        let headers = [
            ("Eth-Consensus-Version", spec.fork_at_slot(self.slot).name()),
            payload_header,
            ("Eth-Execution-Payload-Value", payload_value.as_str()),
            ("Eth-Consensus-Block-Value", block_value.as_str()),
            ("Eth-Builder-Url", builder_url.unwrap_or_default()),
        ];
        let headers = if builder_url.is_some() { &headers[..] } else { &headers[..4] };
        resp.send(200, Some(SSZ_MEDIA_TYPE), headers, &[beacon_block]);
    }
}

/// Prysm sends graffiti from proposer settings unpadded; the block carries
/// it zero-padded on the right.
fn parse_graffiti(text: &str) -> Option<[u8; 32]> {
    let hex = text.strip_prefix("0x")?;
    let mut graffiti = [0; 32];
    hex::decode_to_slice(hex, graffiti.get_mut(..hex.len() / 2)?).ok()?;
    Some(graffiti)
}

fn wei_decimal(little_endian: &[u8; 32]) -> String {
    let mut limbs = [0u64; 4];
    for (limb, bytes) in limbs.iter_mut().zip(little_endian.chunks_exact(8)) {
        *limb = u64::from_le_bytes(bytes.try_into().expect("8 bytes"));
    }
    let mut digits = Vec::new();
    loop {
        let mut remainder = 0u128;
        for limb in limbs.iter_mut().rev() {
            let current = (remainder << 64) | u128::from(*limb);
            *limb = (current / 10) as u64;
            remainder = current % 10;
        }
        digits.push(b'0' + remainder as u8);
        if limbs == [0; 4] {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).expect("ascii digits")
}

#[cfg(test)]
mod tests {
    use silver_httpcore::ParsedRequest;

    use super::*;
    use crate::{
        http::router::Outcome,
        submission::tests::{SLOT, ctx},
        testing::{dispatch, request, status_code},
    };

    fn get(query: &str, accept: Option<&str>) -> (Outcome, Vec<u8>) {
        get_with_sidecar(true, query, accept)
    }

    fn get_with_sidecar(
        has_sidecar: bool,
        query: &str,
        accept: Option<&str>,
    ) -> (Outcome, Vec<u8>) {
        let path = format!("/eth/v3/validator/blocks/{}", SLOT + 1);
        let mut ctx = ctx();
        ctx.has_sidecar = has_sidecar;
        dispatch(&ctx, &ParsedRequest { query, accept, ..request("GET", &path) })
    }

    fn randao() -> String {
        format!("randao_reveal=0x{}", "11".repeat(96))
    }

    #[test]
    fn request_defers_to_the_state_tile_with_the_query() {
        let query = format!("{}&graffiti=0x{}", randao(), "22".repeat(32));
        let (outcome, out) = get(&query, Some(SSZ_MEDIA_TYPE));
        assert!(out.is_empty());
        assert_eq!(
            outcome,
            Outcome::AwaitingProducedBlock(ProduceBlockRequest {
                slot: SLOT + 1,
                randao_reveal: [0x11; 96],
                graffiti: [0x22; 32],
                bid_policy: BidPolicy::default(),
                builder_config: None,
                include_payload: true,
            })
        );
    }

    #[test]
    fn builder_boost_factor_weights_the_bid() {
        let (outcome, _) =
            get(&format!("{}&builder_boost_factor=0", randao()), Some(SSZ_MEDIA_TYPE));
        let Outcome::AwaitingProducedBlock(request) = outcome else { panic!("{outcome:?}") };
        assert_eq!(request.bid_policy, BidPolicy { builder_boost_factor: 0, min_bid: 0 });

        let (outcome, out) =
            get(&format!("{}&builder_boost_factor=-1", randao()), Some(SSZ_MEDIA_TYPE));
        assert_eq!(outcome, Outcome::Response(None));
        assert_eq!(status_code(&out), "400");
    }

    #[test]
    fn no_bid_is_asked_without_a_sidecar() {
        let query = format!("{}&builder_boost_factor=150", randao());
        for (has_sidecar, expected) in [(true, 150), (false, 0)] {
            let (outcome, _) = get_with_sidecar(has_sidecar, &query, Some(SSZ_MEDIA_TYPE));
            let Outcome::AwaitingProducedBlock(request) = outcome else { panic!("{outcome:?}") };
            assert_eq!(request.bid_policy.builder_boost_factor, expected);
        }
    }

    fn zero_padded(text: &[u8]) -> [u8; 32] {
        let mut padded = [0; 32];
        padded[..text.len()].copy_from_slice(text);
        padded
    }

    #[test]
    fn missing_graffiti_carries_only_the_client_version() {
        let (outcome, _) = get(&randao(), Some(SSZ_MEDIA_TYPE));
        let Outcome::AwaitingProducedBlock(request) = outcome else { panic!("{outcome:?}") };
        assert_eq!(request.graffiti, zero_padded(b"SV0000"));
    }

    #[test]
    fn json_only_client_is_a_406() {
        let (outcome, out) = get(&randao(), Some("application/json"));
        assert_eq!(outcome, Outcome::Response(None));
        assert_eq!(status_code(&out), "406");
    }

    #[test]
    fn short_graffiti_is_zero_padded_after_the_client_version() {
        let (outcome, _) = get(&format!("{}&graffiti=0x6869", randao()), Some(SSZ_MEDIA_TYPE));
        let Outcome::AwaitingProducedBlock(request) = outcome else { panic!("{outcome:?}") };
        assert_eq!(request.graffiti, zero_padded(b"hi SV0000"));
    }

    #[test]
    fn missing_or_malformed_parameters_are_400() {
        for query in [
            String::new(),
            "randao_reveal=0x11".to_owned(),
            format!("{}&graffiti=0x222", randao()),
            format!("{}&graffiti=0x{}", randao(), "22".repeat(33)),
        ] {
            let (outcome, out) = get(&query, Some(SSZ_MEDIA_TYPE));
            assert_eq!(outcome, Outcome::Response(None), "{query}");
            assert_eq!(status_code(&out), "400", "{query}");
        }
    }

    /// A Gloas node: the submission fixture's slot, with Gloas active.
    fn gloas_ctx() -> ApiCtx {
        let mut ctx = ctx();
        ctx.spec.gloas_fork_epoch = 0;
        ctx
    }

    const BUILDER_CONFIG_FIXED: usize = 8 + 8 + 4;

    /// A framed `BuilderEntry` with an empty URL and auth data.
    fn builder_entry(url: &[u8]) -> Vec<u8> {
        let message = [12u32.to_le_bytes().as_slice(), &(SLOT + 1).to_le_bytes()].concat();
        let auth = [100u32.to_le_bytes().as_slice(), &[0; 96], &message].concat();
        let auth_at = 36 + url.len() as u32;
        let offsets = [36, auth_at, auth_at + auth.len() as u32].map(u32::to_le_bytes).concat();
        [offsets, vec![0; 24], url.to_vec(), auth].concat()
    }

    fn builder_config(min_bid: u64, boost: u64, builders: &[u8]) -> Vec<u8> {
        let mut ssz = min_bid.to_le_bytes().to_vec();
        ssz.extend_from_slice(&boost.to_le_bytes());
        ssz.extend_from_slice(&(BUILDER_CONFIG_FIXED as u32).to_le_bytes());
        ssz.extend_from_slice(builders);
        ssz
    }

    fn post_v4(
        ctx: &ApiCtx,
        query: &str,
        version: Option<&str>,
        content_type: Option<&str>,
        body: &[u8],
    ) -> (Outcome, Vec<u8>) {
        let path = format!("/eth/v4/validator/blocks/{}", SLOT + 1);
        let req = ParsedRequest {
            query,
            accept: Some(SSZ_MEDIA_TYPE),
            content_type,
            eth_consensus_version: version,
            body,
            ..request("POST", &path)
        };
        dispatch(ctx, &req)
    }

    fn v4_query() -> String {
        format!("{}&include_payload=false", randao())
    }

    #[test]
    fn v4_defers_with_the_p2p_terms_of_the_builder_config() {
        let entry = builder_entry(b"");
        let offsets = [8u32, 8 + entry.len() as u32].map(u32::to_le_bytes).concat();
        let body = builder_config(7, 150, &[offsets, entry.clone(), entry].concat());
        let ctx = gloas_ctx();
        let (outcome, _) = post_v4(&ctx, &v4_query(), Some("gloas"), Some(SSZ_MEDIA_TYPE), &body);
        let Outcome::AwaitingProducedBlock(request) = outcome else { panic!("{outcome:?}") };
        assert_eq!(request.bid_policy, BidPolicy { min_bid: 7, builder_boost_factor: 150 });
        assert_eq!(request.slot, SLOT + 1);
        assert_eq!(request.builder_config.as_deref(), Some(&body[..]), "held for the bid requests");
        let BeaconApiRequest::ProduceBlock { builder_config_hash, .. } = request.state_request(1)
        else {
            unreachable!()
        };
        assert_eq!(builder_config_hash, Some(sha256(&body)));

        let body = builder_config(7, 150, &[]);
        let (outcome, _) = post_v4(&ctx, &v4_query(), Some("gloas"), Some(SSZ_MEDIA_TYPE), &body);
        let Outcome::AwaitingProducedBlock(request) = outcome else { panic!("{outcome:?}") };
        assert_eq!(request.builder_config, None, "no builder to ask");
    }

    #[test]
    fn only_a_header_safe_builder_url_is_echoed() {
        let [safe, unsafe_] = [&b"http://b:18550"[..], b"http://b\r\nX: 1"].map(builder_entry);
        let offsets = [8u32, 8 + safe.len() as u32].map(u32::to_le_bytes).concat();
        let body = builder_config(0, 100, &[offsets, safe, unsafe_].concat());
        let (outcome, _) =
            post_v4(&gloas_ctx(), &v4_query(), Some("gloas"), Some(SSZ_MEDIA_TYPE), &body);
        let Outcome::AwaitingProducedBlock(request) = outcome else { panic!("{outcome:?}") };
        assert_eq!(request.builder_url(0), Some("http://b:18550"));
        assert_eq!(request.builder_url(1), None, "a header break is not echoed");
        assert_eq!(request.builder_url(2), None, "no such entry");
    }

    #[test]
    fn proposal_cache_identity_covers_every_builder_setting() {
        let entries = [builder_entry(b"http://a"), builder_entry(b"http://b")];
        let identity = |entries: &[Vec<u8>; 2], id| {
            let offsets = [8u32, 8 + entries[0].len() as u32].map(u32::to_le_bytes).concat();
            let body = builder_config(0, 100, &[offsets, entries.concat()].concat());
            let (outcome, _) =
                post_v4(&gloas_ctx(), &v4_query(), Some("gloas"), Some(SSZ_MEDIA_TYPE), &body);
            let Outcome::AwaitingProducedBlock(request) = outcome else { panic!("{outcome:?}") };
            let BeaconApiRequest::ProduceBlock { builder_config_hash, .. } =
                request.state_request(id)
            else {
                unreachable!()
            };
            builder_config_hash.unwrap()
        };
        let original = identity(&entries, 1);
        assert_eq!(original, identity(&entries, 2));
        assert_ne!(original, identity(&[entries[1].clone(), entries[0].clone()], 1));
        assert_ne!(original, identity(&[builder_entry(b"http://c"), entries[1].clone()], 1));
        for offset in [12, 20, 28] {
            let mut changed = entries.clone();
            changed[0][offset..offset + 8].copy_from_slice(&7u64.to_le_bytes());
            assert_ne!(original, identity(&changed, 1));
        }
        let mut changed = entries.clone();
        changed[0].extend_from_slice(&[3; 48]);
        assert_ne!(original, identity(&changed, 1));
    }

    #[test]
    fn v4_refuses_what_it_cannot_read() {
        let ctx = gloas_ctx();
        let ssz = Some(SSZ_MEDIA_TYPE);
        let body = builder_config(0, 100, &[]);
        let short = &body[..BUILDER_CONFIG_FIXED - 1];
        let misplaced = [&body[..16], &21u32.to_le_bytes()].concat();
        let unordered = builder_config(0, 100, &[8u32.to_le_bytes(), 4u32.to_le_bytes()].concat());
        let opaque_entry = builder_config(0, 100, &[&4u32.to_le_bytes()[..], &[0xAB; 4]].concat());
        let cases: [(&str, Option<&str>, Option<&str>, &[u8], &str); 9] = [
            (&v4_query(), Some("gloas"), ssz, short, "400"),
            (&v4_query(), Some("gloas"), ssz, &misplaced, "400"),
            (&v4_query(), Some("gloas"), ssz, &unordered, "400"),
            (&v4_query(), Some("gloas"), ssz, &opaque_entry, "400"),
            (&v4_query(), Some("gloas"), Some("application/json"), &body, "415"),
            (&v4_query(), None, ssz, &body, "400"),
            (&v4_query(), Some("fulu"), ssz, &body, "400"),
            (&randao(), Some("gloas"), ssz, &body, "400"),
            (&format!("{}&include_payload=yes", randao()), Some("gloas"), ssz, &body, "400"),
        ];
        for (query, version, content_type, body, code) in cases {
            let (outcome, out) = post_v4(&ctx, query, version, content_type, body);
            assert_eq!(outcome, Outcome::Response(None), "{query} {version:?} {content_type:?}");
            assert_eq!(status_code(&out), code, "{query} {version:?} {content_type:?}");
        }
    }

    #[test]
    fn each_version_serves_only_its_forks() {
        let body = builder_config(0, 100, &[]);
        let (_, out) = post_v4(&ctx(), &v4_query(), Some("fulu"), Some(SSZ_MEDIA_TYPE), &body);
        assert_eq!(status_code(&out), "400", "v4 before Gloas");

        let path = format!("/eth/v3/validator/blocks/{}", SLOT + 1);
        let req = ParsedRequest {
            query: &randao(),
            accept: Some(SSZ_MEDIA_TYPE),
            ..request("GET", &path)
        };
        assert_eq!(status_code(&dispatch(&gloas_ctx(), &req).1), "400", "v3 at Gloas");
    }

    #[test]
    fn wei_decimal_renders_every_limb() {
        assert_eq!(wei_decimal(&[0; 32]), "0");
        let mut two_ether = [0; 32];
        two_ether[..8].copy_from_slice(&2_000_000_000_000_000_000u64.to_le_bytes());
        assert_eq!(wei_decimal(&two_ether), "2000000000000000000");
        let mut two_to_64 = [0; 32];
        two_to_64[8] = 1;
        assert_eq!(wei_decimal(&two_to_64), "18446744073709551616");
    }
}
