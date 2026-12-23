use serde::Deserialize;
use silver_beacon_state_data::ExecutionAddress;
use silver_common::{
    BeaconApiRequest, ProposerPreparation as PreparationRecord, json_fields::parse_uint64,
};
use silver_pbs::SidecarCall;

use crate::{
    ctx::ApiCtx,
    http::{
        ids::{body_entries, is_hex_bytes, parse_execution_address},
        response::Response,
        router::Request,
    },
};

/// The phrase `UnsupportedMediaType` carries in `types/http.yaml`.
pub(crate) const UNSUPPORTED_MEDIA_TYPE: &str = "Cannot read the supplied content type.";

/// `registerValidator` is the only schema here that declares a 415, and the
/// only one that declares an SSZ request body beside the JSON one.
pub(crate) fn post_register_validator(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    if !req.body_is_json() {
        resp.error(415, UNSUPPORTED_MEDIA_TYPE);
        return;
    }
    if ctx.spec.gloas_active_at_slot(ctx.node_status.wall_slot) {
        return resp.error(400, "validator registrations are served through Fulu");
    }
    if !ctx.has_sidecar {
        return resp.ok();
    }
    resp.await_sidecar(SidecarCall::RegisterValidators);
}

/// An index past the registry is dropped, as Lighthouse drops it: it cannot
/// propose within the epochs a preparation is kept, and clients resend each
/// epoch.
pub(crate) fn post_prepare_beacon_proposer(
    req: &Request<'_>,
    ctx: &ApiCtx,
    resp: &mut Response<'_>,
) {
    let Some(preparations) = received(req.body, resp, ProposerPreparation::well_formed) else {
        return;
    };
    let registry_len = ctx.read_state(|view| view.validators.count()) as u64;
    let records: Vec<_> = preparations
        .iter()
        .map(ProposerPreparation::record)
        .filter(|record| record.validator_index < registry_len)
        .collect();
    silver_log::debug!(
        count = preparations.len(),
        registered = records.len(),
        "proposer preparations received"
    );
    if records.is_empty() {
        return resp.ok();
    }

    resp.submit(
        records.len() * PreparationRecord::SIZE,
        |out| {
            for (chunk, record) in out.chunks_exact_mut(PreparationRecord::SIZE).zip(&records) {
                record.encode(chunk);
            }
        },
        |preparations| BeaconApiRequest::ProposerPreparations { preparations },
    );
}

/// The entries a body carries, or `None` having answered the 400 its schema
/// declares.
fn received<'a, T: Deserialize<'a>>(
    body: &'a [u8],
    resp: &mut Response<'_>,
    well_formed: impl Fn(&T) -> bool,
) -> Option<Vec<T>> {
    let entries = body_entries(body, resp)?;
    if !entries.iter().all(well_formed) {
        resp.error(400, "invalid entry in request body");
        return None;
    }
    Some(entries)
}

/// One entry of `prepareBeaconProposer`'s body. An index the registry does not
/// hold is well formed: the schema has it "may become active at a later
/// epoch".
#[derive(Deserialize)]
struct ProposerPreparation<'a> {
    validator_index: &'a str,
    fee_recipient: &'a str,
}

impl ProposerPreparation<'_> {
    fn well_formed(&self) -> bool {
        parse_uint64(self.validator_index).is_some() &&
            is_hex_bytes(self.fee_recipient, size_of::<ExecutionAddress>())
    }

    fn record(&self) -> PreparationRecord {
        PreparationRecord {
            validator_index: parse_uint64(self.validator_index).expect("checked well formed"),
            fee_recipient: parse_execution_address(self.fee_recipient)
                .expect("checked well formed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::{
        BeaconState, BeaconStateOwner, EpochStateFinalized, SLOTS_PER_EPOCH, SpecConfig, Validator,
    };
    use silver_common::TCacheProducer;
    use silver_httpcore::ParsedRequest;

    use super::*;
    use crate::{
        ctx::{anchor_ctx, test_ctx},
        http::{ids::MAX_BODY_IDS, router::Outcome},
        testing::{dispatch, dispatch_into, posting, submissions},
    };

    const REGISTER: &str = "/eth/v1/validator/register_validator";
    const PREPARE: &str = "/eth/v1/validator/prepare_beacon_proposer";

    const BODYLESS_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

    fn registration() -> String {
        format!(
            "{{\"message\":{{\"fee_recipient\":\"0x{fee}\",\"gas_limit\":\"30000000\",\
             \"timestamp\":\"1606824023\",\"pubkey\":\"0x{key}\"}},\"signature\":\"0x{sig}\"}}",
            fee = hex::encode([0xab; 20]),
            key = hex::encode([0xcd; 48]),
            sig = hex::encode([0xef; 96]),
        )
    }

    fn preparation() -> String {
        format!("{{\"validator_index\":\"1\",\"fee_recipient\":\"0x{}\"}}", hex::encode([0xab; 20]))
    }

    /// One well-formed entry per endpoint.
    fn entries() -> [(&'static str, String); 2] {
        [(REGISTER, registration()), (PREPARE, preparation())]
    }

    fn post(path: &str, content_type: Option<&str>, body: &str) -> Vec<u8> {
        dispatch(&anchor_ctx(), &ParsedRequest { content_type, ..posting(path, body) }).1
    }

    fn json_posting<'a>(path: &'a str, body: &'a str) -> ParsedRequest<'a> {
        ParsedRequest { content_type: Some("application/json"), ..posting(path, body) }
    }

    fn json_post(path: &str, body: &str) -> Vec<u8> {
        post(path, Some("application/json"), body)
    }

    fn assert_bad_request(response: &[u8], message: &str) {
        let text = String::from_utf8_lossy(response);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{text}");
        assert!(text.ends_with(&format!("{{\"code\":400,\"message\":\"{message}\"}}")), "{text}");
    }

    /// Every receipt endpoint answers the same bodyless 200: neither schema
    /// declares content under it. The suite runs against an empty anchor,
    /// which is when a validator client first sends these.
    #[test]
    fn well_formed_body_is_acknowledged_with_a_bodyless_200() {
        for (path, entry) in entries() {
            assert_eq!(json_post(path, &format!("[{entry}]")), BODYLESS_OK, "{path}");
            assert_eq!(json_post(path, &format!("[{entry},{entry}]")), BODYLESS_OK, "{path}");
        }
    }

    /// No schema here puts a `minItems` on its array, so an array naming
    /// nothing is still a body the node has received.
    #[test]
    fn empty_array_is_acknowledged_rather_than_refused() {
        for path in [REGISTER, PREPARE] {
            assert_eq!(json_post(path, "[]"), BODYLESS_OK, "{path}");
        }
    }

    #[test]
    fn body_that_is_not_the_schema_s_array_is_a_400() {
        for body in ["", "not json", "{}", "null", "[[]]", "[1]"] {
            assert_bad_request(&json_post(PREPARE, body), "invalid request body");
        }
    }

    /// The entry is the schema's object and its fields are still not the
    /// values the schema's patterns spell. A field left unchecked here is one
    /// the builder or the subnet would have to reject later, by which point
    /// there is no response left to say so through.
    #[test]
    fn entry_whose_fields_the_schema_s_patterns_reject_is_a_400() {
        for entry in [
            preparation().replace("\"1\"", "\"-1\""),
            preparation().replace("\"1\"", "\"+1\""),
            preparation().replace("0xabab", "0xzzzz"),
        ] {
            let response = json_post(PREPARE, &format!("[{entry}]"));
            assert_bad_request(&response, "invalid entry in request body");
        }
    }

    /// An SSZ-first client keys its downgrade to JSON on the 415 alone. Teku
    /// carries that downgrade in its registration request behind a flag its
    /// shipped client hardcodes off; were it on, any other code here would
    /// lose the registrations with no retry.
    #[test]
    fn non_json_content_type_is_a_415_on_the_one_schema_that_declares_it() {
        let body = format!("[{}]", registration());
        for content_type in ["application/octet-stream", "APPLICATION/OCTET-STREAM", "text/plain"] {
            let response = post(REGISTER, Some(content_type), &body);
            assert!(
                response.starts_with(b"HTTP/1.1 415 Unsupported Media Type\r\n"),
                "{content_type}: {}",
                String::from_utf8_lossy(&response)
            );
            assert!(response.ends_with(
                format!("{{\"code\":415,\"message\":\"{UNSUPPORTED_MEDIA_TYPE}\"}}").as_bytes()
            ));
        }
    }

    /// The other declares 400 and 500 and nothing else, so an SSZ body
    /// there is answered as the unreadable JSON it is.
    #[test]
    fn non_json_content_type_is_never_a_415_where_no_schema_declares_one() {
        let response = post(PREPARE, Some("application/octet-stream"), "\u{0}\u{1}\u{2}");
        assert_bad_request(&response, "invalid request body");
    }

    /// The cap answers before the entries are read, so an array no registry
    /// could hold is refused for its length rather than for the first field in
    /// it that fails.
    #[test]
    fn more_entries_than_the_cap_is_a_400_whatever_the_entries_hold() {
        let entry = "{\"validator_index\":\"1\",\"fee_recipient\":\"0x\"}";
        let past_cap = format!("[{}]", vec![entry; MAX_BODY_IDS + 1].join(","));
        assert_bad_request(&json_post(PREPARE, &past_cap), "too many entries in request body");

        let at_cap = format!("[{}]", vec![entry; MAX_BODY_IDS].join(","));
        assert_bad_request(&json_post(PREPARE, &at_cap), "invalid entry in request body");
    }

    fn ctx_with_validators(count: usize) -> ApiCtx {
        let seeds: Vec<_> = (0..count).map(|_| Validator::default()).collect();
        let state = BeaconState::for_test(EpochStateFinalized::default(), &seeds, 0);
        let mut owner = BeaconStateOwner::new(state);
        let anchor = owner.roll_fresh();
        owner.publish_state_id(anchor);
        test_ctx(&SpecConfig::mainnet(), owner.reader())
    }

    fn preparation_of(validator_index: u64, fee_recipient: u8) -> String {
        format!(
            "{{\"validator_index\":\"{validator_index}\",\"fee_recipient\":\"0x{}\"}}",
            hex::encode([fee_recipient; 20])
        )
    }

    #[test]
    fn preparations_are_forwarded_through_the_cache() {
        let body = format!("[{},{}]", preparation(), preparation_of(9, 0x11));
        let mut submissions = submissions();
        let (outcome, response) =
            dispatch_into(&ctx_with_validators(10), &posting(PREPARE, &body), &mut submissions);
        assert_eq!(response, BODYLESS_OK);
        let Outcome::Response(Some(BeaconApiRequest::ProposerPreparations { preparations })) =
            outcome
        else {
            panic!("{outcome:?}")
        };
        let written = submissions.read_buffer(preparations).unwrap();
        assert!(PreparationRecord::decode_all(written).eq([
            PreparationRecord { validator_index: 1, fee_recipient: [0xab; 20] },
            PreparationRecord { validator_index: 9, fee_recipient: [0x11; 20] },
        ]));
    }

    #[test]
    fn preparations_past_the_registry_are_dropped() {
        let body = format!("[{},{}]", preparation_of(10, 0x11), preparation_of(9, 0x22));
        let mut submissions = submissions();
        let (outcome, response) =
            dispatch_into(&ctx_with_validators(10), &posting(PREPARE, &body), &mut submissions);
        assert_eq!(response, BODYLESS_OK);
        let Outcome::Response(Some(BeaconApiRequest::ProposerPreparations { preparations })) =
            outcome
        else {
            panic!("{outcome:?}")
        };
        let written = submissions.read_buffer(preparations).unwrap();
        assert!(
            PreparationRecord::decode_all(written)
                .eq([PreparationRecord { validator_index: 9, fee_recipient: [0x22; 20] }])
        );

        let body = format!("[{},{}]", preparation_of(10, 0x11), preparation_of(u64::MAX, 0x22));
        let (outcome, response) = dispatch(&ctx_with_validators(10), &posting(PREPARE, &body));
        assert_eq!(response, BODYLESS_OK);
        assert_eq!(outcome, Outcome::Response(None), "nothing reaches the state tile");
    }

    #[test]
    fn registrations_wait_on_the_sidecar() {
        let mut ctx = anchor_ctx();
        ctx.has_sidecar = true;
        let body = format!("[{}]", registration());
        let (outcome, response) = dispatch(&ctx, &json_posting(REGISTER, &body));
        assert!(response.is_empty(), "answered once the sidecar has");
        assert_eq!(outcome, Outcome::AwaitingSidecarResponse(SidecarCall::RegisterValidators));
    }

    #[test]
    fn without_a_sidecar_registrations_are_acknowledged() {
        let body = format!("[{}]", registration());
        let (outcome, response) = dispatch(&anchor_ctx(), &json_posting(REGISTER, &body));
        assert_eq!(response, BODYLESS_OK);
        assert_eq!(outcome, Outcome::Response(None));
    }

    #[test]
    fn registrations_are_refused_on_gloas_slots() {
        for has_sidecar in [false, true] {
            let mut ctx = anchor_ctx();
            ctx.has_sidecar = has_sidecar;
            ctx.spec.gloas_fork_epoch = 10;
            ctx.node_status.wall_slot = 10 * SLOTS_PER_EPOCH;
            let body = format!("[{}]", registration());
            let (outcome, response) = dispatch(&ctx, &json_posting(REGISTER, &body));
            assert_bad_request(&response, "validator registrations are served through Fulu");
            assert_eq!(outcome, Outcome::Response(None));
        }
    }
}
