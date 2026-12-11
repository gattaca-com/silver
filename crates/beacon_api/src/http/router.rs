use std::borrow::Cow;

use silver_beacon_state_data::B256;
use silver_common::{BeaconApiRequest, ForkName, TCacheRead, TProducer};
use silver_httpcore::{ParsedRequest, Query};
use silver_pbs::SidecarCall;

use crate::{
    beacon::blocks::BlockRequest,
    ctx::ApiCtx,
    entry_signatures::EntrySignatures,
    events::ChannelSet,
    http::response::{DownloadBody, Response},
    submission::Submission,
    validator::{
        aggregate_attestation::AggregateRequest, execution_payload_envelope::EnvelopeRequest,
        produce_block::ProduceBlockRequest, sync_contribution::SyncCommitteeContributionRequest,
    },
};

const MAX_PARAMS: usize = 4;

const JSON_MEDIA_TYPE: &str = "application/json";
pub(crate) const SSZ_MEDIA_TYPE: &str = "application/octet-stream";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Method {
    Get,
    Post,
}

impl Method {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            _ => None,
        }
    }
}

pub(crate) type Handler = fn(&Request<'_>, &ApiCtx, &mut Response<'_>);

#[derive(Debug, PartialEq, Eq)]
#[must_use = "Stream and the awaiting outcomes leave the connection waiting on the caller"]
pub(crate) enum Outcome {
    Response(Option<BeaconApiRequest>),
    Stream(ChannelSet),
    Download(DownloadBody),
    AwaitingBlock(BlockRequest),
    AwaitingAggregate(AggregateRequest),
    AwaitingContribution(SyncCommitteeContributionRequest),
    AwaitingProducedBlock(ProduceBlockRequest),
    AwaitingEnvelope(EnvelopeRequest),
    AwaitingVerdicts(Submission),
    AwaitingSidecarResponse(SidecarCall),
    AwaitingBuilderPreferences { is_json: bool },
    AwaitingBlindedBlockLock { ssz: TCacheRead, block_root: B256 },
}

impl Default for Outcome {
    fn default() -> Self {
        Self::Response(None)
    }
}

// `method` and `path` become live with a handler that answers on more than the
// route it was dispatched by; until then only tests read them.
#[allow(dead_code)]
pub(crate) struct Request<'a> {
    pub(crate) method: Method,
    pub(crate) path: &'a str,
    pub(crate) params: Params<'a>,
    pub(crate) query: &'a str,
    pub(crate) accept: Option<&'a str>,
    pub(crate) content_type: Option<&'a str>,
    pub(crate) eth_consensus_version: Option<ForkName>,
    pub(crate) eth_builder_url: Option<&'a str>,
    pub(crate) eth_blob_data_included: Option<&'a str>,
    pub(crate) body: &'a [u8],
}

impl<'a> Request<'a> {
    pub(crate) fn query_value(&self, name: &str) -> Option<Cow<'a, str>> {
        Query::new(self.query).find_map(|(key, value)| (key == name).then_some(value))
    }

    pub(crate) fn accepts_ssz(&self) -> bool {
        self.accept.unwrap_or_default().split(',').any(|media_range| {
            media_range
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case(SSZ_MEDIA_TYPE)
        })
    }

    /// Whether the body is one this API will read as JSON — a request naming
    /// no media type included. The schemas that declare a 415 are the ones
    /// that also take an SSZ body, and a client sending SSZ says so: an
    /// SSZ-first client keys its downgrade to JSON on the 415 alone, so any
    /// other answer there loses the body with no retry.
    pub(crate) fn body_is_json(&self) -> bool {
        let Some(media_type) = self.media_type() else {
            return true;
        };
        media_type.eq_ignore_ascii_case(JSON_MEDIA_TYPE)
    }

    pub(crate) fn body_is_ssz(&self) -> bool {
        self.media_type().is_some_and(|media_type| media_type.eq_ignore_ascii_case(SSZ_MEDIA_TYPE))
    }

    /// The `Content-Type` header's media type, without the parameters that may
    /// follow it. `None` for a header that names none at all.
    fn media_type(&self) -> Option<&str> {
        let content_type = self.content_type?;
        let media_type = content_type.split(';').next().unwrap_or_default().trim();
        (!media_type.is_empty()).then_some(media_type)
    }
}

pub(crate) struct Params<'a> {
    entries: [(&'static str, &'a str); MAX_PARAMS],
    len: usize,
}

impl<'a> Params<'a> {
    pub(crate) fn get(&self, name: &str) -> Option<&'a str> {
        self.entries[..self.len].iter().find(|(n, _)| *n == name).map(|&(_, value)| value)
    }

    fn push(&mut self, name: &'static str, value: &'a str) {
        self.entries[self.len] = (name, value);
        self.len += 1;
    }
}

impl Default for Params<'_> {
    fn default() -> Self {
        Self { entries: [("", ""); MAX_PARAMS], len: 0 }
    }
}

enum Seg {
    Lit(&'static str),
    Param(&'static str),
}

struct Route {
    method: Method,
    segs: Vec<Seg>,
    handler: Handler,
    served_while_syncing: bool,
}

impl Route {
    fn capture<'p>(&self, path: &'p str) -> Option<Params<'p>> {
        let mut parts = path.strip_prefix('/')?.split('/');
        let mut params = Params::default();
        for seg in &self.segs {
            let part = parts.next()?;
            match seg {
                Seg::Lit(lit) if *lit == part => {}
                Seg::Param(name) => params.push(name, part),
                Seg::Lit(_) => return None,
            }
        }
        parts.next().is_none().then_some(params)
    }
}

pub(crate) struct Router {
    routes: Vec<Route>,
}

impl Router {
    /// Every route but those `served_while_syncing` names answers 503 until
    /// the node follows the chain.
    pub(crate) fn new(
        table: &[(Method, &'static str, Handler)],
        served_while_syncing: &[&str],
    ) -> Self {
        for pattern in served_while_syncing {
            assert!(
                table.iter().any(|&(_, route_pattern, _)| route_pattern == *pattern),
                "no route for {pattern}"
            );
        }
        let mut routes: Vec<Route> = Vec::with_capacity(table.len());
        for &(method, pattern, handler) in table {
            let segs = compile(pattern);
            assert!(
                !routes.iter().any(|r| r.method == method && same_match_set(&r.segs, &segs)),
                "duplicate route pattern: {pattern}"
            );
            let served_while_syncing = served_while_syncing.contains(&pattern);
            routes.push(Route { method, segs, handler, served_while_syncing });
        }
        Self { routes }
    }

    pub(crate) fn dispatch(
        &self,
        req: &ParsedRequest<'_>,
        ctx: &ApiCtx,
        submissions: &mut TProducer,
        signatures: &mut EntrySignatures,
        out: &mut Vec<u8>,
    ) -> Outcome {
        if req.from_web_page {
            silver_log::warn!("request from a web page refused: {}", req.path);
            Response::new(out, submissions).error(403, "requests from web pages are refused");
            return Outcome::Response(None);
        }

        let method = Method::parse(req.method);
        let mut path_known = false;
        for route in &self.routes {
            let Some(params) = route.capture(req.path) else { continue };
            if method != Some(route.method) {
                path_known = true;
                continue;
            }
            let request = Request {
                method: route.method,
                path: req.path,
                params,
                query: req.query,
                accept: req.accept,
                content_type: req.content_type,
                eth_consensus_version: req.eth_consensus_version.and_then(ForkName::from_name),
                eth_builder_url: req.eth_builder_url,
                eth_blob_data_included: req.eth_blob_data_included,
                body: req.body,
            };
            let mut response = Response::for_handler(out, submissions, signatures);
            if route.served_while_syncing || ctx.follows_chain(&mut response) {
                (route.handler)(&request, ctx, &mut response);
            }
            return response.outcome();
        }
        if path_known {
            Response::new(out, submissions).error(405, "method not allowed");
        } else {
            silver_log::warn!("unknown path: {}", req.path);
            Response::new(out, submissions).error(404, "unknown path");
        }
        Outcome::Response(None)
    }
}

fn compile(pattern: &'static str) -> Vec<Seg> {
    let stripped = pattern
        .strip_prefix('/')
        .unwrap_or_else(|| panic!("route pattern must start with '/': {pattern}"));
    let segs: Vec<_> = stripped
        .split('/')
        .map(|seg| match seg.strip_prefix('{') {
            Some(name) => Seg::Param(
                name.strip_suffix('}')
                    .unwrap_or_else(|| panic!("unterminated param in route pattern: {pattern}")),
            ),
            None => Seg::Lit(seg),
        })
        .collect();
    let params = segs.iter().filter(|s| matches!(s, Seg::Param(_))).count();
    assert!(params <= MAX_PARAMS, "route pattern exceeds {MAX_PARAMS} params: {pattern}");
    segs
}

/// Whether two compiled patterns match exactly the same set of paths —
/// param names don't affect matching, so they are ignored.
fn same_match_set(a: &[Seg], b: &[Seg]) -> bool {
    a.len() == b.len() &&
        a.iter().zip(b).all(|pair| match pair {
            (Seg::Lit(x), Seg::Lit(y)) => x == y,
            (Seg::Param(_), Seg::Param(_)) => true,
            _ => false,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ctx::anchor_ctx, testing::submissions};

    fn request<'a>(method: &'a str, path: &'a str) -> ParsedRequest<'a> {
        ParsedRequest {
            method,
            path,
            query: "",
            body: b"",
            accept: None,
            content_type: None,
            eth_consensus_version: None,
            eth_builder_url: None,
            eth_blob_data_included: None,
            from_web_page: false,
            host: None,
            version: 1,
            keep_alive: true,
        }
    }

    fn dispatch(router: &Router, method: &str, path: &str) -> Vec<u8> {
        let mut out = Vec::new();
        assert_eq!(
            router.dispatch(
                &request(method, path),
                &anchor_ctx(),
                &mut submissions(),
                &mut EntrySignatures::new(),
                &mut out,
            ),
            Outcome::Response(None)
        );
        out
    }

    fn body(response: &[u8]) -> &[u8] {
        let s = std::str::from_utf8(response).unwrap();
        &response[s.find("\r\n\r\n").unwrap() + 4..]
    }

    fn first(_req: &Request<'_>, _ctx: &ApiCtx, resp: &mut Response<'_>) {
        resp.json(b"first");
    }

    fn second(_req: &Request<'_>, _ctx: &ApiCtx, resp: &mut Response<'_>) {
        resp.json(b"second");
    }

    fn echo_params(req: &Request<'_>, _ctx: &ApiCtx, resp: &mut Response<'_>) {
        let mut joined = String::new();
        for name in ["state_id", "epoch", "a", "b", "c", "d"] {
            if let Some(value) = req.params.get(name) {
                joined.push_str(name);
                joined.push('=');
                joined.push_str(value);
                joined.push(';');
            }
        }
        resp.json(joined.as_bytes());
    }

    fn echo_media_type(req: &Request<'_>, _ctx: &ApiCtx, resp: &mut Response<'_>) {
        let verdict = if req.body_is_json() { "json" } else { "other" };
        resp.json(format!("{:?}|{verdict}", req.media_type()).as_bytes());
    }

    fn posted_with(content_type: Option<&str>) -> Vec<u8> {
        let router = Router::new(&[(Method::Post, "/submit", echo_media_type)], &[]);
        let mut out = Vec::new();
        let req = ParsedRequest {
            method: "POST",
            path: "/submit",
            query: "",
            body: b"",
            accept: None,
            content_type,
            eth_consensus_version: None,
            eth_builder_url: None,
            eth_blob_data_included: None,
            from_web_page: false,
            host: None,
            version: 1,
            keep_alive: true,
        };
        assert_eq!(
            router.dispatch(
                &req,
                &anchor_ctx(),
                &mut submissions(),
                &mut EntrySignatures::new(),
                &mut out,
            ),
            Outcome::Response(None)
        );
        out
    }

    /// RFC 9110 makes the media type case-insensitive and lets parameters
    /// follow it; a header that names none at all leaves the body unlabelled,
    /// which is the same verdict as sending no header.
    #[test]
    fn json_media_type_is_recognized_however_it_is_spelled() {
        for header in [
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            " application/json ",
        ] {
            assert!(body(&posted_with(Some(header))).ends_with(b"|json"), "{header}");
        }
        for header in ["application/octet-stream", "text/plain", "application/jsonx"] {
            assert!(body(&posted_with(Some(header))).ends_with(b"|other"), "{header}");
        }
        assert_eq!(body(&posted_with(Some(""))), b"None|json");
        assert_eq!(body(&posted_with(Some("; charset=utf-8"))), b"None|json");
    }

    #[test]
    fn two_params_extracted_by_name() {
        let router = Router::new(
            &[(Method::Get, "/eth/v1/states/{state_id}/epochs/{epoch}", echo_params)],
            &[],
        );
        let resp = dispatch(&router, "GET", "/eth/v1/states/0xdead/epochs/42");
        assert_eq!(body(&resp), b"state_id=0xdead;epoch=42;");
    }

    #[test]
    fn url_encoded_param_value_passed_through_verbatim() {
        let router = Router::new(&[(Method::Get, "/states/{state_id}", echo_params)], &[]);
        let resp = dispatch(&router, "GET", "/states/0x1234%2Fabc%20d");
        assert_eq!(body(&resp), b"state_id=0x1234%2Fabc%20d;");
    }

    #[test]
    fn unmatched_path_gets_404() {
        let router = Router::new(
            &[(Method::Get, "/eth/v1/beacon/states/{state_id}/finality_checkpoints", echo_params)],
            &[],
        );
        let expected = dispatch(&router, "GET", "/not/real");
        assert!(expected.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
        assert_eq!(body(&expected), br#"{"code":404,"message":"unknown path"}"#);
        assert_eq!(dispatch(&router, "GET", "/eth/v1/beacon/states/head"), expected, "prefix");
        assert_eq!(
            dispatch(&router, "GET", "/eth/v1/beacon/states/head/finality_checkpoints/x"),
            expected,
            "longer than pattern"
        );
    }

    #[test]
    fn requests_from_web_pages_get_403_before_any_handler() {
        let router = Router::new(&[(Method::Get, "/metrics", first)], &["/metrics"]);
        let mut out = Vec::new();
        let req = ParsedRequest { from_web_page: true, ..request("GET", "/metrics") };
        let outcome = router.dispatch(
            &req,
            &anchor_ctx(),
            &mut submissions(),
            &mut EntrySignatures::new(),
            &mut out,
        );
        assert_eq!(outcome, Outcome::Response(None));
        assert!(out.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
        assert_eq!(body(&out), br#"{"code":403,"message":"requests from web pages are refused"}"#);
    }

    #[test]
    fn matched_path_wrong_method_gets_405() {
        let router = Router::new(&[(Method::Get, "/metrics", first)], &[]);
        let resp = dispatch(&router, "POST", "/metrics");
        assert!(resp.starts_with(b"HTTP/1.1 405 Method Not Allowed\r\n"));
        assert_eq!(body(&resp), br#"{"code":405,"message":"method not allowed"}"#);
    }

    #[test]
    fn unknown_method_gets_405_on_known_path_else_404() {
        let router = Router::new(&[(Method::Get, "/metrics", first)], &[]);
        assert!(dispatch(&router, "PUT", "/metrics").starts_with(b"HTTP/1.1 405"));
        assert!(dispatch(&router, "PUT", "/nope").starts_with(b"HTTP/1.1 404"));
    }

    #[test]
    fn same_pattern_distinct_methods_dispatch_by_method() {
        let router = Router::new(
            &[(Method::Get, "/eth/v1/thing", first), (Method::Post, "/eth/v1/thing", second)],
            &[],
        );
        assert_eq!(body(&dispatch(&router, "GET", "/eth/v1/thing")), b"first");
        assert_eq!(body(&dispatch(&router, "POST", "/eth/v1/thing")), b"second");
    }

    #[test]
    #[should_panic(expected = "duplicate route pattern")]
    fn duplicate_modulo_param_names_panics_at_init() {
        Router::new(&[(Method::Get, "/a/{x}/c", first), (Method::Get, "/a/{y}/c", second)], &[]);
    }

    #[test]
    fn four_param_pattern_matches() {
        let router = Router::new(&[(Method::Get, "/{a}/{b}/{c}/{d}", echo_params)], &[]);
        let resp = dispatch(&router, "GET", "/1/2/3/4");
        assert_eq!(body(&resp), b"a=1;b=2;c=3;d=4;");
    }

    #[test]
    #[should_panic(expected = "exceeds 4 params")]
    fn fifth_param_panics_at_init() {
        Router::new(&[(Method::Get, "/{a}/{b}/{c}/{d}/{e}", echo_params)], &[]);
    }
}
