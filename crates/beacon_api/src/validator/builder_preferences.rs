use silver_common::ForkName;
use silver_pbs::PreferencesBody;

use crate::{
    ctx::ApiCtx,
    http::{response::Response, router::Request},
    validator::registration::UNSUPPORTED_MEDIA_TYPE,
};

pub(crate) fn post_builder_preferences(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    let active = ForkName::Gloas..=ctx.wall_fork().max(ForkName::Gloas);
    if req.eth_consensus_version.is_none_or(|fork| !active.contains(&fork)) {
        return resp.error(400, "Eth-Consensus-Version must name an active fork from gloas on");
    }
    let is_json = !req.body_is_ssz();
    if is_json && !req.body_is_json() {
        return resp.error(415, UNSUPPORTED_MEDIA_TYPE);
    }
    if PreferencesBody::parse(req.body, is_json).is_none() {
        return resp.error(400, "invalid BuilderPreferencesEntry list");
    }
    resp.await_builder_preferences(is_json);
}
