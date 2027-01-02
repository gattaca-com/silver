use std::time::Duration;

use mio::{Events, Registry};
use silver_httpcore::{
    BufferCapacity, ClientRequest, ClientResponse, Endpoint, HttpPool, TokenRange,
};

/// `MAX_BUILDER_ENTRIES`: entries sharing a URL take a connection each. It
/// bounds the bids and preferences in flight across every builder, not per
/// builder.
pub(crate) const MAX_REQUESTS: usize = 64;
/// Open at once across every builder. The one past `MAX_REQUESTS` is for a
/// slot's signed block, which bids and preferences never keep waiting.
pub(crate) const MAX_CONNECTIONS: usize = MAX_REQUESTS + 1;
/// Half the requests in flight, so bid requests always have the rest.
pub(crate) const PREFERENCE_CONNECTIONS: usize = MAX_REQUESTS / 2;
/// A JSON bid listing every commitment its SSZ bound allows is about 400 KiB.
/// Preference and block answers are a status and an error message.
const MAX_BUILDER_RESPONSE: usize = 1 << 20;
/// About a slot: a bid and its block submission share a connection, and
/// connections a caller made the node open are given back soon after.
const BUILDER_IDLE_TIMEOUT: Duration = Duration::from_secs(12);
/// Nothing waits on preferences but the VC, and a timed-out entry makes it
/// send its whole request again.
const PREFERENCES_TIMEOUT: Duration = Duration::from_secs(1);
/// A request id's top two bits name its call.
const CALL_SHIFT: u32 = 62;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuilderCall {
    Bid,
    Block,
    Preferences,
    PreferencesJson,
}

impl BuilderCall {
    fn tagged(self, id: u64) -> u64 {
        debug_assert!(id >> CALL_SHIFT == 0, "a call's id fits below its tag");
        (self as u64) << CALL_SHIFT | id
    }

    fn untagged(tagged: u64) -> (Self, u64) {
        let call = match tagged >> CALL_SHIFT {
            0 => Self::Bid,
            1 => Self::Block,
            2 => Self::Preferences,
            _ => Self::PreferencesJson,
        };
        (call, tagged & ((1 << CALL_SHIFT) - 1))
    }

    fn is_preferences(self) -> bool {
        matches!(self, Self::Preferences | Self::PreferencesJson)
    }
}

/// A pool per builder URL, each outliving its requests so the next one reuses
/// the connection. Once `MAX_CONNECTIONS` URLs hold one, the pool idle longest
/// is handed to the next new URL.
pub(crate) struct BuilderPools {
    pools: Vec<BuilderPool>,
    tokens: TokenRange,
    bid_timeout: Duration,
    in_flight: usize,
    preferences_in_flight: usize,
}

/// One builder's connections, shared by every call to it.
struct BuilderPool {
    url: Box<str>,
    pool: HttpPool,
}

pub(crate) enum PoolUnavailable {
    Scheme,
    ServerName,
    TooManyUrls,
    Busy,
}

impl PoolUnavailable {
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Scheme => "only http:// and https:// builder urls are served",
            Self::ServerName => "builder url names no valid tls server",
            Self::TooManyUrls => "too many builder urls in flight",
            Self::Busy => "builder connections all busy",
        }
    }
}

impl BuilderPools {
    pub(crate) fn new(tokens: TokenRange, bid_timeout: Duration) -> Self {
        Self { pools: Vec::new(), tokens, bid_timeout, in_flight: 0, preferences_in_flight: 0 }
    }

    /// `dispatch_events` answers under `call` and `id`.
    pub(crate) fn enqueue(
        &mut self,
        url: &str,
        call: BuilderCall,
        id: u64,
        request: &ClientRequest<'_>,
        registry: &Registry,
    ) -> Result<(), PoolUnavailable> {
        if !self.has_capacity(call) {
            return Err(PoolUnavailable::Busy);
        }
        let at = self.position(url)?;
        self.make_room(at, registry);
        let pool = &mut self.pools[at].pool;
        debug_assert!(pool.has_capacity(), "a pool's connections cap at MAX_CONNECTIONS");
        self.in_flight += 1;
        let timeout = match call {
            BuilderCall::Bid | BuilderCall::Block => self.bid_timeout,
            BuilderCall::Preferences | BuilderCall::PreferencesJson => {
                self.preferences_in_flight += 1;
                PREFERENCES_TIMEOUT
            }
        };
        pool.enqueue(call.tagged(id), request, timeout, registry);
        Ok(())
    }

    fn has_capacity(&self, call: BuilderCall) -> bool {
        match call {
            BuilderCall::Block => self.in_flight < MAX_CONNECTIONS,
            BuilderCall::Bid => self.in_flight < MAX_REQUESTS,
            BuilderCall::Preferences | BuilderCall::PreferencesJson => {
                self.in_flight < MAX_REQUESTS && self.preferences_in_flight < PREFERENCE_CONNECTIONS
            }
        }
    }

    /// Keeps the connection pool `at` is about to open within
    /// `MAX_CONNECTIONS`.
    fn make_room(&mut self, at: usize, registry: &Registry) {
        if self.pools[at].pool.idle_until().is_some() {
            return;
        }
        let open: usize = self.pools.iter().map(|builder| builder.pool.open_connections()).sum();
        if open < MAX_CONNECTIONS {
            return;
        }
        let (_, idle_longest) = self
            .pools
            .iter_mut()
            .filter_map(|builder| Some((builder.pool.idle_until()?, &mut builder.pool)))
            .min_by_key(|(idle_until, _)| *idle_until)
            .expect("fewer requests are in flight than connections are open");
        idle_longest.close_idle_longest(registry);
    }

    fn position(&mut self, url: &str) -> Result<usize, PoolUnavailable> {
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(PoolUnavailable::Scheme);
        }
        if let Some(at) = self.pools.iter().position(|pool| *pool.url == *url) {
            return Ok(at);
        }
        let at = if self.pools.len() < MAX_CONNECTIONS {
            self.pools.len()
        } else {
            let idle = self.pools.iter().enumerate().filter(|(_, builder)| builder.pool.is_idle());
            // A pool with nothing open has no deadline, which orders first.
            let idle_longest = idle.min_by_key(|(_, builder)| builder.pool.idle_until());
            idle_longest.ok_or(PoolUnavailable::TooManyUrls)?.0
        };
        let pool = HttpPool::new(
            Endpoint::Http(url.to_owned()),
            self.tokens.share_of(at, MAX_CONNECTIONS),
            BufferCapacity { read: 16 << 10, write: 8 << 10, max_response: MAX_BUILDER_RESPONSE },
            MAX_CONNECTIONS,
            BUILDER_IDLE_TIMEOUT,
        )
        .map_err(|_| PoolUnavailable::ServerName)?;
        let builder = BuilderPool { url: url.into(), pool };
        if at == self.pools.len() {
            self.pools.push(builder);
        } else {
            self.pools[at] = builder;
        }
        Ok(at)
    }

    /// `on_answered` gets each answer's builder URL, and the call and id it
    /// was sent under.
    pub(crate) fn dispatch_events(
        &mut self,
        events: &Events,
        registry: &Registry,
        on_answered: &mut impl FnMut(&str, BuilderCall, u64, Result<ClientResponse<'_>, &str>),
    ) {
        let Self { pools, in_flight, preferences_in_flight, .. } = self;
        for BuilderPool { url, pool } in pools {
            pool.dispatch_events(events, registry, &mut |tagged, response| {
                let (call, id) = BuilderCall::untagged(tagged);
                *in_flight -= 1;
                if call.is_preferences() {
                    *preferences_in_flight -= 1;
                }
                on_answered(url, call, id, response);
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pools.len()
    }
}
