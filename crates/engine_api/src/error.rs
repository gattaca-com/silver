use silver_common::TapeError;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("http: {0}")]
    Http(String),
    #[error("http status {0}")]
    Status(u16),
    #[error("json-rpc error: {0}")]
    Rpc(String),
    #[error("missing result field in response")]
    MissingResult,
    #[error("serde: {0}")]
    Json(#[from] simd_json::Error),
    #[error("jwt: {0}")]
    Jwt(String),
    #[error("ssz: {0}")]
    Ssz(String),
}

impl From<TapeError> for EngineError {
    fn from(error: TapeError) -> Self {
        match error {
            TapeError::Json(e) => Self::Json(e),
            TapeError::Overflow => Self::Ssz("frame outgrew its response".into()),
            TapeError::Reservation(e) => Self::Ssz(e.to_string()),
        }
    }
}

impl EngineError {
    /// A 4xx answer other than auth, timeout or rate limit: the EL turns the
    /// request down as sent.
    pub(crate) fn refuses_request(&self) -> bool {
        const UNAUTHORIZED: u16 = 401;
        const FORBIDDEN: u16 = 403;
        const REQUEST_TIMEOUT: u16 = 408;
        const TOO_MANY_REQUESTS: u16 = 429;
        let Self::Status(status) = *self else { return false };
        (400..500).contains(&status) &&
            !matches!(status, UNAUTHORIZED | FORBIDDEN | REQUEST_TIMEOUT | TOO_MANY_REQUESTS)
    }
}
