// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2020 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Error conditions.

use std::{io::Error as IoError, sync::Arc, time::Duration};

use as_variant::as_variant;
use http::StatusCode;
#[cfg(feature = "qrcode")]
use matrix_sdk_base::crypto::ScanError;
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_base::crypto::{
    BootstrapCrossSigningError, CryptoStoreError, DecryptorError, KeyExportError, MegolmError,
    OlmError, SignatureError,
};
use matrix_sdk_base::{
    Error as SdkBaseError, QueueWedgeError, RoomState, StoreError,
    cross_process_lock::CrossProcessLockUnobtained, event_cache::store::EventCacheStoreError,
    media::store::MediaStoreError,
};
use oauth2::{RequestTokenError, basic::BasicErrorResponseType};
use reqwest::Error as ReqwestError;
use ruma::{
    IdParseError,
    api::{
        client::uiaa::{UiaaInfo, UiaaResponse},
        error::{
            ErrorBody, ErrorKind, FromHttpResponseError, IntoHttpError, LimitExceededErrorData,
            RetryAfter, StandardErrorBody, UnknownTokenErrorData,
        },
    },
    events::{room::power_levels::PowerLevelsError, tag::InvalidUserTagName},
    push::{InsertPushRuleError, RemovePushRuleError},
    time::SystemTime,
};
use serde_json::Error as JsonError;
use thiserror::Error;
use url::ParseError as UrlParseError;

use crate::{
    authentication::oauth::OAuthError, cross_process_lock::CrossProcessLockError,
    event_cache::EventCacheError, media::MediaError, room::reply::ReplyError,
    sliding_sync::Error as SlidingSyncError,
};

/// Result type of the matrix-sdk.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Result type of a pure HTTP request.
pub type HttpResult<T> = std::result::Result<T, HttpError>;

/// An error response from a Matrix API call, using a client API specific
/// representation if the endpoint is from that.
pub type RumaApiError = UiaaResponse;

/// An HTTP error, representing either a connection error or an error while
/// converting the raw HTTP response into a Matrix response.
#[derive(Error, Debug)]
pub enum HttpError {
    /// Error at the HTTP layer.
    #[error(transparent)]
    Reqwest(#[from] ReqwestError),

    /// Error at the HTTP layer, from a transport other than `reqwest`: in a
    /// browser, an `XMLHttpRequest` that failed, timed out or was aborted.
    ///
    /// Like [`Self::Reqwest`], it means that no response came back.
    #[error("the request failed: {0}")]
    Transport(String),

    /// API response error (deserialization, or a Matrix-specific error).
    // `Box` its inner value to reduce the enum size.
    #[error(transparent)]
    Api(#[from] Box<FromHttpResponseError<RumaApiError>>),

    /// Error when creating an API request (e.g. serialization of
    /// body/headers/query parameters).
    #[error(transparent)]
    IntoHttp(IntoHttpError),

    /// Error while refreshing the access token.
    #[error(transparent)]
    RefreshToken(RefreshTokenError),

    /// Changed for Dirac: not sent: right before it would have been handed
    /// to the transport, its dispatch guard refused it, or it had waited for
    /// the rate limit (see [`crate::http_client::DispatchGuard`]). Or its
    /// connection was left for a new one before an answer came.
    #[error("not sent: what allowed it no longer holds")]
    DispatchRefused,

    /// Changed for Dirac: the request was rejected for its access token, the
    /// token was refreshed, and the request was not sent again (see
    /// [`crate::config::RequestConfig::no_replay()`]). Deciding again and
    /// sending it anew can succeed.
    #[error("the access token was refreshed; the request was not sent again")]
    RefreshedNotReplayed,

    /// Changed for Dirac: not sent, or not again: the homeserver takes no such
    /// request for longer than its sender waits
    /// ([`crate::config::RequestConfig`]'s `waits_until`). Has the refusal it
    /// would get, with the wait left.
    #[error("not sent: {0}")]
    HeldBack(Box<RumaApiError>),

    /// Error while fetching data that is cached.
    ///
    /// This variant is present for convenience because cached data wraps
    /// [`HttpError`] into an [`Arc`] to be able to clone it.
    #[error(transparent)]
    Cached(Arc<HttpError>),
}

/// Changed for Dirac: what [`HttpError::Transport`] says of a request that got
/// no answer in time ([`HttpError::is_unanswered`]).
pub(crate) const REQUEST_TIMED_OUT: &str = "the request timed out";

/// Changed for Dirac: what [`HttpError::Transport`] says of a request a
/// browser sent whose connection failed before an answer came.
pub const REQUEST_LOST: &str = "the request failed at the network level";

#[rustfmt::skip] // stop rustfmt breaking the `<code>` in docs across multiple lines
impl HttpError {
    /// If `self` is
    /// <code>[Api](Self::Api)([Server](FromHttpResponseError::Server)(e))</code>,
    /// returns `Some(e)`.
    ///
    /// Otherwise, returns `None`.
    pub fn as_ruma_api_error(&self) -> Option<&RumaApiError> {
        match self {
            Self::Api(error) => {
                as_variant!(error.as_ref(), FromHttpResponseError::Server)
            },
            Self::HeldBack(refusal) => Some(refusal),
            _ => None
        }
    }
}

// Another impl block that's formatted with rustfmt.
impl HttpError {
    /// If `self` is a server error in the `errcode` + `error` format expected
    /// for client API endpoints, returns it.
    pub fn as_client_api_error(&self) -> Option<&ruma::api::error::Error> {
        self.as_ruma_api_error().and_then(as_variant!(UiaaResponse::MatrixError))
    }

    /// If `self` is a server error in the `errcode` + `error` format expected
    /// for client API endpoints, returns the error kind (`errcode`).
    pub fn client_api_error_kind(&self) -> Option<&ErrorKind> {
        self.as_client_api_error().and_then(ruma::api::error::Error::error_kind)
    }

    /// Whether the homeserver rejected the access token this request was sent
    /// with.
    pub(crate) fn is_rejected_token(&self) -> bool {
        match self {
            Self::RefreshToken(error) => error.session_rejection().is_some(),
            Self::Cached(inner) => inner.is_rejected_token(),
            _ => matches!(self.client_api_error_kind(), Some(ErrorKind::UnknownToken(_))),
        }
    }

    /// Try to destructure the error into a user-interactive auth info.
    ///
    /// Some requests require user-interactive auth, doing such a request will
    /// always fail the first time with a 401 status code, the response body
    /// will contain info on how the client can authenticate.
    ///
    /// The request will need to be retried, this time containing additional
    /// authentication data.
    ///
    /// This method is a convenience method to get to the info the server
    /// returned on the first, failed request.
    pub fn as_uiaa_response(&self) -> Option<&UiaaInfo> {
        self.as_ruma_api_error().and_then(as_variant!(UiaaResponse::AuthResponse))
    }

    /// Returns whether an HTTP error response should be qualified as transient
    /// or permanent.
    pub(crate) fn retry_kind(&self) -> RetryKind {
        match self {
            // If it was a plain network error, it's either that we're
            // disconnected from the internet, or that the remote is, so retry a
            // few times.
            HttpError::Reqwest(_) | HttpError::Transport(_) => RetryKind::NetworkFailure,

            HttpError::Api(error) => match error.as_ref() {
                FromHttpResponseError::Server(api_error) => RetryKind::from_api_error(api_error),
                _ => RetryKind::Permanent,
            },

            // Changed for Dirac: sent anew, after a new decision.
            HttpError::RefreshedNotReplayed => RetryKind::Transient { retry_after: None },

            HttpError::HeldBack(refusal) => RetryKind::from_api_error(refusal),

            HttpError::RefreshToken(error) => {
                if error.session_rejection().is_some() {
                    RetryKind::Permanent
                } else if let RefreshTokenError::MatrixAuth(http_error) = error {
                    http_error.retry_kind()
                } else {
                    RetryKind::Transient { retry_after: None }
                }
            }

            _ => RetryKind::Permanent,
        }
    }

    /// Changed for Dirac: [`Self::HeldBack`], with `wait` left.
    pub(crate) fn held_back(wait: Duration) -> Self {
        Self::held_back_after(StatusCode::TOO_MANY_REQUESTS, wait)
    }

    /// Changed for Dirac: [`Self::held_back`], after the homeserver answered
    /// with `status`.
    fn held_back_after(status: StatusCode, wait: Duration) -> Self {
        let mut limit = LimitExceededErrorData::new();
        limit.retry_after = Some(RetryAfter::Delay(wait));
        let body = ErrorBody::Standard(StandardErrorBody::new(
            ErrorKind::LimitExceeded(limit),
            status.canonical_reason().unwrap_or_default().to_owned(),
        ));
        let refusal = ruma::api::error::Error::new(status, body);
        Self::HeldBack(Box::new(UiaaResponse::MatrixError(refusal)))
    }

    /// Changed for Dirac: this error, or [`Self::HeldBack`] with the `wait`
    /// before the next try where that is the homeserver's trouble and not the
    /// connection's. It keeps the status: whether the homeserver is busy or
    /// failed at this request.
    pub(crate) fn given_back(self, wait: Duration) -> Self {
        match self.retry_kind() {
            RetryKind::Transient { .. } => {
                let answered = self.as_client_api_error().map(|answer| answer.status_code);
                Self::held_back_after(answered.unwrap_or(StatusCode::TOO_MANY_REQUESTS), wait)
            }
            _ => self,
        }
    }

    /// Added for Dirac: how long the homeserver asked to wait when it refused
    /// the request, or one that it needed first, if it said.
    pub fn asked_to_wait(&self) -> Option<Duration> {
        if let HttpError::Cached(error) = self {
            return error.asked_to_wait();
        }
        match self.retry_kind() {
            RetryKind::Transient { retry_after } => retry_after,
            _ => None,
        }
    }

    /// Added for Dirac: whether what was queued may still go through although
    /// this attempt at it failed: anything but a refusal of it. What a proxy
    /// answers for a homeserver it cannot reach, a busy or failing homeserver,
    /// a lost connection and a missing answer say nothing about the request
    /// itself; a proxy's own refusal of it does.
    pub fn may_pass(&self) -> bool {
        match self {
            HttpError::Cached(error) => error.may_pass(),
            HttpError::RefreshToken(RefreshTokenError::MatrixAuth(error))
                if !self.is_rejected_token() =>
            {
                error.may_pass()
            }
            HttpError::Reqwest(_) | HttpError::Transport(_) => true,
            HttpError::Api(error) => match error.as_ref() {
                FromHttpResponseError::Server(UiaaResponse::MatrixError(error)) => {
                    match (error.error_kind(), error.status_code) {
                        (Some(ErrorKind::LimitExceeded(_)), _) => true,
                        (Some(ErrorKind::Unrecognized | ErrorKind::TooLarge), _)
                        | (_, StatusCode::PAYLOAD_TOO_LARGE) => false,
                        (Some(_), status) => {
                            status.is_server_error()
                                || matches!(
                                    status,
                                    StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT
                                )
                        }
                        // A proxy's page. While the homeserver is away it may
                        // be a 404; another that finds fault with the request
                        // (one that takes a message's text for an attack)
                        // does so each time.
                        (None, status) => {
                            !status.is_client_error()
                                || matches!(
                                    status,
                                    StatusCode::NOT_FOUND
                                        | StatusCode::REQUEST_TIMEOUT
                                        | StatusCode::TOO_EARLY
                                        | StatusCode::TOO_MANY_REQUESTS
                                )
                        }
                    }
                }
                FromHttpResponseError::Server(UiaaResponse::AuthResponse(_)) => false,
                // An answer that is not what the homeserver gives: a proxy's
                // page, or one cut short.
                _ => true,
            },
            _ => {
                matches!(self.retry_kind(), RetryKind::Transient { .. } | RetryKind::NetworkFailure)
            }
        }
    }

    /// Changed for Dirac: whether the request ended because no answer came in
    /// time, rather than with an answer or a failure of the connection. One
    /// that was not connected in time never reached the homeserver.
    pub fn is_unanswered(&self) -> bool {
        match self {
            #[cfg(not(target_family = "wasm"))]
            HttpError::Reqwest(error) if error.is_connect() => false,
            HttpError::Reqwest(error) => error.is_timeout(),
            HttpError::Transport(error) => error == REQUEST_TIMED_OUT,
            _ => false,
        }
    }

    /// Changed for Dirac: whether the request ended because its connection
    /// could not be made, or was cut before an answer came.
    pub(crate) fn is_lost_connection(&self) -> bool {
        match self {
            #[cfg(not(target_family = "wasm"))]
            HttpError::Reqwest(error) if error.is_connect() => true,
            HttpError::Reqwest(error) => {
                !error.is_timeout() && !error.is_body() && !error.is_decode()
            }
            HttpError::Transport(_) => !self.is_unanswered(),
            _ => false,
        }
    }

    /// Changed for Dirac: whether the request surely had no effect: it never
    /// reached the homeserver, or Matrix's own answer refused it.
    pub(crate) fn had_no_effect(&self) -> bool {
        self.is_not_connected()
            || self.as_client_api_error().is_some_and(|error| {
                error.status_code.is_client_error() && error.error_kind().is_some()
            })
    }

    /// Changed for Dirac: whether no connection could be made: nothing of the
    /// request reached the homeserver. A browser does not tell.
    pub(crate) fn is_not_connected(&self) -> bool {
        match self {
            #[cfg(not(target_family = "wasm"))]
            HttpError::Reqwest(error) => error.is_connect(),
            _ => false,
        }
    }

    /// If this is a server error, returns whether it matches the expected
    /// format for an endpoint that is not implemented.
    pub fn is_endpoint_not_implemented(&self) -> bool {
        self.as_client_api_error().is_some_and(|error| error.is_endpoint_not_implemented())
    }
}

impl From<FromHttpResponseError<RumaApiError>> for HttpError {
    fn from(value: FromHttpResponseError<RumaApiError>) -> Self {
        Self::Api(Box::new(value))
    }
}

/// The HTTP status code that some reverse proxies return for server errors.
const STATUS_CODE_PROXY_UNKNOWN_SERVER_ERROR: u16 = 520;

/// How should we behave with respect to retry behavior after an [`HttpError`]
/// happened?
#[derive(Debug)]
pub(crate) enum RetryKind {
    /// The request failed because of an error at the network layer.
    NetworkFailure,

    /// The request failed with a "transient" error, meaning it could be retried
    /// either soon, or after a given amount of time expressed in `retry_after`.
    Transient {
        // This is used only for attempts to retry, so on non-wasm32 code (in the `native` module).
        #[cfg_attr(target_family = "wasm", allow(dead_code))]
        retry_after: Option<Duration>,
    },

    /// The request failed with a non-transient error, and retrying it would
    /// likely cause the same error again, so it's not worth retrying.
    Permanent,
}

impl RetryKind {
    /// Construct a [`RetryKind`] from a Ruma API error.
    ///
    /// The Ruma API error is for errors which have the standard error response
    /// format defined in the [spec].
    ///
    /// [spec]: https://spec.matrix.org/v1.11/client-server-api/#standard-error-response
    fn from_api_error(api_error: &UiaaResponse) -> Self {
        match api_error {
            UiaaResponse::MatrixError(client_error) => match client_error.error_kind() {
                Some(ErrorKind::LimitExceeded(limit_exceeded)) => {
                    RetryKind::from_retry_after(limit_exceeded.retry_after.as_ref())
                }
                Some(ErrorKind::Unrecognized) => RetryKind::Permanent,
                _ => RetryKind::from_status_code(client_error.status_code)
                    // This should only happen for non-error status codes, which shouldn't be
                    // checked here
                    .unwrap_or(RetryKind::Permanent),
            },
            UiaaResponse::AuthResponse(_) => RetryKind::Permanent,
        }
    }

    /// Create a [`RetryKind`] if we have found a [`RetryAfter`] defined in an
    /// error.
    ///
    /// This method should be used for errors where the server explicitly tells
    /// us how long we must wait before we retry the request again.
    pub(crate) fn from_retry_after(retry_after: Option<&RetryAfter>) -> Self {
        let retry_after = retry_after
            .and_then(|retry_after| match retry_after {
                RetryAfter::Delay(d) => Some(*d),
                // `duration_since` fails if the date is already in the past, in which case we
                // fall back to the regular backoff.
                RetryAfter::DateTime(time) => time.duration_since(SystemTime::now()).ok(),
            })
            // Changed for Dirac: to wait for no time at all is no answer to
            // how long, and nothing waits for hours in silence.
            .filter(|asked| !asked.is_zero())
            .map(|asked| asked.min(crate::http_client::gate::LONGEST_LIMITED));

        Self::Transient { retry_after }
    }

    /// Construct a [`RetryKind`] from a HTTP [`StatusCode`].
    ///
    /// This should be used if we don't have a more specific Matrix style error
    /// which gives us more information about the nature of the error, i.e. if
    /// we received an error from a reverse proxy while the Matrix homeserver is
    /// down.
    ///
    /// Non-error status codes will return a [None] value.
    pub(crate) fn from_status_code(status_code: StatusCode) -> Option<Self> {
        // The list of status code below should be considered retryable, since
        // they reference an issue that should fix itself with time. Any
        // other status codes besides 520 (unknown server error emitted by
        // reverse proxies) should be considered permanent.
        match status_code {
            // The timeout should probably have been processed somewhere else as a different error
            // type, but we can add it for completeness
            StatusCode::REQUEST_TIMEOUT
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::INSUFFICIENT_STORAGE => Some(RetryKind::Transient { retry_after: None }),
            _ => {
                // Special case: unknown server error from a reverse proxy, the
                // server might recover
                // Changed for Dirac: and the others such a proxy has for a
                // server it cannot reach (521 to 524).
                if (STATUS_CODE_PROXY_UNKNOWN_SERVER_ERROR..=524).contains(&status_code.as_u16()) {
                    Some(RetryKind::Transient { retry_after: None })
                } else if status_code.is_client_error() || status_code.is_server_error() {
                    Some(RetryKind::Permanent)
                } else {
                    None
                }
            }
        }
    }
}

/// Changed for Dirac: why the history of a room was not shared with a user.
#[cfg(feature = "e2e-encryption")]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum HistoryNotShared {
    /// None of the user's devices could receive the keys: none is signed by
    /// its owner, or none could be reached.
    #[error("none of their devices can receive the keys")]
    NoDevices,
    /// This device holds no keys to the room's history.
    #[error("there were no keys to share")]
    NoKeys,
    /// The room's history is not visible to new members.
    #[error("the room's history is not visible to new members")]
    NotVisible,
    /// The account has not set up cross-signing.
    #[error("cross-signing is not set up")]
    NoCrossSigning,
    /// The account is not in the room, as the homeserver sees it.
    #[error("you are not in the room")]
    NotInRoom,
    /// The user's identity was verified and has been replaced since: until
    /// they are verified again, or their verification is given up, the keys
    /// stay here.
    #[error("they have another identity than the verified one")]
    IdentityReplaced,
    /// The user joined the room longer ago than their devices take its history
    /// (`HISTORY_ACCEPTED_FOR`).
    #[error("they joined the room too long ago")]
    JoinedLongAgo,
}

/// Changed for Dirac: what became of a room's history with an invite that
/// went through (`Room::invite_user_sharing_history`).
#[cfg(feature = "e2e-encryption")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InviteHistory {
    /// The client was not built to share history on invite.
    Off,
    /// Nothing was sent, and the reason is the room's or this device's, not
    /// the invitee's: no keys, history not visible to new members, no
    /// cross-signing.
    NotShared(HistoryNotShared),
    /// The keys were sent to this many of the invitee's devices, never zero.
    Sent(usize),
}

/// Internal representation of errors.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum Error {
    /// Error doing an HTTP request.
    #[error(transparent)]
    Http(Box<HttpError>),

    /// Queried endpoint requires authentication but was called on an anonymous
    /// client.
    #[error("the queried endpoint requires authentication but was called before logging in")]
    AuthenticationRequired,

    /// This request failed because the local data wasn't sufficient.
    #[error("Local cache doesn't contain all necessary data to perform the action.")]
    InsufficientData,

    /// Changed for Dirac: who the room key goes to could not be made sure of
    /// before the event was encrypted: the member list could not be loaded
    /// whole, or what the check went by kept changing. Nothing was sent; try
    /// again.
    #[error("the room key's recipients are not settled")]
    RoomKeyRecipientsUnsettled,

    /// Changed for Dirac: the room's encryption is not settled well enough to
    /// send something now: whether it is encrypted could not be asked, or it
    /// must be encrypted and its encryption is not usable here yet. Nothing
    /// was sent; deciding again later settles it.
    #[error("not sent yet: {0}")]
    EncryptionHeld(crate::EncryptionHold),

    /// Changed for Dirac: the user was invited, but the keys of the room's
    /// history could not be sent to them. `Room::share_history_with` tries
    /// again.
    #[cfg(feature = "e2e-encryption")]
    #[error("the user was invited, but the room's history could not be shared with them: {0}")]
    InvitedWithoutHistory(Box<Error>),

    /// Changed for Dirac: the room's history is shared only with a user who
    /// is invited to or in the room.
    #[cfg(feature = "e2e-encryption")]
    #[error("the user is neither invited to nor in the room")]
    HistoryRecipientNotInRoom,

    /// Changed for Dirac: the keys of the room's history were sent to some of
    /// the user's devices, then sending stopped; sharing again sends them to
    /// all of them.
    #[cfg(feature = "e2e-encryption")]
    #[error("the keys were sent to {devices} of their devices, then: {error}")]
    HistorySentInPart {
        /// How many devices the homeserver took the keys for.
        devices: usize,
        /// Why sending stopped.
        error: Box<Error>,
    },

    /// Changed for Dirac: the room's history was not shared, and why.
    #[cfg(feature = "e2e-encryption")]
    #[error("the room's history was not shared: {0}")]
    HistoryNotShared(HistoryNotShared),

    /// Attempting to restore a session after the olm-machine has already been
    /// set up fails
    #[cfg(feature = "e2e-encryption")]
    #[error("The olm machine has already been initialized")]
    BadCryptoStoreState,

    /// Attempting to access the olm-machine but it is not yet available.
    #[cfg(feature = "e2e-encryption")]
    #[error("The olm machine isn't yet available")]
    NoOlmMachine,

    /// An error de/serializing type for the `StateStore`
    #[error(transparent)]
    SerdeJson(#[from] JsonError),

    /// An IO error happened.
    #[error(transparent)]
    Io(#[from] IoError),

    /// An error occurred in the crypto store.
    #[cfg(feature = "e2e-encryption")]
    #[error(transparent)]
    CryptoStoreError(Box<CryptoStoreError>),

    /// An error occurred with a cross-process store lock.
    #[error(transparent)]
    CrossProcessLockError(Box<CrossProcessLockError>),

    /// An error occurred during a E2EE operation.
    #[cfg(feature = "e2e-encryption")]
    #[error(transparent)]
    OlmError(Box<OlmError>),

    /// An error occurred during a E2EE group operation.
    #[cfg(feature = "e2e-encryption")]
    #[error(transparent)]
    MegolmError(Box<MegolmError>),

    /// An error occurred during decryption.
    #[cfg(feature = "e2e-encryption")]
    #[error(transparent)]
    DecryptorError(#[from] DecryptorError),

    /// An error occurred during signing or verifying.
    #[cfg(feature = "e2e-encryption")]
    #[error(transparent)]
    SignatureError(#[from] SignatureError),

    /// An error occurred in the state store.
    #[error(transparent)]
    StateStore(Box<StoreError>),

    /// An error occurred in the event cache store.
    #[error(transparent)]
    EventCacheStore(Box<EventCacheStoreError>),

    /// An error occurred in the media store.
    #[error(transparent)]
    MediaStore(Box<MediaStoreError>),

    /// An error encountered when trying to parse an identifier.
    #[error(transparent)]
    Identifier(#[from] IdParseError),

    /// An error encountered when trying to parse a url.
    #[error(transparent)]
    Url(#[from] UrlParseError),

    /// An error while scanning a QR code.
    #[cfg(feature = "qrcode")]
    #[error(transparent)]
    QrCodeScanError(Box<ScanError>),

    /// An error encountered when trying to parse a user tag name.
    #[error(transparent)]
    UserTagName(#[from] InvalidUserTagName),

    /// An error occurred within sliding-sync
    #[error(transparent)]
    SlidingSync(Box<SlidingSyncError>),

    /// Attempted to call a method on a room that requires the user to have a
    /// specific membership state in the room, but the membership state is
    /// different.
    #[error("wrong room state: {0}")]
    WrongRoomState(Box<WrongRoomState>),

    /// Session callbacks have been set multiple times.
    #[error("session callbacks have been set multiple times")]
    MultipleSessionCallbacks,

    /// An error occurred interacting with the OAuth 2.0 API.
    #[error(transparent)]
    OAuth(Box<OAuthError>),

    /// A concurrent request to a deduplicated request has failed.
    #[error("a concurrent request failed; see logs for details")]
    ConcurrentRequestFailed,

    /// An other error was raised.
    ///
    /// This might happen because encryption was enabled on the base-crate but
    /// not here and that raised.
    #[cfg(not(target_family = "wasm"))]
    #[error("unknown error: {0}")]
    UnknownError(Box<dyn std::error::Error + Send + Sync>),

    /// An other error was raised.
    #[cfg(target_family = "wasm")]
    #[error("unknown error: {0}")]
    UnknownError(Box<dyn std::error::Error>),

    /// An error coming from the event cache subsystem.
    #[error(transparent)]
    EventCache(Box<EventCacheError>),

    /// An item has been wedged in the send queue.
    #[error(transparent)]
    SendQueueWedgeError(Box<QueueWedgeError>),

    /// Backups are not enabled
    #[error("backups are not enabled")]
    BackupNotEnabled,

    /// It's forbidden to ignore your own user.
    #[error("can't ignore the logged-in user")]
    CantIgnoreLoggedInUser,

    /// An error happened during handling of a media subrequest.
    #[error(transparent)]
    Media(#[from] MediaError),

    /// An error happened while attempting to reply to an event.
    #[error(transparent)]
    ReplyError(#[from] ReplyError),

    /// An error happened while attempting to change power levels.
    #[error("power levels error: {0}")]
    PowerLevels(#[from] PowerLevelsError),

    /// We timed out attempting to complete an operation.
    #[error("timed out")]
    Timeout,
}

#[rustfmt::skip] // stop rustfmt breaking the `<code>` in docs across multiple lines
impl Error {
    /// If `self` is
    /// <code>[Http](Self::Http)([Api](HttpError::Api)([Server](FromHttpResponseError::Server)(e)))</code>,
    /// returns `Some(e)`.
    ///
    /// Otherwise, returns `None`.
    pub fn as_ruma_api_error(&self) -> Option<&RumaApiError> {
        as_variant!(self, Self::Http).and_then(|e| e.as_ruma_api_error())
    }

    /// If `self` is a server error in the `errcode` + `error` format expected
    /// for client API endpoints, returns it.
    pub fn as_client_api_error(&self) -> Option<&ruma::api::error::Error> {
        self.as_ruma_api_error().and_then(as_variant!(UiaaResponse::MatrixError))
    }

    /// If `self` is a server error in the `errcode` + `error` format expected
    /// for client API endpoints, returns the error kind (`errcode`).
    pub fn client_api_error_kind(&self) -> Option<&ErrorKind> {
        self.as_client_api_error().and_then(ruma::api::error::Error::error_kind)
    }

    /// Changed for Dirac: whether this is the homeserver's refusal of what was
    /// asked, which another try hardly changes: not that it was not up to it,
    /// limits its requests or rejected the access token, nor the web page of a
    /// network that wants a sign-in first. A room this account is not in counts
    /// as one.
    pub(crate) fn is_refusal(&self) -> bool {
        match self {
            Self::WrongRoomState(_) => true,
            Self::Http(error) => {
                matches!(error.retry_kind(), RetryKind::Permanent)
                    && !error.is_rejected_token()
                    && error
                        .as_client_api_error()
                        .is_some_and(|answer| !matches!(answer.body, ErrorBody::NotJson { .. }))
            }
            _ => false,
        }
    }

    /// Try to destructure the error into an universal interactive auth info.
    ///
    /// Some requests require universal interactive auth, doing such a request
    /// will always fail the first time with a 401 status code, the response
    /// body will contain info how the client can authenticate.
    ///
    /// The request will need to be retried, this time containing additional
    /// authentication data.
    ///
    /// This method is an convenience method to get to the info the server
    /// returned on the first, failed request.
    pub fn as_uiaa_response(&self) -> Option<&UiaaInfo> {
        self.as_ruma_api_error().and_then(as_variant!(UiaaResponse::AuthResponse))
    }
}

impl Error {
    /// Added for Dirac: see [`HttpError::asked_to_wait`].
    pub fn asked_to_wait(&self) -> Option<Duration> {
        as_variant!(self, Error::Http)?.asked_to_wait()
    }
}

impl From<HttpError> for Error {
    fn from(error: HttpError) -> Self {
        match error {
            // Changed for Dirac: what made a plaintext dispatch allowed no
            // longer holds; nothing went out, and deciding again settles it.
            HttpError::DispatchRefused => Error::EncryptionHeld(crate::EncryptionHold::Waiting),
            error => Error::Http(Box::new(error)),
        }
    }
}

#[cfg(feature = "e2e-encryption")]
impl From<CryptoStoreError> for Error {
    fn from(error: CryptoStoreError) -> Self {
        Error::CryptoStoreError(Box::new(error))
    }
}

impl From<CrossProcessLockError> for Error {
    fn from(error: CrossProcessLockError) -> Self {
        Error::CrossProcessLockError(Box::new(error))
    }
}

impl From<CrossProcessLockUnobtained> for Error {
    fn from(error: CrossProcessLockUnobtained) -> Self {
        CrossProcessLockError::from(error).into()
    }
}

#[cfg(feature = "e2e-encryption")]
impl From<OlmError> for Error {
    fn from(error: OlmError) -> Self {
        Error::OlmError(Box::new(error))
    }
}

#[cfg(feature = "e2e-encryption")]
impl From<MegolmError> for Error {
    fn from(error: MegolmError) -> Self {
        Error::MegolmError(Box::new(error))
    }
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        Error::StateStore(Box::new(error))
    }
}

impl From<EventCacheStoreError> for Error {
    fn from(error: EventCacheStoreError) -> Self {
        Error::EventCacheStore(Box::new(error))
    }
}

impl From<MediaStoreError> for Error {
    fn from(error: MediaStoreError) -> Self {
        Error::MediaStore(Box::new(error))
    }
}

#[cfg(feature = "qrcode")]
impl From<ScanError> for Error {
    fn from(error: ScanError) -> Self {
        Error::QrCodeScanError(Box::new(error))
    }
}

impl From<SlidingSyncError> for Error {
    fn from(error: SlidingSyncError) -> Self {
        Error::SlidingSync(Box::new(error))
    }
}

impl From<OAuthError> for Error {
    fn from(error: OAuthError) -> Self {
        Error::OAuth(Box::new(error))
    }
}

impl From<EventCacheError> for Error {
    fn from(error: EventCacheError) -> Self {
        Error::EventCache(Box::new(error))
    }
}

impl From<QueueWedgeError> for Error {
    fn from(error: QueueWedgeError) -> Self {
        Error::SendQueueWedgeError(Box::new(error))
    }
}

#[cfg(feature = "e2e-encryption")]
impl From<BootstrapCrossSigningError> for Error {
    fn from(error: BootstrapCrossSigningError) -> Self {
        match error {
            BootstrapCrossSigningError::CryptoStore(e) => e.into(),
            BootstrapCrossSigningError::Signature(e) => e.into(),
        }
    }
}

/// Error for the room key importing functionality.
#[cfg(feature = "e2e-encryption")]
#[derive(Error, Debug)]
// This is allowed because key importing isn't enabled under wasm.
#[allow(dead_code)]
// Flat error: the wrapped types (JSON, IO, crypto store, key export) cannot
// cross the FFI boundary, so only variant names and messages are exposed.
#[cfg_attr(feature = "uniffi", derive(uniffi::Error), uniffi(flat_error))]
pub enum RoomKeyImportError {
    /// An error de/serializing type for the `StateStore`
    #[error(transparent)]
    SerdeJson(#[from] JsonError),

    /// The crypto store isn't yet open. Logging in is required to open the
    /// crypto store.
    #[error("The crypto store hasn't been yet opened, can't import yet.")]
    StoreClosed,

    /// An IO error happened.
    #[error(transparent)]
    Io(#[from] IoError),

    /// An error occurred in the crypto store.
    #[error(transparent)]
    CryptoStore(#[from] CryptoStoreError),

    /// An error occurred while importing the key export.
    #[error(transparent)]
    Export(#[from] KeyExportError),
}

impl From<FromHttpResponseError<ruma::api::error::Error>> for HttpError {
    fn from(err: FromHttpResponseError<ruma::api::error::Error>) -> Self {
        Self::Api(Box::new(err.map(Into::into)))
    }
}

impl From<SdkBaseError> for Error {
    fn from(e: SdkBaseError) -> Self {
        match e {
            SdkBaseError::StateStore(e) => Self::StateStore(Box::new(e)),
            #[cfg(feature = "e2e-encryption")]
            SdkBaseError::CryptoStore(e) => Self::CryptoStoreError(Box::new(e)),
            #[cfg(feature = "e2e-encryption")]
            SdkBaseError::BadCryptoStoreState => Self::BadCryptoStoreState,
            #[cfg(feature = "e2e-encryption")]
            SdkBaseError::OlmError(e) => Self::OlmError(Box::new(e)),
            #[cfg(feature = "eyre")]
            _ => Self::UnknownError(eyre::eyre!(e).into()),
            #[cfg(all(not(feature = "eyre"), feature = "anyhow", not(target_family = "wasm")))]
            _ => Self::UnknownError(anyhow::anyhow!(e).into()),
            #[cfg(all(not(feature = "eyre"), feature = "anyhow", target_family = "wasm"))]
            _ => Self::UnknownError(e.into()),
            #[cfg(all(
                not(feature = "eyre"),
                not(feature = "anyhow"),
                not(target_family = "wasm")
            ))]
            _ => {
                let e: Box<dyn std::error::Error + Send + Sync> = format!("{e:?}").into();
                Self::UnknownError(e)
            }
            #[cfg(all(not(feature = "eyre"), not(feature = "anyhow"), target_family = "wasm"))]
            _ => {
                let e: Box<dyn std::error::Error> = format!("{e:?}").into();
                Self::UnknownError(e)
            }
        }
    }
}

impl From<ReqwestError> for Error {
    fn from(e: ReqwestError) -> Self {
        Error::Http(Box::new(HttpError::Reqwest(e)))
    }
}

/// Errors that can happen when interacting with the beacon API.
#[derive(Debug, Error)]
pub enum BeaconError {
    /// A network error occurred.
    #[error("Network error: {0}")]
    Network(#[from] HttpError),

    /// The beacon information is not found.
    #[error("Existing beacon information not found.")]
    NotFound,

    /// The redacted event is not an error, but it's not useful for the client.
    #[error("Beacon event is redacted and cannot be processed.")]
    Redacted,

    /// The client must join the room to access the beacon information.
    #[error("Must join the room to access beacon information.")]
    Stripped,

    /// The beacon event could not be deserialized.
    #[error("Deserialization error: {0}")]
    Deserialization(#[from] serde_json::Error),

    /// The beacon event is expired.
    #[error("The beacon event has expired.")]
    NotLive,

    /// Allow for other errors to be wrapped.
    #[error("Other error: {0}")]
    Other(Box<Error>),
}

impl From<Error> for BeaconError {
    fn from(err: Error) -> Self {
        BeaconError::Other(Box::new(err))
    }
}

/// Errors that can happen when refreshing an access token.
///
/// This is usually only returned by [`Client::refresh_access_token()`], unless
/// [handling refresh tokens] is activated for the `Client`.
///
/// [`Client::refresh_access_token()`]: crate::Client::refresh_access_token()
/// [handling refresh tokens]: crate::ClientBuilder::handle_refresh_tokens()
#[derive(Debug, Error, Clone)]
pub enum RefreshTokenError {
    /// Tried to send a refresh token request without a refresh token.
    #[error("missing refresh token")]
    RefreshTokenRequired,

    /// An error occurred interacting with the native Matrix authentication API.
    #[error(transparent)]
    MatrixAuth(Arc<HttpError>),

    /// An error occurred interacting with the OAuth 2.0 API.
    #[error(transparent)]
    OAuth(#[from] Arc<OAuthError>),
}

impl RefreshTokenError {
    /// Returns the [`UnknownTokenErrorData`] if the session was rejected, as
    /// opposed to the refresh request itself not getting through.
    pub(crate) fn session_rejection(&self) -> Option<UnknownTokenErrorData> {
        match self {
            // There is no refresh token to exchange and retrying won't fix it.
            Self::RefreshTokenRequired => Some(UnknownTokenErrorData::default()),

            Self::MatrixAuth(error) => {
                if error.as_client_api_error()?.status_code != StatusCode::UNAUTHORIZED {
                    return None;
                }
                match error.client_api_error_kind()? {
                    ErrorKind::UnknownToken(data) => Some(data.clone()),
                    _ => None,
                }
            }

            Self::OAuth(oauth_error) => matches!(
                &**oauth_error,
                OAuthError::RefreshToken(RequestTokenError::ServerResponse(error_response))
                    if *error_response.error() == BasicErrorResponseType::InvalidGrant
            )
            .then(UnknownTokenErrorData::default),
        }
    }

    /// Whether both are the outcome of the same refresh: the requests that
    /// waited on a refresh share its error.
    pub(crate) fn is_same_refresh(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MatrixAuth(a), Self::MatrixAuth(b)) => Arc::ptr_eq(a, b),
            (Self::OAuth(a), Self::OAuth(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// Whether the homeserver refused the refresh with a 403 and `M_FORBIDDEN`.
    ///
    /// Tuwunel answers so for a refresh token it doesn't know. So may a proxy,
    /// an access rule or a maintenance gate in front of a homeserver that
    /// still knows the session, so on its own it doesn't end the session.
    pub(crate) fn is_forbidden(&self) -> bool {
        let Self::MatrixAuth(error) = self else {
            return false;
        };
        error.as_client_api_error().is_some_and(|error| error.status_code == StatusCode::FORBIDDEN)
            && matches!(error.client_api_error_kind(), Some(ErrorKind::Forbidden))
    }
}

/// Errors that can occur when manipulating push notification settings.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum NotificationSettingsError {
    /// Invalid parameter.
    #[error("Invalid parameter `{0}`")]
    InvalidParameter(String),
    /// Unable to add push rule.
    #[error("Unable to add push rule")]
    UnableToAddPushRule,
    /// Unable to remove push rule.
    #[error("Unable to remove push rule")]
    UnableToRemovePushRule,
    /// Unable to update push rule.
    #[error("Unable to update push rule")]
    UnableToUpdatePushRule,
    /// Rule not found
    #[error("Rule `{0}` not found")]
    RuleNotFound(String),
    /// Unable to save the push rules
    #[error("Unable to save push rules")]
    UnableToSavePushRules,
}

impl NotificationSettingsError {
    /// Whether this error is the [`RuleNotFound`](Self::RuleNotFound) variant.
    pub fn is_rule_not_found(&self) -> bool {
        matches!(self, Self::RuleNotFound(_))
    }
}

impl From<InsertPushRuleError> for NotificationSettingsError {
    fn from(_: InsertPushRuleError) -> Self {
        Self::UnableToAddPushRule
    }
}

impl From<RemovePushRuleError> for NotificationSettingsError {
    fn from(_: RemovePushRuleError) -> Self {
        Self::UnableToRemovePushRule
    }
}

#[derive(Debug, Error)]
#[error("expected: {expected}, got: {got:?}")]
pub struct WrongRoomState {
    expected: &'static str,
    got: RoomState,
}

impl WrongRoomState {
    pub(crate) fn new(expected: &'static str, got: RoomState) -> Self {
        Self { expected, got }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use assert_matches::assert_matches;
    use http::StatusCode;
    use ruma::{
        api::{EndpointError as _, error::RetryAfter},
        time::SystemTime,
    };

    use super::{HttpError, RefreshTokenError, RetryKind, RumaApiError};
    use crate::error::FromHttpResponseError;

    /// The error a request gets back when refreshing its access token failed
    /// against the homeserver with the given status code and body.
    fn refresh_failure(status_code: StatusCode, body: &str) -> HttpError {
        let response = http::Response::builder().status(status_code).body(body.as_bytes()).unwrap();
        let api_error = RumaApiError::from_http_response(response);

        HttpError::RefreshToken(RefreshTokenError::MatrixAuth(std::sync::Arc::new(HttpError::Api(
            Box::new(FromHttpResponseError::Server(api_error)),
        ))))
    }

    /// Added for Dirac.
    #[test]
    fn test_only_a_refusal_is_final_for_what_is_queued() {
        let answered = |status: u16, body: &str| {
            let response = http::Response::builder().status(status).body(body.as_bytes()).unwrap();
            HttpError::Api(Box::new(FromHttpResponseError::Server(
                RumaApiError::from_http_response(response),
            )))
        };
        for status in [404, 408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524] {
            assert!(answered(status, "<html>no</html>").may_pass(), "{status}");
        }
        assert!(answered(429, r#"{"errcode": "M_UNKNOWN", "error": "busy"}"#).may_pass());
        for status in [400, 403, 405, 413, 414] {
            assert!(!answered(status, "<html>blocked</html>").may_pass(), "{status}");
        }
        assert!(!answered(403, r#"{"errcode": "M_FORBIDDEN", "error": "no"}"#).may_pass());
        assert!(!answered(413, r#"{"errcode": "M_TOO_LARGE", "error": "no"}"#).may_pass());

        // Also of a request this one needed first.
        let cached = |error| HttpError::Cached(std::sync::Arc::new(error));
        assert!(cached(HttpError::Transport(super::REQUEST_TIMED_OUT.to_owned())).may_pass());
        assert!(cached(refresh_failure(StatusCode::BAD_GATEWAY, "")).may_pass());
        assert!(
            !cached(HttpError::RefreshToken(RefreshTokenError::RefreshTokenRequired)).may_pass()
        );
    }

    #[test]
    fn test_retry_kind_of_a_failed_refresh() {
        // A 5xx should be retried worth sending again.
        assert_matches!(
            refresh_failure(StatusCode::BAD_GATEWAY, "").retry_kind(),
            RetryKind::Transient { .. }
        );

        // The homeserver rejected the refresh token so retrying would only fail
        // again.
        assert_matches!(
            refresh_failure(
                StatusCode::UNAUTHORIZED,
                r#"{"errcode": "M_UNKNOWN_TOKEN", "error": "Token is not active"}"#,
            )
            .retry_kind(),
            RetryKind::Permanent
        );

        // There is no refresh token to exchange and retrying won't work.
        assert_matches!(
            HttpError::RefreshToken(RefreshTokenError::RefreshTokenRequired).retry_kind(),
            RetryKind::Permanent
        );

        assert_matches!(
            refresh_failure(
                StatusCode::NOT_FOUND,
                r#"{"errcode": "M_UNRECOGNIZED", "error": "Not found"}"#
            )
            .retry_kind(),
            RetryKind::Permanent
        );

        assert_matches!(
            refresh_failure(
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"errcode": "M_LIMIT_EXCEEDED", "error": "Too many requests", "retry_after_ms": 2000}"#,
            )
            .retry_kind(),
            RetryKind::Transient { retry_after: Some(delay) } => {
                assert_eq!(delay, Duration::from_secs(2));
            }
        );
    }

    #[test]
    fn test_session_rejection_of_a_failed_refresh() {
        let rejection = |status_code, body| {
            let HttpError::RefreshToken(error) = refresh_failure(status_code, body) else {
                unreachable!("refresh_failure() makes a refresh error");
            };
            error.session_rejection()
        };

        assert_matches!(
            rejection(
                StatusCode::UNAUTHORIZED,
                r#"{"errcode": "M_UNKNOWN_TOKEN", "error": "Token is not active", "soft_logout": true}"#,
            ),
            Some(data) => assert!(data.soft_logout)
        );

        // Tuwunel's answer to a refresh token it doesn't know is not enough on
        // its own: something in front of the homeserver may answer the same.
        assert_matches!(
            rejection(
                StatusCode::FORBIDDEN,
                r#"{"errcode": "M_FORBIDDEN", "error": "Refresh token is unrecognized."}"#,
            ),
            None
        );

        assert_matches!(
            rejection(
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"errcode": "M_LIMIT_EXCEEDED", "error": "Too many requests"}"#,
            ),
            None
        );
        assert_matches!(rejection(StatusCode::BAD_GATEWAY, ""), None);
        assert_matches!(
            rejection(StatusCode::FORBIDDEN, r#"{"errcode": "M_LIMIT_EXCEEDED", "error": "No"}"#),
            None
        );
    }

    #[test]
    fn test_forbidden_refresh() {
        let forbidden = |status_code, body| {
            let HttpError::RefreshToken(error) = refresh_failure(status_code, body) else {
                unreachable!("refresh_failure() makes a refresh error");
            };
            error.is_forbidden()
        };

        assert!(forbidden(
            StatusCode::FORBIDDEN,
            r#"{"errcode": "M_FORBIDDEN", "error": "Refresh token is unrecognized."}"#,
        ));
        assert!(!forbidden(
            StatusCode::UNAUTHORIZED,
            r#"{"errcode": "M_UNKNOWN_TOKEN", "error": "Unknown refresh token"}"#,
        ));
        assert!(!forbidden(
            StatusCode::FORBIDDEN,
            r#"{"errcode": "M_USER_SUSPENDED", "error": "Suspended"}"#,
        ));
        assert!(!forbidden(StatusCode::FORBIDDEN, "<html>Forbidden</html>"));
    }

    #[test]
    fn test_retry_kind_from_retry_after() {
        assert_matches!(
            RetryKind::from_retry_after(None),
            RetryKind::Transient { retry_after: None }
        );

        assert_matches!(
            RetryKind::from_retry_after(Some(&RetryAfter::Delay(Duration::from_secs(5)))),
            RetryKind::Transient { retry_after: Some(delay) } => {
                assert_eq!(delay, Duration::from_secs(5));
            }
        );

        // A date in the future is turned into the delay until that date.
        let in_a_minute = SystemTime::now() + Duration::from_secs(60);
        assert_matches!(
            RetryKind::from_retry_after(Some(&RetryAfter::DateTime(in_a_minute))),
            RetryKind::Transient { retry_after: Some(delay) } => {
                assert!(delay > Duration::from_secs(55));
                assert!(delay <= Duration::from_secs(60));
            }
        );

        // A date in the past falls back to the regular backoff.
        let a_minute_ago = SystemTime::now() - Duration::from_secs(60);
        assert_matches!(
            RetryKind::from_retry_after(Some(&RetryAfter::DateTime(a_minute_ago))),
            RetryKind::Transient { retry_after: None }
        );

        // So does no wait at all, or the request would go again at once.
        assert_matches!(
            RetryKind::from_retry_after(Some(&RetryAfter::Delay(Duration::ZERO))),
            RetryKind::Transient { retry_after: None }
        );

        // And nobody waits for days.
        let days = Duration::from_secs(3 * 24 * 60 * 60);
        assert_matches!(
            RetryKind::from_retry_after(Some(&RetryAfter::Delay(days))),
            RetryKind::Transient { retry_after: Some(delay) } => {
                assert_eq!(delay, Duration::from_secs(10 * 60));
            }
        );
    }

    #[test]
    fn test_retry_kind_of_a_transport_failure() {
        // A request that got no response from another transport than reqwest
        // is a network failure too.
        assert_matches!(
            HttpError::Transport("the connection was reset".to_owned()).retry_kind(),
            RetryKind::NetworkFailure
        );
    }

    #[test]
    fn test_retry_kind_of_http_status_codes() {
        // Changed for Dirac: every status there is, with 520 to 524: what a
        // proxy answers for a homeserver it cannot reach, or that did not
        // answer it in time.
        let transient = [408, 429, 500, 502, 503, 504, 507, 520, 521, 522, 523, 524];
        for status in 100..1000 {
            let kind = RetryKind::from_status_code(StatusCode::from_u16(status).unwrap());
            if transient.contains(&status) {
                assert_matches!(
                    kind,
                    Some(RetryKind::Transient { retry_after: None }),
                    "{status}"
                );
            } else if (400..600).contains(&status) {
                assert_matches!(kind, Some(RetryKind::Permanent), "{status}");
            } else {
                assert_matches!(kind, None, "{status}");
            }
        }
    }
}
