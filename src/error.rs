#![forbid(unsafe_code)]

use crate::auth::AuthFlavor;
use xdr_rs::error::XdrError;

#[derive(Debug)]
pub enum RpcError {
    UnsupportedAuthFlavor(AuthFlavor),
    InvalidAuthType,
    Xdr(XdrError),
    InvalidMessageType,
    InvalidAcceptStatus,
    InvalidReplyStatus,
    InvalidRejectStatus,
    InvalidAuthStatus,
    InvalidRpcVersion,
    TrailingData,
}

impl From<XdrError> for RpcError {
    fn from(err: XdrError) -> Self {
        RpcError::Xdr(err)
    }
}

use std::fmt;

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpcError::UnsupportedAuthFlavor(flavor) => {
                write!(f, "unsupported auth flavor: {:?}", flavor)
            }

            RpcError::InvalidAuthType => write!(f, "invalid auth type"),

            RpcError::Xdr(err) => write!(f, "xdr error: {:?}", err),

            RpcError::InvalidMessageType => write!(f, "invalid message type"),

            RpcError::InvalidAcceptStatus => write!(f, "invalid accept status"),

            RpcError::InvalidReplyStatus => write!(f, "invalid reply status"),

            RpcError::InvalidRejectStatus => write!(f, "invalid reject status"),

            RpcError::InvalidAuthStatus => write!(f, "invalid auth status"),

            RpcError::InvalidRpcVersion => write!(f, "invalid rpc version"),

            RpcError::TrailingData => write!(f, "trailing data after rpc message"),
        }
    }
}
