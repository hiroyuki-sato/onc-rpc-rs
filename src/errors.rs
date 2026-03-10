#![forbid(unsafe_code)]

use crate::auth::AuthFlavor;
use xdr_rs::error::XdrError;

#[derive(Debug)]
pub enum RpcError {
    UnsupportedAuthFlavor(AuthFlavor),
    InvalidAuthType,
    Xdr(XdrError),
}

impl From<XdrError> for RpcError {
    fn from(err: XdrError) -> Self {
        RpcError::Xdr(err)
    }
}
