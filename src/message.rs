#![forbid(unsafe_code)]

use crate::auth::OpaqueAuth;
use crate::error::RpcError;
use xdr_rs::reader::XdrReader;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Call = 0,
    Reply = 1,
}

impl TryFrom<i32> for MessageType {
    type Error = RpcError;

    fn try_from(v: i32) -> Result<Self, RpcError> {
        match v {
            0 => Ok(MessageType::Call),
            1 => Ok(MessageType::Reply),
            _ => Err(RpcError::InvalidMessageType),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyStatus {
    Accepted = 0,
    Denied = 1,
}

impl TryFrom<i32> for ReplyStatus {
    type Error = RpcError;

    fn try_from(v: i32) -> Result<Self, RpcError> {
        match v {
            0 => Ok(ReplyStatus::Accepted),
            2 => Ok(ReplyStatus::Denied),
            _ => Err(RpcError::InvalidReplyStatus),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptStatus {
    Success = 0,
    ProgUnavailable = 1,
    ProgMismatch = 2,
    ProcUnavailable = 3,
    GarbageArgs = 4,
    SystemError = 5,
}

impl TryFrom<i32> for AcceptStatus {
    type Error = RpcError;

    fn try_from(v: i32) -> Result<Self, RpcError> {
        match v {
            0 => Ok(AcceptStatus::Success),
            1 => Ok(AcceptStatus::ProgUnavailable),
            2 => Ok(AcceptStatus::ProgMismatch),
            3 => Ok(AcceptStatus::ProcUnavailable),
            4 => Ok(AcceptStatus::GarbageArgs),
            5 => Ok(AcceptStatus::SystemError),
            _ => Err(RpcError::InvalidAcceptStatus),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectStatus {
    RpcMismatch = 0,
    AuthError = 1,
}

impl TryFrom<i32> for RejectStatus {
    type Error = RpcError;

    fn try_from(v: i32) -> Result<Self, RpcError> {
        match v {
            0 => Ok(RejectStatus::RpcMismatch),
            1 => Ok(RejectStatus::AuthError),
            _ => Err(RpcError::InvalidRejectStatus),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStatus {
    Ok = 0,
    BadCredential = 1,
    RejectedCredential = 2,
    BadVerifier = 3,
    RejectedVerifier = 4,
    TooWeak = 5,
    // Local
    InvalidResponse = 6,
    Failed = 7,
    // 8-12 Deprecated
    GssCredentialProblem = 13,
    GssContextProblem = 14,
}

impl TryFrom<i32> for AuthStatus {
    type Error = RpcError;

    fn try_from(v: i32) -> Result<Self, RpcError> {
        match v {
            0 => Ok(AuthStatus::Ok),
            1 => Ok(AuthStatus::BadCredential),
            2 => Ok(AuthStatus::RejectedCredential),
            3 => Ok(AuthStatus::BadVerifier),
            4 => Ok(AuthStatus::RejectedVerifier),
            5 => Ok(AuthStatus::TooWeak),
            // Local
            6 => Ok(AuthStatus::InvalidResponse),
            7 => Ok(AuthStatus::Failed),
            // GSS
            13 => Ok(AuthStatus::GssCredentialProblem),
            14 => Ok(AuthStatus::GssContextProblem),
            _ => Err(RpcError::InvalidAcceptStatus),
        }
    }
}

pub struct RpcMsg {
    pub xid: u32,
    pub body: RpcBody,
}

impl RpcMsg {
    pub fn from_bytes(buf: &[u8]) -> Result<Self, RpcError> {
        let mut r = XdrReader::new(buf);
        Self::decode(&mut r)
    }

    pub fn decode(r: &mut XdrReader) -> Result<Self, RpcError> {
        let xid = r.read_u32()?;
        let mtype = MessageType::try_from(r.read_enum()?)?;

        let body = match mtype {
            MessageType::Call => RpcBody::Call(CallBody::decode(r)?),
            MessageType::Reply => RpcBody::Reply(ReplyBody::decode(r)?),
        };

        Ok(Self { xid, body })
    }
}

pub enum RpcBody {
    Call(CallBody),
    Reply(ReplyBody),
}

pub struct CallBody {
    pub rpcvers: u32,
    pub prog: u32,
    pub vers: u32,
    pub proc: u32,
    pub cred: OpaqueAuth,
    pub verf: OpaqueAuth,
}

impl CallBody {
    pub fn decode(r: &mut XdrReader) -> Result<Self, RpcError> {
        let rpcvers = r.read_u32()?;
        let prog = r.read_u32()?;
        let vers = r.read_u32()?;
        let proc = r.read_u32()?;
        let cred = OpaqueAuth::decode(r)?;
        let verf = OpaqueAuth::decode(r)?;

        Ok(Self {
            rpcvers,
            prog,
            vers,
            proc,
            cred,
            verf,
        })
    }
}

pub enum ReplyBody {
    MsgAccepted(AcceptedReply),
    MsgDenied(RejectedReply),
}

impl ReplyBody {
    pub fn decode(r: &mut XdrReader) -> Result<Self, RpcError> {
        let stat = ReplyStatus::try_from(r.read_enum()?)?;
        match stat {
            ReplyStatus::Accepted => {
                let areply = AcceptedReply::decode(r)?;
                Ok(ReplyBody::MsgAccepted(areply))
            }
            ReplyStatus::Denied => {
                let rreply = RejectedReply::decode(r)?;
                Ok(ReplyBody::MsgDenied(rreply))
            }
        }
    }
}

pub struct AcceptedReply {
    pub verf: OpaqueAuth,
    pub data: AcceptedReplyData,
}

impl AcceptedReply {
    pub fn decode(r: &mut XdrReader) -> Result<Self, RpcError> {
        let verf = OpaqueAuth::decode(r)?;
        let stat = AcceptStatus::try_from(r.read_enum()?)?;

        let data = match stat {
            AcceptStatus::Success => AcceptedReplyData::Success,

            AcceptStatus::ProgUnavailable => AcceptedReplyData::ProgUnavailable,

            AcceptStatus::ProgMismatch => {
                let low = r.read_u32()?;
                let high = r.read_u32()?;
                AcceptedReplyData::ProgMismatch { low, high }
            }

            AcceptStatus::ProcUnavailable => AcceptedReplyData::ProcUnavailable,

            AcceptStatus::GarbageArgs => AcceptedReplyData::GarbageArgs,

            AcceptStatus::SystemError => AcceptedReplyData::SystemError,
        };

        Ok(Self { verf, data })
    }
}

pub enum AcceptedReplyData {
    Success,
    ProgUnavailable,
    ProgMismatch { low: u32, high: u32 },
    ProcUnavailable,
    GarbageArgs,
    SystemError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectedReply {
    RpcMismatch { low: u32, high: u32 },
    AuthError(AuthStatus),
}

impl RejectedReply {
    pub fn decode(r: &mut XdrReader) -> Result<Self, RpcError> {
        let status = RejectStatus::try_from(r.read_enum()?)?;

        match status {
            RejectStatus::RpcMismatch => {
                let low = r.read_u32()?;
                let high = r.read_u32()?;
                Ok(Self::RpcMismatch { low, high })
            }
            RejectStatus::AuthError => {
                let auth_status = AuthStatus::try_from(r.read_enum()?)?;
                Ok(Self::AuthError(auth_status))
            }
        }
    }
}
