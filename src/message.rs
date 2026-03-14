#![forbid(unsafe_code)]

use crate::auth::OpaqueAuth;
use crate::error::RpcError;
use xdr_rs::reader::XdrReader;
use xdr_rs::writer::XdrWriter;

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
            1 => Ok(ReplyStatus::Denied),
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
            _ => Err(RpcError::InvalidAuthStatus),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcMsg {
    pub xid: u32,
    pub body: RpcBody,
}

impl RpcMsg {
    pub fn from_bytes(buf: &[u8]) -> Result<Self, RpcError> {
        let mut r = XdrReader::new(buf);
        let msg = Self::decode(&mut r)?;
        if r.remaining() != 0 {
            return Err(RpcError::TrailingData);
        }
        Ok(msg)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, RpcError> {
        let mut w = XdrWriter::new();
        self.encode(&mut w)?;
        Ok(w.into_inner())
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
    pub fn encode(&self, w: &mut XdrWriter) -> Result<(), RpcError> {
        w.write_u32(self.xid)?;
        match &self.body {
            RpcBody::Call(cmsg) => {
                w.write_i32(MessageType::Call as i32)?;
                cmsg.encode(w)?;
            }
            RpcBody::Reply(rmsg) => {
                w.write_i32(MessageType::Reply as i32)?;
                rmsg.encode(w)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcBody {
    Call(CallBody),
    Reply(ReplyBody),
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
        if rpcvers != 2 {
            return Err(RpcError::InvalidRpcVersion);
        }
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
    pub fn encode(&self, w: &mut XdrWriter) -> Result<(), RpcError> {
        if self.rpcvers != 2 {
            return Err(RpcError::InvalidRpcVersion);
        }
        w.write_u32(self.rpcvers)?;
        w.write_u32(self.prog)?;
        w.write_u32(self.vers)?;
        w.write_u32(self.proc)?;
        self.cred.encode(w)?;
        self.verf.encode(w)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub fn encode(&self, w: &mut XdrWriter) -> Result<(), RpcError> {
        match self {
            ReplyBody::MsgAccepted(areply) => {
                w.write_i32(ReplyStatus::Accepted as i32)?;
                areply.encode(w)?
            }
            ReplyBody::MsgDenied(dreply) => {
                w.write_i32(ReplyStatus::Denied as i32)?;
                dreply.encode(w)?
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub fn encode(&self, w: &mut XdrWriter) -> Result<(), RpcError> {
        self.verf.encode(w)?;

        match &self.data {
            AcceptedReplyData::Success => {
                w.write_i32(AcceptStatus::Success as i32)?;
            }
            AcceptedReplyData::ProgUnavailable => {
                w.write_i32(AcceptStatus::ProgUnavailable as i32)?;
            }
            AcceptedReplyData::ProgMismatch { low, high } => {
                w.write_i32(AcceptStatus::ProgMismatch as i32)?;
                w.write_u32(*low)?;
                w.write_u32(*high)?;
            }
            AcceptedReplyData::ProcUnavailable => {
                w.write_i32(AcceptStatus::ProcUnavailable as i32)?;
            }
            AcceptedReplyData::GarbageArgs => {
                w.write_i32(AcceptStatus::GarbageArgs as i32)?;
            }
            AcceptedReplyData::SystemError => {
                w.write_i32(AcceptStatus::SystemError as i32)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub fn encode(&self, w: &mut XdrWriter) -> Result<(), RpcError> {
        match self {
            RejectedReply::RpcMismatch { low, high } => {
                w.write_i32(RejectStatus::RpcMismatch as i32)?;
                w.write_u32(*low)?;
                w.write_u32(*high)?;
            }

            RejectedReply::AuthError(auth_status) => {
                w.write_i32(RejectStatus::AuthError as i32)?;
                w.write_i32(*auth_status as i32)?;
            }
        }

        Ok(())
    }
}
