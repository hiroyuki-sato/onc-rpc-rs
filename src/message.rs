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

#[cfg(test)]
mod tests {
    use super::*;

    // 1. TryFrom<i32>
    // MessageType
    #[test]
    fn test_message_type_value() {
        assert_eq!(0, MessageType::Call as i32);
        assert_eq!(1, MessageType::Reply as i32);
    }

    #[test]
    fn test_message_type_try_from_ok() {
        let m1 = MessageType::try_from(0).unwrap();
        let m2 = MessageType::try_from(1).unwrap();

        assert_eq!(MessageType::Call, m1);
        assert_eq!(MessageType::Reply, m2);
    }

    #[test]
    fn test_message_type_try_from_err() {
        let err = MessageType::try_from(99).unwrap_err();
        assert!(matches!(err, RpcError::InvalidMessageType));
    }

    // ReplyStatus
    #[test]
    fn test_reply_status_value() {
        assert_eq!(0, ReplyStatus::Accepted as i32);
        assert_eq!(1, ReplyStatus::Denied as i32);
    }

    #[test]
    fn test_reply_status_try_from_ok() {
        let s1 = ReplyStatus::try_from(0).unwrap();
        let s2 = ReplyStatus::try_from(1).unwrap();

        assert_eq!(ReplyStatus::Accepted, s1);
        assert_eq!(ReplyStatus::Denied, s2);
    }

    #[test]
    fn test_reply_status_try_from_err() {
        let err = ReplyStatus::try_from(99).unwrap_err();
        assert!(matches!(err, RpcError::InvalidReplyStatus));
    }

    // AcceptStatus
    #[test]
    fn test_accept_status_value() {
        assert_eq!(0, AcceptStatus::Success as i32);
        assert_eq!(1, AcceptStatus::ProgUnavailable as i32);
        assert_eq!(2, AcceptStatus::ProgMismatch as i32);
        assert_eq!(3, AcceptStatus::ProcUnavailable as i32);
        assert_eq!(4, AcceptStatus::GarbageArgs as i32);
        assert_eq!(5, AcceptStatus::SystemError as i32);
    }

    #[test]
    fn test_accept_status_try_from_ok() {
        let s0 = AcceptStatus::try_from(0).unwrap();
        let s1 = AcceptStatus::try_from(1).unwrap();
        let s2 = AcceptStatus::try_from(2).unwrap();
        let s3 = AcceptStatus::try_from(3).unwrap();
        let s4 = AcceptStatus::try_from(4).unwrap();
        let s5 = AcceptStatus::try_from(5).unwrap();

        assert_eq!(AcceptStatus::Success, s0);
        assert_eq!(AcceptStatus::ProgUnavailable, s1);
        assert_eq!(AcceptStatus::ProgMismatch, s2);
        assert_eq!(AcceptStatus::ProcUnavailable, s3);
        assert_eq!(AcceptStatus::GarbageArgs, s4);
        assert_eq!(AcceptStatus::SystemError, s5);
    }

    #[test]
    fn test_accept_status_try_from_err() {
        let err = AcceptStatus::try_from(99).unwrap_err();
        assert!(matches!(err, RpcError::InvalidAcceptStatus));
    }

    // RejectStatus
    #[test]
    fn test_reject_status_value() {
        assert_eq!(0, RejectStatus::RpcMismatch as i32);
        assert_eq!(1, RejectStatus::AuthError as i32);
    }

    #[test]
    fn test_reject_status_try_from_ok() {
        let s1 = RejectStatus::try_from(0).unwrap();
        let s2 = RejectStatus::try_from(1).unwrap();

        assert_eq!(RejectStatus::RpcMismatch, s1);
        assert_eq!(RejectStatus::AuthError, s2);
    }

    #[test]
    fn test_reject_status_try_from_err() {
        let err = RejectStatus::try_from(99).unwrap_err();
        assert!(matches!(err, RpcError::InvalidRejectStatus));
    }

    // AuthStatus
    #[test]
    fn test_auth_status_value() {
        assert_eq!(0, AuthStatus::Ok as i32);
        assert_eq!(1, AuthStatus::BadCredential as i32);
        assert_eq!(2, AuthStatus::RejectedCredential as i32);
        assert_eq!(3, AuthStatus::BadVerifier as i32);
        assert_eq!(4, AuthStatus::RejectedVerifier as i32);
        assert_eq!(5, AuthStatus::TooWeak as i32);
        assert_eq!(6, AuthStatus::InvalidResponse as i32);
        assert_eq!(7, AuthStatus::Failed as i32);
        assert_eq!(13, AuthStatus::GssCredentialProblem as i32);
        assert_eq!(14, AuthStatus::GssContextProblem as i32);
    }

    #[test]
    fn test_auth_status_try_from_ok() {
        let s0 = AuthStatus::try_from(0).unwrap();
        let s1 = AuthStatus::try_from(1).unwrap();
        let s2 = AuthStatus::try_from(2).unwrap();
        let s3 = AuthStatus::try_from(3).unwrap();
        let s4 = AuthStatus::try_from(4).unwrap();
        let s5 = AuthStatus::try_from(5).unwrap();
        let s6 = AuthStatus::try_from(6).unwrap();
        let s7 = AuthStatus::try_from(7).unwrap();
        let s13 = AuthStatus::try_from(13).unwrap();
        let s14 = AuthStatus::try_from(14).unwrap();

        assert_eq!(AuthStatus::Ok, s0);
        assert_eq!(AuthStatus::BadCredential, s1);
        assert_eq!(AuthStatus::RejectedCredential, s2);
        assert_eq!(AuthStatus::BadVerifier, s3);
        assert_eq!(AuthStatus::RejectedVerifier, s4);
        assert_eq!(AuthStatus::TooWeak, s5);
        assert_eq!(AuthStatus::InvalidResponse, s6);
        assert_eq!(AuthStatus::Failed, s7);
        assert_eq!(AuthStatus::GssCredentialProblem, s13);
        assert_eq!(AuthStatus::GssContextProblem, s14);
    }

    #[test]
    fn test_auth_status_try_from_err() {
        let err = AuthStatus::try_from(99).unwrap_err();
        assert!(matches!(err, RpcError::InvalidAuthStatus));
    }

    // 2. CallBody
    #[test]
    fn test_call_body_roundtrip() {
        let cbody = CallBody {
            rpcvers: 2,
            prog: 100003,
            vers: 4,
            proc: 12345,
            cred: OpaqueAuth::None,
            verf: OpaqueAuth::None,
        };

        let mut w = XdrWriter::new();
        cbody.encode(&mut w).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let decoded = CallBody::decode(&mut r).unwrap();

        assert_eq!(cbody, decoded);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn test_call_body_encode_invalid_rpcvers() {
        let cbody = CallBody {
            rpcvers: 1, // invalid rpcvers
            prog: 100003,
            vers: 4,
            proc: 12345,
            cred: OpaqueAuth::None,
            verf: OpaqueAuth::None,
        };

        let mut w = XdrWriter::new();
        let err = cbody.encode(&mut w).unwrap_err();
        assert!(matches!(err, RpcError::InvalidRpcVersion));
    }

    #[test]
    fn test_call_body_decode_invalid_rpcvers() {
        let mut w = XdrWriter::new();
        w.write_u32(1).unwrap(); // invalid rpcvers
        w.write_u32(100003).unwrap();
        w.write_u32(4).unwrap();
        w.write_u32(12345).unwrap();

        OpaqueAuth::None.encode(&mut w).unwrap();
        OpaqueAuth::None.encode(&mut w).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let err = CallBody::decode(&mut r).unwrap_err();

        assert!(matches!(err, RpcError::InvalidRpcVersion));
    }

    // 3. RejectedReply
    #[test]
    fn test_rejected_reply_rpc_mismatch_roundtrip() {
        let rreply = RejectedReply::RpcMismatch {
            low: 123,
            high: 456,
        };

        let mut w = XdrWriter::new();
        rreply.encode(&mut w).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let decoded = RejectedReply::decode(&mut r).unwrap();

        assert_eq!(rreply, decoded);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn test_rejected_reply_auth_error_roundtrip() {
        let rreply = RejectedReply::AuthError(AuthStatus::BadCredential);

        let mut w = XdrWriter::new();
        rreply.encode(&mut w).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let decoded = RejectedReply::decode(&mut r).unwrap();

        assert_eq!(rreply, decoded);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn test_rejected_reply_decode_invalid_reject_status() {
        let mut w = XdrWriter::new();
        w.write_i32(99).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let err = RejectedReply::decode(&mut r).unwrap_err();

        assert!(matches!(err, RpcError::InvalidRejectStatus));
    }

    #[test]
    fn test_rejected_reply_decode_invalid_auth_status() {
        let mut w = XdrWriter::new();
        w.write_i32(RejectStatus::AuthError as i32).unwrap();
        w.write_i32(99).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let err = RejectedReply::decode(&mut r).unwrap_err();

        assert!(matches!(err, RpcError::InvalidAuthStatus));
    }

    // 4. AcceptedReply
    #[test]
    fn test_accepted_reply_roundtrip_table() {
        let cases = [
            AcceptedReplyData::Success,
            AcceptedReplyData::ProgUnavailable,
            AcceptedReplyData::ProcUnavailable,
            AcceptedReplyData::GarbageArgs,
            AcceptedReplyData::SystemError,
        ];

        for data in cases {
            let areply = AcceptedReply {
                verf: OpaqueAuth::None,
                data,
            };

            let mut w = XdrWriter::new();
            areply.encode(&mut w).unwrap();

            let mut r = XdrReader::new(w.as_bytes());
            let decoded = AcceptedReply::decode(&mut r).unwrap();

            assert_eq!(areply, decoded);
            assert_eq!(r.remaining(), 0);
        }
    }

    #[test]
    fn test_accepted_reply_prog_mismatch_roundtrip() {
        let areply = AcceptedReply {
            verf: OpaqueAuth::None,
            data: AcceptedReplyData::ProgMismatch {
                low: 123,
                high: 456,
            },
        };

        let mut w = XdrWriter::new();
        areply.encode(&mut w).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let decoded = AcceptedReply::decode(&mut r).unwrap();

        assert_eq!(areply, decoded);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn test_accepted_reply_decode_invalid_accept_status() {
        let mut w = XdrWriter::new();

        OpaqueAuth::None.encode(&mut w).unwrap();
        w.write_i32(99).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let err = AcceptedReply::decode(&mut r).unwrap_err();

        assert!(matches!(err, RpcError::InvalidAcceptStatus));
    }

    // 5. ReplyBody
    #[test]
    fn test_reply_body_accepted_roundtrip() {
        let areply = AcceptedReply {
            verf: OpaqueAuth::None,
            data: AcceptedReplyData::Success,
        };

        let rbody = ReplyBody::MsgAccepted(areply);

        let mut w = XdrWriter::new();
        rbody.encode(&mut w).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let decoded = ReplyBody::decode(&mut r).unwrap();

        assert_eq!(rbody, decoded);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn test_reply_body_denied_roundtrip() {
        let rreply = RejectedReply::AuthError(AuthStatus::BadCredential);

        let rbody = ReplyBody::MsgDenied(rreply);

        let mut w = XdrWriter::new();
        rbody.encode(&mut w).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let decoded = ReplyBody::decode(&mut r).unwrap();

        assert_eq!(rbody, decoded);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn test_reply_body_decode_invalid_reply_status() {
        let mut w = XdrWriter::new();
        w.write_i32(99).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let err = ReplyBody::decode(&mut r).unwrap_err();

        assert!(matches!(err, RpcError::InvalidReplyStatus));
    }

    // 6. RpcMsg
    #[test]
    fn test_rpc_msg_call_roundtrip() {
        let cbody = CallBody {
            rpcvers: 2,
            prog: 100003,
            vers: 4,
            proc: 12345,
            cred: OpaqueAuth::None,
            verf: OpaqueAuth::None,
        };

        let rpc_msg = RpcMsg {
            xid: 12345,
            body: RpcBody::Call(cbody),
        };

        let mut w = XdrWriter::new();
        rpc_msg.encode(&mut w).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let decoded = RpcMsg::decode(&mut r).unwrap();

        assert_eq!(rpc_msg, decoded);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn test_rpc_msg_reply_roundtrip() {
        let rreply = RejectedReply::AuthError(AuthStatus::BadCredential);
        let rbody = ReplyBody::MsgDenied(rreply);

        let rpc_msg = RpcMsg {
            xid: 12345,
            body: RpcBody::Reply(rbody),
        };

        let mut w = XdrWriter::new();
        rpc_msg.encode(&mut w).unwrap();

        let mut r = XdrReader::new(w.as_bytes());
        let decoded = RpcMsg::decode(&mut r).unwrap();

        assert_eq!(rpc_msg, decoded);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn test_rpc_msg_decode_invalid_message_type() {
        let mut w = XdrWriter::new();
        w.write_u32(12345).unwrap(); // xid
        w.write_i32(99).unwrap(); // invalid message type

        let mut r = XdrReader::new(w.as_bytes());
        let err = RpcMsg::decode(&mut r).unwrap_err();

        assert!(matches!(err, RpcError::InvalidMessageType));
    }

    #[test]
    fn test_rpc_msg_to_from_roundtrip() {
        let cbody = CallBody {
            rpcvers: 2,
            prog: 100003,
            vers: 4,
            proc: 12345,
            cred: OpaqueAuth::None,
            verf: OpaqueAuth::None,
        };

        let rpc_msg = RpcMsg {
            xid: 12345,
            body: RpcBody::Call(cbody),
        };

        let bytes = rpc_msg.to_bytes().unwrap();
        let decoded = RpcMsg::from_bytes(&bytes).unwrap();

        assert_eq!(rpc_msg, decoded);
    }

    #[test]
    fn test_rpc_msg_from_bytes_trailing_data() {
        let cbody = CallBody {
            rpcvers: 2,
            prog: 100003,
            vers: 4,
            proc: 12345,
            cred: OpaqueAuth::None,
            verf: OpaqueAuth::None,
        };

        let rpc_msg = RpcMsg {
            xid: 12345,
            body: RpcBody::Call(cbody),
        };

        let mut bytes = rpc_msg.to_bytes().unwrap();
        bytes.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        let err = RpcMsg::from_bytes(&bytes).unwrap_err();

        assert!(matches!(err, RpcError::TrailingData));
    }
}
