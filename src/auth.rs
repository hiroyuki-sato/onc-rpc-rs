#![forbid(unsafe_code)]

use crate::errors::RpcError;
use core::convert::TryFrom;
use xdr_rs::error::XdrError;
use xdr_rs::reader::XdrReader;
use xdr_rs::writer::XdrWriter;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFlavor {
    None = 0,
    Sys = 1,
    Short = 2,
    Dh = 3,
    RpcSecGss = 6,
}

impl TryFrom<u32> for AuthFlavor {
    type Error = RpcError;

    fn try_from(v: u32) -> Result<Self, RpcError> {
        match v {
            0 => Ok(AuthFlavor::None),
            1 => Ok(AuthFlavor::Sys),
            2 => Ok(AuthFlavor::Short),
            3 => Ok(AuthFlavor::Dh),
            6 => Ok(AuthFlavor::RpcSecGss),
            _ => Err(RpcError::InvalidAuthType),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpaqueAuth {
    None,
    Sys(AuthSysParams),
    Short(Vec<u8>),
    Dh(Vec<u8>),
    RpcSecGss(Vec<u8>),
}

impl OpaqueAuth {
    pub fn decode(r: &mut XdrReader) -> Result<Self, RpcError> {
        let flavor = AuthFlavor::try_from(r.read_u32()?)?;
        let body = r.read_opaque()?;

        match flavor {
            AuthFlavor::None => Ok(Self::None),

            AuthFlavor::Sys => {
                let mut reader = XdrReader::new(&body);
                let params = AuthSysParams::decode(&mut reader)?;
                Ok(Self::Sys(params))
            }

            AuthFlavor::Short => Ok(Self::Short(body)),
            AuthFlavor::Dh => Ok(Self::Dh(body)),
            AuthFlavor::RpcSecGss => Ok(Self::RpcSecGss(body)),
        }
    }
    pub fn encode(&self, w: &mut XdrWriter) -> Result<(), RpcError> {
        match self {
            OpaqueAuth::None => {
                w.write_u32(AuthFlavor::None as u32)?;
                w.write_opaque(&[])?;
            }
            OpaqueAuth::Sys(params) => {
                let mut body_writer = XdrWriter::new();
                params.encode(&mut body_writer)?;

                w.write_u32(AuthFlavor::Sys as u32)?;
                w.write_opaque(body_writer.as_bytes())?;
            }
            OpaqueAuth::Short(_) => {
                return Err(RpcError::UnsupportedAuthFlavor(AuthFlavor::Short));
            }
            OpaqueAuth::Dh(_) => {
                return Err(RpcError::UnsupportedAuthFlavor(AuthFlavor::Dh));
            }
            OpaqueAuth::RpcSecGss(_) => {
                return Err(RpcError::UnsupportedAuthFlavor(AuthFlavor::RpcSecGss));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSysParams {
    // TODO lifetime
    pub stamp: u32,
    //pub machinename: &'a str, TODO
    pub machinename: String,
    pub uid: u32,
    pub gid: u32,
    pub gids: Vec<u32>,
}

impl AuthSysParams {
    pub fn decode(r: &mut XdrReader) -> Result<Self, XdrError> {
        let stamp = r.read_u32()?;
        let machinename = r.read_string()?;
        let uid = r.read_u32()?;
        let gid = r.read_u32()?;
        let gids = r.read_array(|r| r.read_u32())?;

        Ok(Self {
            stamp,
            machinename,
            uid,
            gid,
            gids,
        })
    }
    pub fn encode(&self, w: &mut XdrWriter) -> Result<(), XdrError> {
        w.write_u32(self.stamp)?;
        w.write_string(&self.machinename)?;
        w.write_u32(self.uid)?;
        w.write_u32(self.gid)?;
        w.write_array(&self.gids, |w, v| w.write_u32(*v))?;
        Ok(())
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>, XdrError> {
        let mut w = XdrWriter::new();
        self.encode(&mut w)?;
        Ok(w.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xdr_rs::writer::XdrWriter;

    #[test]
    fn test_auth_invalid_flavor() {
        let mut writer = XdrWriter::new();

        writer.write_u32(99).unwrap();
        writer.write_opaque(b"").unwrap();

        let buf = writer.as_bytes();
        let mut reader = XdrReader::new(&buf);

        let result = OpaqueAuth::decode(&mut reader);

        assert!(result.is_err());
    }

    #[test]
    fn test_auth_none() {
        let mut writer = XdrWriter::new();

        writer.write_u32(0u32).unwrap();
        writer.write_opaque(b"").unwrap();

        let buf = writer.as_bytes();
        let mut reader = XdrReader::new(&buf);
        let auth_none = OpaqueAuth::decode(&mut reader).unwrap();

        let expected = OpaqueAuth::None;
        assert_eq!(expected, auth_none);
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn test_auth_sys_decode() {
        let mut body_writer = XdrWriter::new();
        body_writer.write_u32(12345).unwrap();
        body_writer.write_string("test machine").unwrap();
        body_writer.write_u32(12345).unwrap();
        body_writer.write_u32(54321).unwrap();
        let gids: [u32; 0] = [];
        body_writer
            .write_array(&gids, |w, v| w.write_u32(*v))
            .unwrap();

        let mut msg_writer = XdrWriter::new();
        msg_writer.write_u32(1).unwrap(); // AUTH_SYS
        msg_writer.write_opaque(body_writer.as_bytes()).unwrap();

        let mut reader = XdrReader::new(msg_writer.as_bytes());

        let decoded = OpaqueAuth::decode(&mut reader).unwrap();

        let expected = OpaqueAuth::Sys(AuthSysParams {
            stamp: 12345,
            machinename: "test machine".to_string(),
            uid: 12345,
            gid: 54321,
            gids: vec![],
        });

        assert_eq!(expected, decoded);
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn test_auth_sys_encode() {
        let auth = OpaqueAuth::Sys(AuthSysParams {
            stamp: 12345,
            machinename: "test machine".to_string(),
            uid: 12345,
            gid: 54321,
            gids: vec![],
        });

        let mut actual_writer = XdrWriter::new();
        auth.encode(&mut actual_writer).unwrap();
        let actual = actual_writer.as_bytes();

        let mut expected_body = XdrWriter::new();
        expected_body.write_u32(12345).unwrap();
        expected_body.write_string("test machine").unwrap();
        expected_body.write_u32(12345).unwrap();
        expected_body.write_u32(54321).unwrap();
        expected_body
            .write_array(&[], |w, v: &u32| w.write_u32(*v))
            .unwrap();

        let mut expected_writer = XdrWriter::new();
        expected_writer.write_u32(1).unwrap(); // AUTH_SYS
        expected_writer
            .write_opaque(expected_body.as_bytes())
            .unwrap();
        let expected = expected_writer.as_bytes();

        assert_eq!(expected, actual);
    }
}
