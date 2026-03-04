#![forbid(unsafe_code)]

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFlavor {
    None = 0,
    Sys = 1,
    Short = 2,
    Dh = 3,
    RpcSecGss = 6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueAuth {
    pub flavor: AuthFlavor,
    /// XDR: opaque body<400>
    /// `body.len()` should be <= 400 (enforce in constructor/validation).
    pub body: Vec<u8>,
}
