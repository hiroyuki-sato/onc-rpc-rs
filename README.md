# onc-rpc-rs

`onc-rpc-rs` is a Rust implementation of the message encoding and decoding defined in **[RFC 5531 (ONC RPC Version 2)](https://datatracker.ietf.org/doc/html/rfc5531)**.

This crate provides data structures and XDR-based serialization/deserialization for RPC messages such as `RpcMsg`, `CallBody`, and `ReplyBody`. It is intended to serve as a building block for higher-level ONC RPC protocols.

⚠️ **This project is currently under active development.**  
The API and internal design may change significantly before reaching a stable release.

---

## Scope

This crate implements the **RPC message layer** defined in RFC 5531.

Specifically, it provides:

- Encoding and decoding of `rpc_msg`
- Support for `CALL` and `REPLY` messages
- Structures for `CallBody`, `ReplyBody`, `AcceptedReply`, and `RejectedReply`
- XDR-based serialization via [`xdr-rs`](https://github.com/hiroyuki-sato/xdr-rs)

This crate **does not implement**:

- Transport protocols (TCP/UDP)
- RPC Record Marking (for TCP streams)
- Specific RPC programs (such as NFS)

These components are expected to be implemented in higher-level crates.

---

## Authentication

Currently supported authentication flavors:

- `AUTH_NONE`
- `AUTH_SYS`

Other authentication mechanisms such as `RPCSEC_GSS` may be supported in the future.

---

## Status

This project is **work in progress**.

While the core RPC message encoding/decoding logic is implemented, the API and internal design may evolve as development continues.

---

## Related Projects

- [`xdr-rs`](https://github.com/hiroyuki-sato/xdr-rs) — XDR encoder/decoder used by this crate

---

