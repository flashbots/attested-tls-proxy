# attested-tls

This is a remote-attested TLS protocol and library which uses a post-handshake attestation exchange.

It is designed to provide a secure channel for communicating with confidential virtual machine based services.

A normal TLS 1.3 handshake takes place, followed by an attestation exchange sent as normal application data. If the attestation was successful the session is used for normal application traffic.

This means normal CA-signed TLS certificates can be used, and there is nothing special about the TLS implementation, or any special handshake message extensions or certificate extensions.

The TLS configuration requires the hybrid `X25519MLKEM768` key exchange as its
only group and specifies the protocol name in ALPN. Use
`attested_tls::tls::post_quantum_provider()` to construct a custom rustls
client or server configuration for this protocol.

It uses session binding through exported key material from the TLS session. This means the attestation is guaranteed to be fresh, and is authenticated with ephemeral secrets unique to the session. 

Attestation may be provided by either the server, or the client, or both.

## Optional features

No features are enabled by default. To use the `websockets` module, enable `ws`
in your Cargo dependency.

```toml
attested-tls = { path = "../attested-tls", features = ["ws"] }
```

## Protocol Specification

A TLS 1.3 handshake is made between server and client. The protocol name `flashbots-ratls/1` is included in ALPN. Future versions of the protocol may add additional protocol names which increment the number given after the slash, but backwards compatibility will be provided through also specifying `flashbots-ratls/1`.

### Attestation Exchange

Immediately after the TLS handshake, an attestation exchange is made. The server first provides an attestation message (even if it has the `none` attestation type). The client verifies, if verification is successful it also provides an attestation message and otherwise closes the connection. If the server cannot verify the client's attestation, it closes the connection.

Attestation exchange messages are formatted as follows:
- A 4 byte length prefix - a big endian encoded unsigned 32 bit integer
- A SCALE (Simple Concatenated Aggregate Little-Endian) encoded [`AttestationExchangeMessage`](https://github.com/flashbots/attested-tls/blob/851f5ccf0b5057eb2b947f25dc8a286599adca8b/crates/attestation/src/lib.rs#L59). Its optional `attestation_evidence` contains a DCAP quote and platform metadata for `dcap-tdx` or `gcp-tdx`, or an SEV-SNP report for `sev-snp`. An absent value represents `none`.

SCALE is used by parity/substrate and was chosen because it is simple and actually matches the formatting used in TDX quotes. So it was already used as a dependency (via the [`dcap-qvl`](https://docs.rs/dcap-qvl) crate).

### Attestation Generation and Verification

Attestation input takes the form of a 64 byte array.

The first 32 bytes are the SHA256 hash of the encoded public key from the TLS leaf certificate of the party providing the attestation, DER encoded exactly as given in the certificate.

The remaining 32 bytes are exported key material ([RFC5705](https://www.rfc-editor.org/rfc/rfc5705)) from the TLS session. This must have the exporter label `EXPORTER-Channel-Binding` and no context data.

In the case of attestation types `dcap-tdx` and `gcp-tdx`, a standard DCAP attestation is generated using the `configfs-tsm` Linux filesystem interface. The `sev-snp` type uses the same interface to get a report from the SEV firmware. This means that this binary must be run with access to `/sys/kernel/config/tsm/report`, which on many systems requires elevated privileges.

When verifying DCAP attestations, the Intel PCS is used to retrieve collateral unless a PCCS url is provided via a command line argument. If expired TCB collateral is provided, the quote will fail to verify. For SEV-SNP reports, the certificate of the chip and the revocation list come from AMD (`kdsintf.amd.com`).

### Accepted Measurement Policies

These are specified in the `attestation` crate documentation:

- [Attestation types](https://github.com/flashbots/attested-tls/tree/main/crates/attestation#attestation-types)
- [Measurements file format](https://github.com/flashbots/attested-tls/tree/main/crates/attestation#measurements-file)
- [Portable measurement policies](https://github.com/flashbots/attested-tls/tree/main/crates/attestation#portable-measurement-policies)
