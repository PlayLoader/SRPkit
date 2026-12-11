# Protocol notes

SRP is a password-authenticated key exchange. This package implements client and server SRP-6a sessions plus verifier generation. It does not define a network framing or verifier database; applications must use the same profile and group at both ends.

## Profile choices

- Group: RFC 5054 Appendix A 2048-bit group by default (`N`, `g = 2`); trusted groups can be supplied explicitly.
- Hash: SHA-256.
- Integer conversion: unsigned, big-endian; group integers are left-padded to the modulus width for hashes and protocol values.
- Password key: `x = H(s || H(I || ":" || P))`, with identity and password represented as UTF-8 bytes by the caller.
- Multiplier and scrambling parameter: `k = H(PAD(N) || PAD(g))`; `u = H(PAD(A) || PAD(B))`.
- Session key: `K = H(PAD(S))`.
- Mutual proof: `M1 = H((H(N) XOR H(g)) || H(I) || s || PAD(A) || PAD(B) || K)` and `M2 = H(PAD(A) || M1 || K)`.

## SHA-512 / 3072-bit profile

`SRPProfile.sha512SRP3072` selects the RFC 5054 Appendix A 3072-bit group (`g = 5`) with SHA-512, minimal unsigned big-endian public integers for `A`, `B`, and `S`, `x = H(s || H(I || ":" || P))`, and `k = H(N || PAD(g))`. It derives `K = H(S)` and follows `idevice-srp` 0.6.0 for proofs: `M1 = H((H(g) XOR H(N)) || H(I) || s || PAD(A) || PAD(B) || K)` and `M2 = H(A || M1 || K)`. In M1, `N` and `g` are hashed in minimal form; `A` and `B` are padded to the modulus width. This named profile covers the SRP step only; identity (`Pair-Setup`) and PIN bytes are supplied by the caller. It does not implement RPPairing framing, TLV8/OPACK, Bonjour, pairing-file handling, or a tunnel.

The SHA-512 profile was compared with the source of `idevice-srp` 0.6.0. This is implementation compatibility research, not an Apple-published specification; retain the dependency version and differential vectors as part of the compatibility contract.

This is SRPKit's named SHA-256 profile, not an RFC-defined wire profile. The group parameters are taken from RFC 5054 Appendix A, but the hash is SHA-256 and the standalone key/proof derivation is package-defined. RFC 5054's TLS profile uses SHA-1 for `x`, `k`, and `u`, specifies a premaster secret used by the TLS Finished messages, and does not define this package's standalone `K`, `M1`, and `M2`. RFC 2945 specifies the distinct SRP-3/SHA-1 profile. Neither RFC should be assumed byte-for-byte compatible with this profile.

The community [SRP-6a vector repository](https://github.com/secure-remote-password/test-vectors) is useful for checking intermediate calculations. It notes that RFC 5054 does not specify standalone `K`, `M1`, or `M2`; its vector project defines those with the formulas above. The [.NET srp.net compatibility notes](https://github.com/secure-remote-password/srp.net) document padding differences between implementations. Before claiming interoperability, compare each intermediate value and encoded byte with an independent peer using the same profile.

## Exchange

```text
Client -> Server: I, A = g^a mod N
Server -> Client: s, B = (k*v + g^b) mod N
Client: x = H(s || H(I || ":" || P))
        u = H(PAD(A) || PAD(B))
        S = (B - k*g^x)^(a + u*x) mod N
        K = H(PAD(S))
Client -> Server: M1
Server -> Client: M2
```

For verifier registration, the server derives `v = g^x mod N`. For an honest exchange with the right password, the server computes the same `S` as `(A * v^u)^b mod N`.

## Checks and limitations

- Reject `A mod N == 0`, `B mod N == 0`, `u == 0`, and invalid arithmetic states.
- Use only trusted, vetted groups. `SRPGroup` checks basic bounds but does not test primality or safe-prime properties.
- Generate a fresh unpredictable ephemeral `a` for each run.
- Bound incoming integer/salt sizes and server work factors in the protocol adapter.
- Verify `M2` before accepting the peer or using the session key.
- The arithmetic library does not promise constant-time modular exponentiation. This implementation must not be described as side-channel hardened.

