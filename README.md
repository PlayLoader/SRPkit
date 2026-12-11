# SRPKit

Standalone Swift package implementing the client and server roles of SRP-6a, verifier generation, and explicit hash/group/encoding profiles. One profile matches the SRP step used by current RPPairing implementations; SRPKit itself does not implement pairing, discovery, framing, identity, or tunneling.

This is a specified profile of SRP-6a, not a claim that every implementation called SRP-6a uses identical hash and encoding choices. RFC 2945 describes historical SRP-3/SHA-1, while RFC 5054 specifies SRP use in TLS; see [Protocol notes](Docs/Protocol.md) before connecting implementations.

For the RPPairing SRP profile, construct with `profile: .sha512SRP3072`, `identity: "Pair-Setup"`, and the PIN encoded as ASCII bytes. This profile is reverse-engineered and needs differential vector validation before production use.

```swift
var client = try SRPClient(
    identity: "Pair-Setup",
    password: Data(password.utf8),
    profile: .sha512SRP3072
)
let A = client.publicA
let M1 = try client.processChallenge(salt: salt, serverPublicValue: B)
guard try client.verifyServerProof(M2), let sessionKey = client.sessionKey else {
    throw AuthenticationError.rejected
}
```

The package also includes an SRP server session for protocol development and compatible peers:

```swift
let verifier = try SRPRegistration.makeVerifier(
    identity: username,
    password: Data(password.utf8),
    salt: salt
)
var server = try SRPServer(identity: username, salt: salt, verifier: verifier)
let B = server.publicB
let M2 = try server.verifyClientProof(clientPublicValue: A, proof: M1)
let serverKey = server.sessionKey
```

Client and server must use the same `SRPProfile`, group, identity bytes, password bytes, and salt.

Create a fresh client for each exchange. Never log credentials, proofs, or session keys.

For account registration, generate a fresh salt and verifier with `SRPRegistration`. Store the identity, salt, and verifier on the server; do not store the password or derived private key:

```swift
let salt = try SRPRegistration.generateSalt()
let verifier = try SRPRegistration.makeVerifier(
    identity: username,
    password: Data(password.utf8),
    salt: salt
)
```

## Security status

The implementation has not been audited or validated against independent test vectors. BigInt modular exponentiation is not guaranteed to be constant-time. Do not treat it as production-hardened until it has test vectors, differential checks, and side-channel review. [PARASITE](https://doi.org/10.1145/3460120.3484775) demonstrates implementation-level timing/cache attacks against SRP.

## References

- [RFC 2945](https://www.rfc-editor.org/rfc/rfc2945) — historical SRP-3/SHA-1 profile.
- [RFC 5054](https://www.rfc-editor.org/rfc/rfc5054) — SRP for TLS and the 2048-bit group used by default here.
- Thomas Wu, [The Secure Remote Password Protocol](https://www.scs.stanford.edu/nyu/05sp/sched/readings/srp.pdf).
