# SRP all-in-one research index

This is a research map for the independent SRPKit project. Wikipedia is used as a discovery index; protocol behavior should be taken from the RFCs and original research, and implementation behavior should be checked against source code and vectors. This page summarizes and links to sources rather than copying wiki text.

## 1. What SRP is

Secure Remote Password (SRP) is an augmented password-authenticated key exchange (aPAKE) based on finite-field Diffie–Hellman. The client proves knowledge of a password and derives a shared key without sending the password in the protocol. The server stores a salt and verifier `v = g^x mod N`, rather than the raw password. A verifier is not the plaintext password, but weak passwords still require care: a verifier theft or protocol/implementation leakage can enable password guessing.

SRPKit currently implements a client-side SRP-6a/SHA-256 profile plus local salt/verifier generation for registration. It does not implement server authentication, server-side verifier storage, transport framing, or a complete secure channel. A real peer must match the exact group, hash, padding, password-byte handling, and proof calculations.

## 2. Version map and interoperability

| Name | What to know | Main reference |
|---|---|---|
| SRP-1 / SRP-2 | Early revisions; mostly historical context. | Stanford design archive |
| SRP-3 | Described by RFC 2945 as SRP-SHA1, with its own `u`, key derivation, and proof rules. | RFC 2945 |
| SRP-6 | Refinement introducing the multiplier `k` and changing protocol behavior. | Wu, *SRP-6: Improvements and Refinements* |
| SRP-6a | Common later revision; `k` is derived from group parameters and the scrambling parameter `u` is derived from both public ephemerals. | Stanford SRP-6 paper/design notes; RFC 5054 describes SRP in TLS and calls its profile SRP-6 |
| SRP-5 / EC-SRP | Different elliptic-curve variant described in IEEE-related material; not implemented by this package. | IEEE P1363.2 references |

The word “SRP” alone does not identify an interoperable protocol. RFC 2945 is not the same byte-level profile as SRP-6a/SHA-256. RFC 5054 is a TLS profile, not a generic wire format for any application. SRPKit documents its own exact hash and byte encoding in [Protocol.md](Protocol.md).

## 3. SRP-6a model and equations

Notation: `N` is a vetted modulus, `g` a generator, `H` the selected hash, `I` identity, `P` password, `s` salt, `a`/`b` fresh private ephemerals, `A`/`B` public ephemerals, and `v` the server verifier.

Registration on the server side:

```text
x = H(s || H(I || ":" || P))
v = g^x mod N
```

Authentication exchange:

```text
k = H(PAD(N) || PAD(g))
A = g^a mod N
B = (k*v + g^b) mod N
u = H(PAD(A) || PAD(B))

Client S = (B - k*g^x)^(a + u*x) mod N
Server S = (A * v^u)^b mod N
K = H(PAD(S))
```

Mutual key confirmation in this package's profile:

```text
M1 = H((H(PAD(N)) XOR H(PAD(g))) || H(I) || s || PAD(A) || PAD(B) || K)
M2 = H(PAD(A) || M1 || K)
```

These formulas are not enough to define a wire protocol: each peer must agree on the hash function, fixed/minimal integer representation, identity/password byte encoding, salt representation, and message framing. Do not use the Wikipedia example program as production code; its own comment warns it omits checks.

## 4. Security and implementation checklist

- Fresh, unpredictable `a` and `b` for every exchange; never reuse ephemerals.
- Reject `A mod N == 0`, `B mod N == 0`, and `u == 0`; reject malformed, oversized, or non-canonical public integers according to the selected encoding.
- Accept only trusted, vetted groups. Merely checking that `N` is large does not establish that it is prime, safe-prime, or free of a trapdoor.
- The client must verify `M2`; the server should verify `M1` before returning its proof or any application data encrypted under the derived key.
- Protect server login attempts with rate limiting and abuse monitoring; SRP does not prevent online guessing.
- Treat salts, identity normalization, password encoding, and KDF choices as protocol parameters. Any change can break interoperation.
- Make modular exponentiation and secret-dependent branches resistant to timing/cache observation. Big integer libraries often do not promise constant-time behavior.
- Avoid logging `P`, `x`, `a`, `S`, `K`, `M1`, or `M2`; limit their in-memory lifetime where the language/runtime permits.
- SRP is an older PAKE design. RFC 8125 recommends clear security models/proofs and implementation guidance, including constant-time behavior. The CFRG PAKE selection is relevant background when choosing a new protocol rather than implementing SRP for compatibility.

Research does not support a blanket claim that SRP implementations are safe merely because the password is not sent. PARASITE showed practical password recovery against a non-constant-time OpenSSL SRP implementation through cache/timing leakage. Formal analyses study specific versions and models; they do not automatically validate this code or every deployment.

## 5. Protocol/application boundary

SRP provides an authentication/key-agreement exchange. The application protocol still has to define:

- how accounts and salts are registered and updated;
- how `I`, `s`, `A`, `B`, and proofs are serialized and framed;
- how the server chooses the group and prevents downgrade to weak parameters;
- whether and how the derived key feeds a KDF/AEAD channel;
- retries, timeouts, account enumeration policy, lockout, rate limits, and session binding;
- how a failed proof aborts without revealing a proof or protected response.

SRP does not provide transport encryption by itself. If deployed over a network, use a reviewed transport/channel design and bind authentication to the intended server/application context.

## 6. Source trail from Wikipedia

Wikipedia's [Secure Remote Password protocol article](https://en.wikipedia.org/wiki/Secure_Remote_Password_protocol) and its [revision history/references](https://en.wikipedia.org/wiki/Secure_Remote_Password_protocol#References) were used to collect this trail (reviewed 2026-12-11). Wikipedia is secondary and can contain stale, incomplete, or disputed statements. Follow the primary sources below for protocol decisions.

### Test-vector sources and encoding findings

- The [RFC 5054 vector file](https://github.com/secure-remote-password/test-vectors/blob/master/rfc5054.json) records input parameters and intermediate calculations for its supported hash profiles.
- The companion [srptools vector file](https://github.com/secure-remote-password/test-vectors/blob/master/srptools.json) contains additional generated vectors. Its maintainer notes `K`, `M1`, and `M2` are optional because RFC 5054 does not specify standalone proof values; the vector project uses `K = H(S)`, `M1 = H(H(N) XOR H(g), H(I), s, A, B, K)`, and `M2 = H(A, M1, K)` when present.
- The independent [.NET implementation's compatibility notes](https://github.com/secure-remote-password/srp.net) report a padding mismatch with another implementation in that project family. This confirms that comparing equations alone is insufficient; byte encodings must also match.

These are community-maintained vectors, not an IETF conformance suite. Do not claim RFC 5054 compatibility for this package's SHA-256 plus standalone `M1`/`M2` profile merely because it uses an RFC 5054 group.

### Original protocol and revisions

- Thomas Wu, [The Secure Remote Password Protocol (1998)](https://www.scs.stanford.edu/nyu/05sp/sched/readings/srp.pdf) — original research paper.
- Stanford, [SRP project](https://srp.stanford.edu/) and [design notes](https://srp.stanford.edu/design.html) — project archive and design material.
- Thomas Wu, [SRP-6: Improvements and Refinements](https://srp.stanford.edu/srp6.ps) — technical report linked by the wiki; PostScript format.
- Stanford, [SRP-2 design notes](https://srp.stanford.edu/design2.html) — historical revision material.
- IETF, [RFC 2945](https://www.rfc-editor.org/rfc/rfc2945) — SRP-SHA1 / SRP-3.
- IETF, [RFC 2944](https://www.rfc-editor.org/rfc/rfc2944) — using RFC 2945 SRP-SHA1 in Telnet.
- IETF, [RFC 5054](https://www.rfc-editor.org/rfc/rfc5054) — SRP in TLS, named SRP-6 there; includes group parameters, encoding, and checks.
- RFC Editor, [RFC 5054 errata](https://www.rfc-editor.org/errata_search.php?rfc=5054) — check errata alongside any standards implementation.
- [SRP-6a vector repository](https://github.com/secure-remote-password/test-vectors) — community vectors with intermediate values and profile metadata.
- IEEE, [IEEE 1363.2-2008](https://standards.ieee.org/ieee/1363.2/4351/) — password-based public-key cryptographic techniques; includes SRP variants. The full standard may require access.
- ISO, [ISO/IEC 11770-4](https://www.iso.org/standard/73848.html) — key establishment mechanisms; verify edition and access rights before relying on a specific profile.

### PAKE context and analysis

- IRTF CFRG, [RFC 8125: Requirements for PAKE Schemes](https://www.rfc-editor.org/rfc/rfc8125) — security goals and implementation requirements.
- Sherman et al., [Formal Methods Analysis of SRP](https://arxiv.org/abs/2003.07421) — formal analysis of SRP-3 under a specified model.
- De Almeida Braga, Fouque, Sabt, [PARASITE](https://doi.org/10.1145/3460120.3484563) — side-channel password recovery against real implementations.
- [Provable Security Analysis of SRP-6a](https://eprint.iacr.org/2023/1457) — a formal result under explicitly stated model and assumptions.
- IRTF CFRG, [PAKE selection results](https://datatracker.ietf.org/meeting/interim-2020-cfrg-01/materials/slides-interim-2020-cfrg-01-sessa-results-of-the-pake-selection-process-00) — context for newer PAKE choices.
- Matthew Green, [Should you use SRP?](https://blog.cryptographyengineering.com/should-you-use-srp/) — expert commentary, secondary rather than normative.

### Independent implementation references

These are useful for source comparison and interoperability research, not as automatic security endorsements. Check the selected branch/version, license, hash, groups, byte encoding, and test vectors before comparing results.

- [OpenSSL SRP API/source](https://github.com/openssl/openssl/tree/master/crypto/srp) — C implementation; historical OpenSSL interface and TLS integration.
- [Botan SRP-6a source/API](https://github.com/randombit/botan) — C++ cryptography library.
- [Bouncy Castle](https://github.com/bcgit/bc-csharp) — C# cryptography library; also has Java implementation in its sibling repository.
- [Nimbus SRP](https://connect2id.com/products/nimbus-srp) — verifier generation and client/server sessions in Java.
- [cSRP](https://github.com/cocagne/csrp) and [PySRP](https://github.com/cocagne/pysrp) — C and Python SRP implementations.
- [Mozilla node-srp](https://github.com/mozilla/node-srp) — JavaScript client/server implementation.
- [srp-client](https://github.com/symeapp/srp-client) — JavaScript implementation documenting RFC 5054 compatibility.
- [srp.net](https://github.com/secure-remote-password/srp.net) — .NET client/server implementation with profile customization and padding interoperability notes.
- [Thinbus SRP](https://github.com/simbo1905/thinbus-srp-npm) — JavaScript client/server implementation documenting RFC test-vector checks and configurable hashing.
- [go-srp](https://github.com/opencoff/go-srp) — Go implementation.
- [tssrp6a](https://github.com/midonet/tssrp6a) — TypeScript implementation.
- [srp.net](https://github.com/secure-remote-password/srp.net) — .NET implementation.
- [ALOSRPAuth](https://github.com/AddAloner/ALOSRPAuth) — Objective-C implementation; compare its profile before using as a vector source.
- The Wikipedia implementations list also links Python `srptools`, PHP/JavaScript demos, Java/C# ports, Ruby, Perl, and other libraries. Treat old demo code as educational; do not treat popularity or a wiki listing as a security review.

## 7. SRPKit profile snapshot

SRPKit has Swift client and server sessions plus verifier-generation helpers. It offers a fixed-width SHA-256 profile and a minimal-integer SHA-512/3072 profile. It does not include full RFC wire profiles, checked-in test vectors, or constant-time modular arithmetic. Changes to these choices require matching peers and independent interoperability vectors.

## 8. RPPairing target profile research

The intended iOS 17+ Remote Pairing flow is a distinct application of SRP that precedes Remote Service Discovery: pair-setup creates peer credentials, then pair-verify/tunnel provides access to RSD. The iOS 27 device-initiated Wi-Fi discovery flow is not itself SRP. Public implementations describe PairSetup as SRP-3072/SHA-512 with username `Pair-Setup`, a six-digit PIN password, then Ed25519 identity proof and later tunnel setup.

SRPKit's `SRPProfile.sha512SRP3072` covers the arithmetic/evidence portion only. Its group is RFC 5054 Appendix A's 3072-bit group (`g = 5`). Source inspection of `idevice-srp` 0.6.0 shows minimal A/B inputs for `u = H(A || B)`, `K = H(S)` where S is minimally encoded, and `M2 = H(A || M1 || K)` with minimal A. Its M1 implementation computes `H((H(g) XOR H(N)) || H(I) || s || PAD(A) || PAD(B) || K)`: N and g are minimally encoded for their hashes, while A and B are padded to the modulus width. This is behavior of that crate version, not an Apple-published specification. Differential known-answer vectors against the pinned crate should be added before claiming interoperability. The SHA-256 profile remains unchanged.

`SRPExchangeTests.testSHA5123072ReferenceVector` records the SHA-512/3072 `alice` / `password123` vector from the community [srptools vector file](https://github.com/secure-remote-password/test-vectors/blob/master/srptools.json), including `x`, `v`, `k`, `A`, `B`, `u`, `S`, `K`, `M1`, and `M2`. This vector checks the documented SRP-6a calculations independently; it is not itself evidence of iOS Pair Setup interoperability. That still requires differential output from the pinned `idevice-srp` version and a physical Pair Setup exchange.

Sources: the [RPPairing protocol description](https://jkcoxson.com/blog/rppairing-spec) and [idevice](https://github.com/jkcoxson/idevice), which depends on the [`srp` crate](https://docs.rs/crate/srp/0.6.0/source/src/utils.rs) for SRP; the iOS 27 client role is also demonstrated in [siboot's fake iPhone](https://github.com/FrizzleM/siboot/blob/main/minis/src/fake_iphone.rs). RFC 5054 Appendix A specifies the 3072-bit group and generator 5, but its own TLS profile is SHA-1; the RPPairing use combines the RFC group with SHA-512 and separate evidence semantics.

### Audit note (2026-12-11)

An earlier note incorrectly said the RFC 5054 2048-bit group uses `g = 19`; Appendix A specifies `g = 2`. The default is kept at 2. The 3072-bit group specifies `g = 5`. Group generator values affect verifier, multiplier, and proofs, so retain the RFC appendix values exactly. The package's SHA-256 profile still is not RFC 5054 compatible: section 2.6 uses SHA-1 and relies on TLS Finished messages rather than exposing standalone `M1`/`M2`.

