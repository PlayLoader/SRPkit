import BigInt
import CommonCrypto
import Foundation
import Security

public struct SRPClient {
    private let n: BigUInt
    private let g: BigUInt
    private let identity: Data
    private let password: Data
    private let privateA: BigUInt
    private let publicAValue: BigUInt
    private let width: Int
    private let multiplier: BigUInt
    private let profile: SRPProfile
    private var proofM1: Data?
    private var key: Data?
    private var serverAuthenticated = false
    private var challengeConsumed = false
    private var serverProofChecked = false

    public let publicA: Data

    public init(
        identity: String,
        password: Data,
        group: SRPGroup? = nil,
        profile: SRPProfile = .sha256FixedWidth
    ) throws {
        guard !identity.isEmpty else { throw SRPError.invalidIdentity }
        let group = group ?? profile.defaultGroup
        let n = BigUInt(group.modulus)
        let g = BigUInt(group.generator)
        guard !n.isZero, g > 1, g < n - 1 else { throw SRPError.invalidGroup }

        var secret = BigUInt.zero
        var status: Int32 = errSecSuccess
        for _ in 0..<4 where secret.isZero {
            var bytes = [UInt8](repeating: 0, count: 32)
            status = bytes.withUnsafeMutableBufferPointer { buffer in
                SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
            }
            guard status == errSecSuccess else { throw SRPError.randomGenerationFailed(status) }
            secret = BigUInt(Data(bytes))
        }
        guard !secret.isZero else { throw SRPError.randomGenerationFailed(status) }

        let width = group.modulus.count
        let A = g.power(secret, modulus: n)
        guard !A.isZero else { throw SRPError.invalidClientPublicValue }

        self.n = n
        self.g = g
        self.identity = Data(identity.utf8)
        self.password = password
        self.privateA = secret
        self.publicAValue = A
        self.width = width
        self.profile = profile
        self.publicA = Self.encode(A, profile: profile, width: width)
        self.multiplier = Self.multiplier(n: n, g: g, profile: profile, width: width)
    }

    public mutating func processChallenge(salt: Data, serverPublicValue: Data) throws -> Data {
        guard !challengeConsumed else { throw SRPError.challengeAlreadyProcessed }
        challengeConsumed = true
        guard !salt.isEmpty, salt.count <= 1_024 else { throw SRPError.invalidSalt }
        guard !serverPublicValue.isEmpty, serverPublicValue.count <= width else {
            throw SRPError.invalidServerPublicValue
        }

        let B = BigUInt(serverPublicValue)
        guard !B.isZero, B < n else { throw SRPError.invalidServerPublicValue }
        let aBytes = Self.encode(publicAValue, profile: profile, width: width)
        let bBytes = Self.encode(B, profile: profile, width: width)
        let u = Self.scramblingParameter(aBytes: aBytes, bBytes: bBytes, profile: profile)
        guard !u.isZero else { throw SRPError.invalidServerPublicValue }

        let x = Self.derivePrivateKey(identity: identity, password: password, salt: salt, using: profile.digest)
        let gx = g.power(x, modulus: n)
        let kgx = (multiplier * gx) % n
        let base = (B + n - kgx) % n
        guard !base.isZero else { throw SRPError.invalidServerPublicValue }

        let sharedSecret = base.power(privateA + (u * x), modulus: n)
        let sessionKey = Self.deriveSessionKey(sharedSecret, profile: profile, width: width)
        let M1 = Self.clientProof(
            n: n, g: g, identity: identity, salt: salt,
            aBytes: aBytes, bBytes: bBytes, sessionKey: sessionKey,
            profile: profile, width: width
        )

        proofM1 = M1
        key = sessionKey
        return M1
    }

    public mutating func verifyServerProof(_ proof: Data) throws -> Bool {
        guard !serverProofChecked else { throw SRPError.serverProofAlreadyChecked }
        guard let proofM1, let key else { throw SRPError.challengeNotProcessed }
        serverProofChecked = true
        let aBytes = Self.encode(publicAValue, profile: profile, width: width)
        let expected = Self.serverProof(aBytes: aBytes, clientProof: proofM1, sessionKey: key, profile: profile)
        guard proof.count == expected.count else { throw SRPError.invalidServerProof }
        serverAuthenticated = Self.constantTimeEqual(expected, proof)
        return serverAuthenticated
    }

    public var sessionKey: Data? { serverAuthenticated ? key : nil }

    static func derivePrivateKey(
        identity: Data,
        password: Data,
        salt: Data,
        using digest: SRPDigest = .sha256
    ) -> BigUInt {
        let identityPassword = concatenate(identity, Data([0x3a]), password)
        return BigUInt(hash(concatenate(salt, hash(identityPassword, using: digest)), using: digest))
    }

    static func pad(_ value: BigUInt, to width: Int) -> Data {
        let encoded = value.serialize()
        guard encoded.count < width else { return encoded }
        return Data(repeating: 0, count: width - encoded.count) + encoded
    }

    static func encode(_ value: BigUInt, profile: SRPProfile, width: Int) -> Data {
        profile.fixedWidthIntegers ? pad(value, to: width) : value.serialize()
    }

    static func multiplier(n: BigUInt, g: BigUInt, profile: SRPProfile, width: Int) -> BigUInt {
        BigUInt(hash(concatenate(n.serialize(), pad(g, to: width)), using: profile.digest))
    }

    static func scramblingParameter(aBytes: Data, bBytes: Data, profile: SRPProfile) -> BigUInt {
        BigUInt(hash(concatenate(aBytes, bBytes), using: profile.digest))
    }

    static func deriveSessionKey(_ sharedSecret: BigUInt, profile: SRPProfile, width: Int) -> Data {
        let encoded = encode(sharedSecret, profile: profile, width: width)
        return hash(encoded, using: profile.digest)
    }

    static func clientProof(
        n: BigUInt,
        g: BigUInt,
        identity: Data,
        salt: Data,
        aBytes: Data,
        bBytes: Data,
        sessionKey: Data,
        profile: SRPProfile,
        width: Int
    ) -> Data {
        let hashN = hash(
            profile.ideviceSRPEvidence ? n.serialize() : pad(n, to: width),
            using: profile.digest
        )
        let hashG = hash(
            profile.ideviceSRPEvidence ? g.serialize() : pad(g, to: width),
            using: profile.digest
        )
        let xorHash = Data(zip(hashN, hashG).map { $0.0 ^ $0.1 })
        return hash(concatenate(
            xorHash, hash(identity, using: profile.digest), salt,
            pad(BigUInt(aBytes), to: width), pad(BigUInt(bBytes), to: width), sessionKey
        ), using: profile.digest)
    }

    static func serverProof(aBytes: Data, clientProof: Data, sessionKey: Data, profile: SRPProfile) -> Data {
        hash(concatenate(aBytes, clientProof, sessionKey), using: profile.digest)
    }

    static func concatenate(_ values: Data...) -> Data {
        values.reduce(into: Data()) { $0.append($1) }
    }

    static func sha256(_ data: Data) -> Data {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        digest.withUnsafeMutableBufferPointer { output in
            data.withUnsafeBytes { input in
                _ = CC_SHA256(input.baseAddress, CC_LONG(data.count), output.baseAddress)
            }
        }
        return Data(digest)
    }

    static func hash(_ data: Data, using digest: SRPDigest) -> Data {
        switch digest {
        case .sha256:
            return sha256(data)
        case .sha512:
            var output = [UInt8](repeating: 0, count: Int(CC_SHA512_DIGEST_LENGTH))
            output.withUnsafeMutableBufferPointer { destination in
                data.withUnsafeBytes { input in
                    _ = CC_SHA512(input.baseAddress, CC_LONG(data.count), destination.baseAddress)
                }
            }
            return Data(output)
        }
    }

    static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        var difference: UInt8 = 0
        for (left, right) in zip(lhs, rhs) { difference |= left ^ right }
        return difference == 0
    }
}
