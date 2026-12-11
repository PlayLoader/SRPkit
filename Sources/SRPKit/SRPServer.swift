import BigInt
import Foundation
import Security

public struct SRPServer {
    private let n: BigUInt
    private let g: BigUInt
    private let verifier: BigUInt
    private let identity: Data
    private let salt: Data
    private let privateB: BigUInt
    private let publicBValue: BigUInt
    private let width: Int
    private let profile: SRPProfile
    private var exchangeConsumed = false
    private var authenticated = false
    private var key: Data?

    public let publicB: Data

    public init(
        identity: String,
        salt: Data,
        verifier: Data,
        group: SRPGroup? = nil,
        profile: SRPProfile = .sha256FixedWidth
    ) throws {
        guard !identity.isEmpty else { throw SRPError.invalidIdentity }
        guard !salt.isEmpty, salt.count <= 1_024 else { throw SRPError.invalidSalt }
        let group = group ?? profile.defaultGroup
        let n = BigUInt(group.modulus)
        let g = BigUInt(group.generator)
        let v = BigUInt(verifier)
        guard !n.isZero, g > 1, g < n - 1 else { throw SRPError.invalidGroup }
        guard !v.isZero, v < n else { throw SRPError.invalidVerifier }

        let width = group.modulus.count
        let k = SRPClient.multiplier(n: n, g: g, profile: profile, width: width)
        var privateB = BigUInt.zero
        var publicB = BigUInt.zero
        var randomStatus: Int32 = errSecSuccess

        for _ in 0..<4 where publicB.isZero {
            var bytes = [UInt8](repeating: 0, count: 32)
            randomStatus = bytes.withUnsafeMutableBufferPointer { buffer in
                SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
            }
            guard randomStatus == errSecSuccess else {
                throw SRPError.randomGenerationFailed(randomStatus)
            }
            privateB = BigUInt(Data(bytes))
            guard !privateB.isZero else { continue }
            publicB = (k * v + g.power(privateB, modulus: n)) % n
        }
        guard !privateB.isZero, !publicB.isZero else {
            throw SRPError.invalidServerPublicValue
        }

        self.n = n
        self.g = g
        self.verifier = v
        self.identity = Data(identity.utf8)
        self.salt = salt
        self.privateB = privateB
        self.publicBValue = publicB
        self.width = width
        self.profile = profile
        self.publicB = SRPClient.encode(publicB, profile: profile, width: width)
    }

    public mutating func verifyClientProof(
        clientPublicValue: Data,
        proof: Data
    ) throws -> Data {
        guard !exchangeConsumed else { throw SRPError.exchangeAlreadyCompleted }
        exchangeConsumed = true
        guard !clientPublicValue.isEmpty, clientPublicValue.count <= width else {
            throw SRPError.invalidClientPublicValue
        }
        let A = BigUInt(clientPublicValue)
        guard !A.isZero, A < n else { throw SRPError.invalidClientPublicValue }

        let aBytes = SRPClient.encode(A, profile: profile, width: width)
        let bBytes = SRPClient.encode(publicBValue, profile: profile, width: width)
        let u = SRPClient.scramblingParameter(aBytes: aBytes, bBytes: bBytes, profile: profile)
        guard !u.isZero else { throw SRPError.invalidClientPublicValue }

        let verifierPower = verifier.power(u, modulus: n)
        let sharedBase = (A * verifierPower) % n
        guard !sharedBase.isZero else { throw SRPError.invalidClientPublicValue }
        let sharedSecret = sharedBase.power(privateB, modulus: n)
        let sessionKey = SRPClient.deriveSessionKey(sharedSecret, profile: profile, width: width)
        let expected = SRPClient.clientProof(
            n: n, g: g, identity: identity, salt: salt,
            aBytes: aBytes, bBytes: bBytes, sessionKey: sessionKey,
            profile: profile, width: width
        )
        guard proof.count == expected.count,
              SRPClient.constantTimeEqual(expected, proof) else {
            throw SRPError.invalidClientProof
        }

        let serverProof = SRPClient.serverProof(
            aBytes: aBytes,
            clientProof: proof,
            sessionKey: sessionKey,
            profile: profile
        )
        key = sessionKey
        authenticated = true
        return serverProof
    }

    public var sessionKey: Data? { authenticated ? key : nil }
}
