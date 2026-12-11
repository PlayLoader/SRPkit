import BigInt
import Foundation
import Security

public enum SRPRegistration {
    public static func generateSalt(count: Int = 16) throws -> Data {
        guard (16...1_024).contains(count) else { throw SRPError.invalidSalt }
        var bytes = [UInt8](repeating: 0, count: count)
        let status = bytes.withUnsafeMutableBufferPointer { buffer in
            SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else { throw SRPError.randomGenerationFailed(status) }
        return Data(bytes)
    }

    public static func makeVerifier(
        identity: String,
        password: Data,
        salt: Data,
        group: SRPGroup? = nil,
        profile: SRPProfile = .sha256FixedWidth
    ) throws -> Data {
        guard !identity.isEmpty else { throw SRPError.invalidIdentity }
        guard !salt.isEmpty, salt.count <= 1_024 else { throw SRPError.invalidSalt }

        let identityBytes = Data(identity.utf8)
        let x = SRPClient.derivePrivateKey(
            identity: identityBytes,
            password: password,
            salt: salt,
            using: profile.digest
        )
        let group = group ?? profile.defaultGroup
        let modulus = BigUInt(group.modulus)
        let generator = BigUInt(group.generator)
        let verifier = generator.power(x, modulus: modulus)
        return profile.fixedWidthIntegers
            ? SRPClient.pad(verifier, to: group.modulus.count)
            : verifier.serialize()
    }
}
