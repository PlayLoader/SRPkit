import Foundation
import XCTest
@testable import SRPKit

final class SRPExchangeTests: XCTestCase {
    func testSHA512KnownDigestAndRPPairingGroup() {
        let digest = SRPClient.hash(Data(), using: .sha512)
            .map { String(format: "%02x", $0) }
            .joined()
        XCTAssertEqual(
            digest,
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        )
        XCTAssertEqual(SRPProfile.sha512SRP3072.defaultGroup.modulus.count, 384)
        XCTAssertEqual(SRPProfile.sha512SRP3072.defaultGroup.generator, Data([5]))
    }

    func testClientAndServerAgreeForBothProfiles() throws {
        for profile in [SRPProfile.sha256FixedWidth, .sha512SRP3072] {
            let identity = "Pair-Setup"
            let password = Data("123456".utf8)
            let salt = Data((0..<16).map { UInt8($0) })
            let verifier = try SRPRegistration.makeVerifier(
                identity: identity,
                password: password,
                salt: salt,
                profile: profile
            )
            var client = try SRPClient(identity: identity, password: password, profile: profile)
            var server = try SRPServer(
                identity: identity,
                salt: salt,
                verifier: verifier,
                profile: profile
            )

            XCTAssertNil(client.sessionKey)
            XCTAssertNil(server.sessionKey)
            let clientProof = try client.processChallenge(salt: salt, serverPublicValue: server.publicB)
            let serverProof = try server.verifyClientProof(
                clientPublicValue: client.publicA,
                proof: clientProof
            )

            XCTAssertEqual(clientProof.count, profile == .sha512SRP3072 ? 64 : 32)
            XCTAssertEqual(try client.verifyServerProof(serverProof), true)
            XCTAssertEqual(client.sessionKey, server.sessionKey)
        }
    }

    func testWrongPasswordDoesNotAuthenticateServer() throws {
        let identity = "Pair-Setup"
        let salt = Data((0..<16).map { UInt8($0) })
        let verifier = try SRPRegistration.makeVerifier(
            identity: identity,
            password: Data("123456".utf8),
            salt: salt,
            profile: .sha512SRP3072
        )
        var client = try SRPClient(
            identity: identity,
            password: Data("654321".utf8),
            profile: .sha512SRP3072
        )
        var server = try SRPServer(
            identity: identity,
            salt: salt,
            verifier: verifier,
            profile: .sha512SRP3072
        )
        let clientProof = try client.processChallenge(salt: salt, serverPublicValue: server.publicB)

        XCTAssertThrowsError(try server.verifyClientProof(
            clientPublicValue: client.publicA,
            proof: clientProof
        ))
        XCTAssertNil(server.sessionKey)
        XCTAssertNil(client.sessionKey)
    }
}
