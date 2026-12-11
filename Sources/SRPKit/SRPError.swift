import Foundation

public enum SRPError: Error, Sendable, Equatable {
    case invalidGroup
    case randomGenerationFailed(Int32)
    case invalidIdentity
    case invalidSalt
    case invalidClientPublicValue
    case invalidServerPublicValue
    case invalidServerProof
    case serverProofAlreadyChecked
    case invalidClientProof
    case invalidVerifier
    case exchangeAlreadyCompleted
    case challengeAlreadyProcessed
    case challengeNotProcessed
}
