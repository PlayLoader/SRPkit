import Foundation

public enum SRPProfile: Sendable, Equatable {
    case sha256FixedWidth

    case sha512SRP3072

    var digest: SRPDigest { self == .sha512SRP3072 ? .sha512 : .sha256 }
    var fixedWidthIntegers: Bool { self == .sha256FixedWidth }
    var ideviceSRPEvidence: Bool { self == .sha512SRP3072 }

    public var defaultGroup: SRPGroup {
        switch self {
        case .sha256FixedWidth: return .rfc5054_2048
        case .sha512SRP3072: return .rfc5054_3072
        }
    }
}

enum SRPDigest: Sendable {
    case sha256
    case sha512
}
