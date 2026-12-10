#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

#if canImport(ObjectiveC)
@objc(VNCAuthenticationType)
#endif
public enum VNCAuthenticationType: Int {
	case vnc
	case appleRemoteDesktop
	case ultraVNCMSLogonII
	/// RSA-AES (RA2) where the server asks for a password only.
	case rsaAESPassword
	/// RSA-AES (RA2) where the server asks for a username and password (a system login).
	case rsaAESUsernamePassword
}

public extension VNCAuthenticationType {
	var requiresUsername: Bool {
		switch self {
			case .vnc:
				false
			case .appleRemoteDesktop:
				true
			case .ultraVNCMSLogonII:
				true
			case .rsaAESPassword:
				false
			case .rsaAESUsernamePassword:
				true
		}
	}

	var requiresPassword: Bool {
		switch self {
			case .vnc:
				true
			case .appleRemoteDesktop:
				true
			case .ultraVNCMSLogonII:
				true
			case .rsaAESPassword:
				true
			case .rsaAESUsernamePassword:
				true
		}
	}
}

#if canImport(ObjectiveC)
@objc(VNCAuthenticationTypeUtils)
// swiftlint:disable:next type_name
public final class _ObjC_VNCAuthenticationTypeUtils: NSObject {
    @objc
	public static func authenticationTypeRequiresUsername(_ authenticationType: VNCAuthenticationType) -> Bool {
		authenticationType.requiresUsername
	}

    @objc
	public static func authenticationTypeRequiresPassword(_ authenticationType: VNCAuthenticationType) -> Bool {
		authenticationType.requiresPassword
	}
}
#endif
