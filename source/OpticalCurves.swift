import Foundation
import CryptoKit

// Keep private keys as CryptoKit owners. Only their public representations
// cross the C boundary; nothing here writes to keychain or logs key material.
private final class OpticalCurveOwner: NSObject {
    let identity = Curve25519.KeyAgreement.PrivateKey()
    let signingD = Curve25519.Signing.PrivateKey()
    let agreementD = Curve25519.KeyAgreement.PrivateKey()
    let signingC = Curve25519.Signing.PrivateKey()
    let agreementC = Curve25519.KeyAgreement.PrivateKey()
}

@_cdecl("PBOpticalCreateCurveBundle")
public func createOpticalCurveBundle() -> UnsafeMutableRawPointer {
    let owner = OpticalCurveOwner()
    let bundle: NSDictionary = [
        "owner": owner,
        "identity": owner.identity.publicKey.rawRepresentation as NSData,
        "signingD": owner.signingD.publicKey.rawRepresentation as NSData,
        "agreementD": owner.agreementD.publicKey.rawRepresentation as NSData,
        "signingC": owner.signingC.publicKey.rawRepresentation as NSData,
        "agreementC": owner.agreementC.publicKey.rawRepresentation as NSData
    ]
    return Unmanaged.passRetained(bundle).toOpaque()
}

#if PB_OPTICAL_SWIFT_TESTS
// RFC 8032 section 7.1, first Ed25519 vector. Host tests only.
@_cdecl("PBOpticalCurveKnownAnswerTest")
public func opticalCurveKnownAnswerTest() -> Bool {
    func bytes(_ text: String) -> Data {
        let chars = Array(text)
        return Data(stride(from: 0, to: chars.count, by: 2).map {
            UInt8(String(chars[$0...$0+1]), radix: 16)!
        })
    }
    do {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: bytes(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
        let expected = bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        let signature = try key.signature(for: Data())
        let expectedSignature = bytes(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        let x = Curve25519.KeyAgreement.PrivateKey()
        let y = Curve25519.KeyAgreement.PrivateKey()
        let xy = try x.sharedSecretFromKeyAgreement(with: y.publicKey)
        let yx = try y.sharedSecretFromKeyAgreement(with: x.publicKey)
        return key.publicKey.rawRepresentation == expected &&
            key.publicKey.isValidSignature(expectedSignature, for: Data()) &&
            key.publicKey.isValidSignature(signature, for: Data()) &&
            x.publicKey.rawRepresentation.count == 32 && xy == yx
    } catch { return false }
}
#endif
