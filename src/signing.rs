use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::Signature;
use p256::ecdsa::SigningKey;
use p256::ecdsa::VerifyingKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::signature::Verifier;
use tonic::metadata::MetadataMap;
use tonic::metadata::MetadataValue;

pub const SESSION: &str = "x-roleparty-session";
pub const TIMESTAMP: &str = "x-roleparty-timestamp";
pub const NONCE: &str = "x-roleparty-nonce";
pub const SIGNATURE: &str = "x-roleparty-signature-bin";
pub const SERVER_TIME: &str = "x-roleparty-server-time";

const VERSION: &str = "roleparty-request-v1";
const NONCE_LENGTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestSignature {
    pub session: String,
    pub timestamp: i64,
    pub nonce: String,
    pub signature: Vec<u8>,
}

impl RequestSignature {
    pub fn sign(method: &str, session: &str, timestamp: i64, signing_key: &SigningKey) -> Self {
        let nonce = URL_SAFE_NO_PAD.encode(rand::random::<[u8; NONCE_LENGTH]>());
        let signature: Signature = signing_key.sign(&signed_message(method, session, timestamp, &nonce));

        Self { session: session.to_string(), timestamp, nonce, signature: signature.to_der().as_bytes().to_vec() }
    }

    pub fn verify(&self, method: &str, device_public_key: &[u8]) -> bool {
        let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(device_public_key) else { return false };
        let Ok(signature) = Signature::from_der(&self.signature) else { return false };
        let signature = signature.normalize_s();

        verifying_key.verify(&signed_message(method, &self.session, self.timestamp, &self.nonce), &signature).is_ok()
    }

    pub fn write(&self, metadata: &mut MetadataMap) {
        if let Ok(session) = self.session.parse() {
            metadata.insert(SESSION, session);
        }
        metadata.insert(TIMESTAMP, MetadataValue::from(self.timestamp));
        if let Ok(nonce) = self.nonce.parse() {
            metadata.insert(NONCE, nonce);
        }
        metadata.insert_bin(SIGNATURE, MetadataValue::from_bytes(&self.signature));
    }

    pub fn read(metadata: &MetadataMap) -> Option<Self> {
        let session = metadata.get(SESSION)?.to_str().ok()?.to_string();
        let timestamp = metadata.get(TIMESTAMP)?.to_str().ok()?.parse().ok()?;
        let nonce = metadata.get(NONCE)?.to_str().ok()?.to_string();
        let signature = metadata.get_bin(SIGNATURE)?.to_bytes().ok()?.to_vec();
        if URL_SAFE_NO_PAD.decode(&nonce).ok()?.len() != NONCE_LENGTH {
            return None;
        }

        Some(Self { session, timestamp, nonce, signature })
    }
}

pub fn signed_message(method: &str, session: &str, timestamp: i64, nonce: &str) -> Vec<u8> {
    format!("{VERSION}\n{method}\n{session}\n{timestamp}\n{nonce}").into_bytes()
}

#[cfg(test)]
mod tests {
    use p256::SecretKey;
    use p256::elliptic_curve::sec1::ToSec1Point;

    use super::*;

    const SIGN_OUT: &str = "/roleparty.security.v1.SecurityService/SignOut";

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from(SecretKey::from_slice(&[seed; 32]).unwrap())
    }

    fn public_key(seed: u8) -> Vec<u8> {
        SecretKey::from_slice(&[seed; 32]).unwrap().public_key().to_sec1_point(false).as_bytes().to_vec()
    }

    #[test]
    fn builds_the_signed_message() {
        let message = signed_message(SIGN_OUT, "session", 1_800_000_000_000, "nonce");

        assert_eq!(message, b"roleparty-request-v1\n/roleparty.security.v1.SecurityService/SignOut\nsession\n1800000000000\nnonce");
    }

    #[test]
    fn verifies_a_signed_request() {
        let signature = RequestSignature::sign(SIGN_OUT, "session", 1_800_000_000_000, &signing_key(1));

        assert!(signature.verify(SIGN_OUT, &public_key(1)));
    }

    #[test]
    fn rejects_another_key() {
        let signature = RequestSignature::sign(SIGN_OUT, "session", 1_800_000_000_000, &signing_key(1));

        assert!(!signature.verify(SIGN_OUT, &public_key(2)));
    }

    #[test]
    fn rejects_another_method() {
        let signature = RequestSignature::sign(SIGN_OUT, "session", 1_800_000_000_000, &signing_key(1));

        assert!(!signature.verify("/roleparty.security.v1.SecurityService/SignIn", &public_key(1)));
    }

    #[test]
    fn rejects_a_changed_field() {
        let signature = RequestSignature::sign(SIGN_OUT, "session", 1_800_000_000_000, &signing_key(1));

        for changed in [
            RequestSignature { session: "other".to_string(), ..signature.clone() },
            RequestSignature { timestamp: signature.timestamp + 1, ..signature.clone() },
            RequestSignature { nonce: URL_SAFE_NO_PAD.encode([0; NONCE_LENGTH]), ..signature.clone() },
            RequestSignature { signature: vec![1, 2, 3], ..signature.clone() },
        ] {
            assert!(!changed.verify(SIGN_OUT, &public_key(1)), "{changed:?}");
        }
    }

    #[test]
    fn draws_a_new_nonce_for_each_request() {
        let first = RequestSignature::sign(SIGN_OUT, "session", 1_800_000_000_000, &signing_key(1));
        let second = RequestSignature::sign(SIGN_OUT, "session", 1_800_000_000_000, &signing_key(1));

        assert_eq!(URL_SAFE_NO_PAD.decode(&first.nonce).unwrap().len(), NONCE_LENGTH);
        assert_ne!(first.nonce, second.nonce);
    }

    #[test]
    fn travels_in_the_metadata() {
        let signature = RequestSignature::sign(SIGN_OUT, "session", 1_800_000_000_000, &signing_key(1));
        let mut metadata = MetadataMap::new();

        signature.write(&mut metadata);

        assert_eq!(RequestSignature::read(&metadata), Some(signature));
    }

    #[test]
    fn reads_nothing_from_incomplete_metadata() {
        let signature = RequestSignature::sign(SIGN_OUT, "session", 1_800_000_000_000, &signing_key(1));
        for missing in [SESSION, TIMESTAMP, NONCE, SIGNATURE] {
            let mut metadata = MetadataMap::new();
            signature.write(&mut metadata);
            if missing == SIGNATURE {
                metadata.remove_bin(missing);
            } else {
                metadata.remove(missing);
            }

            assert_eq!(RequestSignature::read(&metadata), None, "{missing}");
        }
    }
}
