use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand::rngs::OsRng;

pub fn sign_contract(doc: &[u8]) -> Signature {
    let sk = SigningKey::random(&mut OsRng);
    sk.sign(doc)
}
