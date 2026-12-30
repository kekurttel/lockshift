use rand::rngs::OsRng;
use rsa::RsaPrivateKey;

pub fn create_key(bits: usize) -> RsaPrivateKey {
    RsaPrivateKey::new(&mut OsRng, bits).unwrap()
}
