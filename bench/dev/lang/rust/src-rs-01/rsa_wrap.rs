use rand::rngs::OsRng;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

pub fn generate_backup_key() -> RsaPrivateKey {
    let mut rng = OsRng;
    RsaPrivateKey::new(&mut rng, 3072).expect("keygen")
}

pub fn wrap_dek(pub_key: &RsaPublicKey, dek: &[u8]) -> Vec<u8> {
    let mut rng = OsRng;
    pub_key.encrypt(&mut rng, Oaep::new::<Sha256>(), dek).expect("encrypt")
}
