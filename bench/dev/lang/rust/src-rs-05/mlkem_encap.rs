use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;

pub fn gen_kem() -> (Vec<u8>, Vec<u8>) {
    let (dk, ek) = MlKem768::generate(&mut OsRng);
    (dk.as_bytes().to_vec(), ek.as_bytes().to_vec())
}
