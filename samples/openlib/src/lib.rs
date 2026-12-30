// DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
//! Minimal public file-encryption API using X25519 + Ed25519.
//! Because this is a library crate, Lockshift must leave `use` as `unknown`
//! ("your users decide") rather than guessing deployment context.

use ed25519_dalek::{Signature, Signer, SigningKey};
use rand_core::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey};

pub const ENVELOPE_VERSION_V1: u8 = 0x01;

/// Generate a fresh X25519 ephemeral keypair and compute a shared secret.
/// Public library API: caller decides whether this is file encryption, messaging, or session setup.
pub fn derive_shared(peer_public_bytes: [u8; 32]) -> ([u8; 32], [u8; 32]) {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let my_public = PublicKey::from(&secret);
    let peer = PublicKey::from(peer_public_bytes);
    let shared = secret.diffie_hellman(&peer);
    (*my_public.as_bytes(), *shared.as_bytes())
}

/// Sign an envelope header with Ed25519.
pub fn sign_header(payload: &[u8]) -> (Vec<u8>, [u8; 64]) {
    let signing_key = SigningKey::generate(&mut OsRng);
    let sig: Signature = signing_key.sign(payload);
    let mut framed = Vec::with_capacity(1 + payload.len());
    framed.push(ENVELOPE_VERSION_V1);
    framed.extend_from_slice(payload);
    (framed, sig.to_bytes())
}
