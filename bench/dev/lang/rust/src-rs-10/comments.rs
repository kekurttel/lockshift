pub fn disabled_algos() -> Vec<&'static str> {
    vec!["RC4", "DES", "MD5", "SHA1", "TLSv1.0"]
}

// Previously used RsaPrivateKey::new(&mut OsRng, 1024)
pub fn version() -> &'static str { "2.0" }
