pub struct RSA {
    pub destination: String,
}

pub fn describe(r: &RSA) -> &str {
    &r.destination
}
