//! Lab/debug helper: print the audit-identity public keys (hex) for an
//! identity.json, used to build ingest bootstrap-agent records.
fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: identity_pubkeys <identity.json>");
    let id = agent::load_identity_key(std::path::Path::new(&path)).expect("load identity");
    let pk = id.public_key();
    println!("{}", hex::encode(pk.ed25519.to_bytes()));
    println!("{}", hex::encode(pk.ml_dsa.to_bytes()));
}
