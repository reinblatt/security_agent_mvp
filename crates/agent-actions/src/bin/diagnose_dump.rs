//! Lab/debug helper: print the `diagnose_host` evidence bundle as JSON.
//! Not part of the shipped agent surface; used for VM acceptance checks.
fn main() {
    let symptom = std::env::args().nth(1);
    let bundle = agent_actions::diagnose::collect(symptom.as_deref());
    println!("{}", serde_json::to_string_pretty(&bundle).unwrap());
}
