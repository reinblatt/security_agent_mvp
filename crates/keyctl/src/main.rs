//! keyctl CLI.

use crypto::{FileKeyStore, KeyStore};
use std::path::Path;
use std::process::ExitCode;

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn usage() -> ExitCode {
    eprintln!("usage:");
    eprintln!("  keyctl lab-init      --out <dir>");
    eprintln!("  keyctl keygen        --out <seed.json>");
    eprintln!("  keyctl pubkey        --key <seed.json>");
    eprintln!("  keyctl sign-metadata --key <seed.json> --role <role> --in <payload.json> --out <signed.json>");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1).cloned() else {
        return usage();
    };
    match cmd.as_str() {
        "lab-init" => {
            let Some(out) = arg_value(&args, "--out") else {
                return usage();
            };
            match keyctl::lab_init(Path::new(&out)) {
                Ok(layout) => {
                    println!("lab initialized in {out}");
                    println!("  root:      {}", layout.root.display());
                    println!("  policy:    {}", layout.policy.display());
                    println!("  approvers: {}", layout.approvers.display());
                    println!("  keys:      {}", layout.keys_dir.display());
                    println!("  approver seed: {}", layout.approver_seed.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lab-init failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "keygen" => {
            let Some(out) = arg_value(&args, "--out") else {
                return usage();
            };
            match FileKeyStore::new(&out).load_or_create() {
                Ok(k) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&keyctl::public_json(&k.public_key()))
                            .unwrap()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("keygen failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "pubkey" => {
            let Some(key) = arg_value(&args, "--key") else {
                return usage();
            };
            match FileKeyStore::new(&key).load_or_create() {
                Ok(k) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&keyctl::public_json(&k.public_key()))
                            .unwrap()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("pubkey failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "sign-metadata" => {
            let (Some(key), Some(role), Some(input), Some(out)) = (
                arg_value(&args, "--key"),
                arg_value(&args, "--role"),
                arg_value(&args, "--in"),
                arg_value(&args, "--out"),
            ) else {
                return usage();
            };
            match keyctl::sign_metadata(Path::new(&key), &role, Path::new(&input), Path::new(&out))
            {
                Ok(()) => {
                    println!("wrote {out}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("sign-metadata failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => usage(),
    }
}
