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
    eprintln!("  keyctl approver-add --set <approvers.signed.json> --key <approver-set.json> --attestation <attestation.cbor|json> --approver-id <id> --actions <csv> --envs <csv> --role <role> --out <signed.json>");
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
        "approver-add" => {
            let (
                Some(set),
                Some(key),
                Some(att),
                Some(id),
                Some(actions),
                Some(envs),
                Some(role),
                Some(out),
            ) = (
                arg_value(&args, "--set"),
                arg_value(&args, "--key"),
                arg_value(&args, "--attestation"),
                arg_value(&args, "--approver-id"),
                arg_value(&args, "--actions"),
                arg_value(&args, "--envs"),
                arg_value(&args, "--role"),
                arg_value(&args, "--out"),
            )
            else {
                return usage();
            };
            let parse_csv = |s: &str| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect::<Vec<_>>()
            };
            let actions: Vec<proto::Action> = parse_csv(&actions)
                .iter()
                .map(|a| {
                    proto::Action::from_name(a).unwrap_or_else(|| {
                        eprintln!("unknown action: {a}");
                        std::process::exit(2);
                    })
                })
                .collect();
            match keyctl::approver_add(
                Path::new(&set),
                Path::new(&key),
                Path::new(&att),
                &id,
                actions,
                parse_csv(&envs),
                &role,
                Path::new(&out),
            ) {
                Ok(approver) => {
                    println!("registered approver {}", approver.approver_id);
                    println!("{}", serde_json::to_string_pretty(&approver).unwrap());
                    println!("wrote {out}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("approver-add failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => usage(),
    }
}
