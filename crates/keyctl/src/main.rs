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
    eprintln!("  keyctl forge-approval --key <approver-seed.json> --set <approvers.signed.json> --approver-id <id> --job <jobbody.json> --out <approval.json>");
    eprintln!("  keyctl publish-target --key <module-signer.json> [--existing <targets.signed.json>] --artifact <file> --kind agent|module --name <n> --version <v> [--ring canary|staged|stable] [--repository-base <url>] [--expires-at <unix>] [--canary-permille <n>] [--staged-permille <n>] --out-dir <mirror-dir>");
    eprintln!("  keyctl publish-target --key <module-signer.json> --existing <targets.signed.json> --kind <k> --name <n> --version <v> --revoke --out-dir <mirror-dir>");
    eprintln!("  keyctl oidc-keygen --key <ec.pem> --kid <kid>   (prints public JWK)");
    eprintln!("  keyctl oidc-mint --key <ec.pem> --kid <kid> --iss <iss> --aud <aud> --user <u> --tenant <t> [--kind human|ai_agent|system] [--ttl-secs N]");
    eprintln!(
        "  keyctl checkpoint-verify --trust <root.json> --checkpoint <signed-checkpoint.json>"
    );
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
        "publish-target" => {
            let (Some(key), Some(kind_s), Some(name), Some(version), Some(out_dir)) = (
                arg_value(&args, "--key"),
                arg_value(&args, "--kind"),
                arg_value(&args, "--name"),
                arg_value(&args, "--version"),
                arg_value(&args, "--out-dir"),
            ) else {
                return usage();
            };
            let kind = match kind_s.as_str() {
                "agent" => trust::TargetKind::Agent,
                "module" => trust::TargetKind::Module,
                other => {
                    eprintln!("unknown kind: {other}");
                    return ExitCode::from(2);
                }
            };
            let ring = match arg_value(&args, "--ring").as_deref() {
                None | Some("stable") => trust::Ring::Stable,
                Some("canary") => trust::Ring::Canary,
                Some("staged") => trust::Ring::Staged,
                Some(other) => {
                    eprintln!("unknown ring: {other}");
                    return ExitCode::from(2);
                }
            };
            let revoke = args.iter().any(|a| a == "--revoke");
            let artifact = arg_value(&args, "--artifact");
            if !revoke && artifact.is_none() {
                eprintln!("--artifact is required unless --revoke");
                return usage();
            }
            let expires_at = arg_value(&args, "--expires-at").and_then(|s| s.parse().ok());
            let permille = |flag: &str| -> Result<Option<u16>, ExitCode> {
                match arg_value(&args, flag) {
                    None => Ok(None),
                    Some(s) => s.parse::<u16>().map(Some).map_err(|_| {
                        eprintln!("{flag} must be a per-mille integer 0-1000");
                        ExitCode::from(2)
                    }),
                }
            };
            let (Ok(canary_permille), Ok(staged_permille)) =
                (permille("--canary-permille"), permille("--staged-permille"))
            else {
                return ExitCode::from(2);
            };
            match keyctl::publish_target(
                Path::new(&key),
                arg_value(&args, "--existing").as_deref().map(Path::new),
                artifact
                    .as_deref()
                    .map(Path::new)
                    .unwrap_or_else(|| Path::new("")),
                kind,
                &name,
                &version,
                ring,
                revoke,
                arg_value(&args, "--repository-base").as_deref(),
                expires_at,
                canary_permille,
                staged_permille,
                Path::new(&out_dir),
            ) {
                Ok(outcome) => {
                    println!("wrote {}", outcome.targets_json.display());
                    if let Some(p) = outcome.artifact_path {
                        println!("artifact: {}", p.display());
                    }
                    println!(
                        "release: {} {} sha256={} revoked={}",
                        outcome.release.name,
                        outcome.release.version,
                        outcome.release.sha256,
                        outcome.release.revoked
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("publish-target failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "oidc-keygen" => {
            let (Some(key), Some(kid)) = (arg_value(&args, "--key"), arg_value(&args, "--kid"))
            else {
                return usage();
            };
            match keyctl::oidc_keygen(Path::new(&key), &kid) {
                Ok(jwk) => {
                    println!("{}", serde_json::to_string(&jwk).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("oidc-keygen failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "oidc-mint" => {
            let (Some(key), Some(kid), Some(iss), Some(aud), Some(user), Some(tenant)) = (
                arg_value(&args, "--key"),
                arg_value(&args, "--kid"),
                arg_value(&args, "--iss"),
                arg_value(&args, "--aud"),
                arg_value(&args, "--user"),
                arg_value(&args, "--tenant"),
            ) else {
                return usage();
            };
            let ttl = arg_value(&args, "--ttl-secs")
                .and_then(|s| s.parse().ok())
                .unwrap_or(3600);
            match keyctl::oidc_mint(
                Path::new(&key),
                &kid,
                &iss,
                &aud,
                &user,
                &tenant,
                arg_value(&args, "--kind").as_deref(),
                ttl,
            ) {
                Ok(jwt) => {
                    println!("{jwt}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("oidc-mint failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "forge-approval" => {
            let (Some(key), Some(set), Some(id), Some(job), Some(out)) = (
                arg_value(&args, "--key"),
                arg_value(&args, "--set"),
                arg_value(&args, "--approver-id"),
                arg_value(&args, "--job"),
                arg_value(&args, "--out"),
            ) else {
                return usage();
            };
            match keyctl::forge_approval(
                Path::new(&key),
                Path::new(&set),
                &id,
                Path::new(&job),
                Path::new(&out),
            ) {
                Ok(approval) => {
                    println!("wrote {out} (approver {})", approval.approver_id);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("forge-approval failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "checkpoint-verify" => {
            let (Some(trust), Some(checkpoint)) = (
                arg_value(&args, "--trust"),
                arg_value(&args, "--checkpoint"),
            ) else {
                return usage();
            };
            match keyctl::verify_checkpoint(Path::new(&trust), Path::new(&checkpoint)) {
                Ok(summary) => {
                    println!("{summary}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("checkpoint-verify failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => usage(),
    }
}
