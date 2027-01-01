use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "seatloom-account-authority",
    about = "Trusted local login authority account-fact endpoint for Seatloom"
)]
struct Args {
    /// Protected deployment configuration owned by the administrator.
    #[arg(long, default_value = "/etc/seatloom/deployment.json")]
    deployment_config: PathBuf,
    /// Override the persistent state root (defaults to the deployment state root).
    #[arg(long)]
    state_root: Option<PathBuf>,
}

fn main() {
    let args = Args::parse();
    if let Err(err) = seatloomd::account_authority::run_account_authority(
        &args.deployment_config,
        args.state_root.as_deref(),
    ) {
        eprintln!("seatloom-account-authority: {err}");
        std::process::exit(1);
    }
}
