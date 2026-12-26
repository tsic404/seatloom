use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "seatloom-anchor-start",
    about = "Privileged fixed-fail anchor start broker for Seatloom"
)]
struct Args {
    /// Protected deployment configuration owned by the administrator.
    #[arg(long)]
    deployment_config: PathBuf,
}

fn main() {
    let args = Args::parse();
    if let Err(err) = seatloomd::anchor_start::run_anchor_start_broker(&args.deployment_config) {
        eprintln!("seatloom-anchor-start: {err}");
        std::process::exit(1);
    }
}
