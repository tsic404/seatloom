use std::path::PathBuf;

use seatloom_protocol::fixtures::{run_dir, CaseOutcome};

fn main() {
    let dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(seatloom_protocol::fixtures::default_dir);
    let outcomes = match run_dir(&dir) {
        Ok(outcomes) => outcomes,
        Err(err) => {
            eprintln!("seatloom-conformance: {err}");
            std::process::exit(2);
        }
    };
    let mut failed = 0usize;
    for (name, outcome) in &outcomes {
        match outcome {
            CaseOutcome::Pass => println!("ok   {name}"),
            CaseOutcome::Fail(reason) => {
                failed += 1;
                println!("FAIL {name}: {reason}");
            }
        }
    }
    println!(
        "seatloom-conformance: {} cases, {} failed",
        outcomes.len(),
        failed
    );
    if failed > 0 {
        std::process::exit(1);
    }
}
