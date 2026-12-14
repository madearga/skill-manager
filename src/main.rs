use skill_manager::cli::{run, Cli};
use skill_manager::state::{log_event, Fail, Paths};

fn main() {
    let cli = <Cli as clap::Parser>::parse();
    let root = cli.root.clone();
    let action = std::env::args().nth(1).unwrap_or_default();
    if let Err(err) = run(cli) {
        eprintln!("error: {}", err.msg);
        if let Ok(p) = Paths::resolve(root.as_deref()) {
            log_event(&p, &action, "failed", "-", "-", &err.msg);
        }
        std::process::exit(err.code);
    }
    std::process::exit(0);
}

/// Keeps `Fail` in the signature so callers know the exit code travels with it.
#[allow(dead_code)]
fn _exit_code(err: &Fail) -> i32 {
    err.code
}
