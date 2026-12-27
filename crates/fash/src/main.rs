use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use fash::cli::Cli;
use tracing_subscriber::EnvFilter;

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("fash: initialise runtime: {err:#}");
            return ExitCode::FAILURE;
        }
    };

    let result = runtime.block_on(fash::run(cli));
    // The stdin reader uses Tokio's blocking pool; without a bounded shutdown
    // that read can keep the process alive after the remote session exits.
    runtime.shutdown_timeout(Duration::from_millis(100));

    match result {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(err) => {
            eprintln!("fash: {err:#}");
            ExitCode::FAILURE
        }
    }
}
