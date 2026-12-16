mod cli;

use anyhow::anyhow;
use clap::Parser;
use cli::Cli;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow!("Failed to install the default rustls crypto provider"))?;
    cli.validate()?;
    init_logging(&cli);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(cli.run());
    // Command-specific cleanup has finished. Do not wait indefinitely for
    // blocking quote generation when tearing down the runtime.
    runtime.shutdown_timeout(Duration::ZERO);
    result
}

fn log_filter(debug: bool) -> EnvFilter {
    let crate_name = env!("CARGO_CRATE_NAME");
    let level = if debug { "debug" } else { "info" };
    EnvFilter::new(format!(
        "{crate_name}={level},attested_tls={level},attestation=warn,pccs=warn"
    ))
}

fn init_logging(cli: &Cli) {
    let subscriber = tracing_subscriber::fmt::Subscriber::builder()
        .with_env_filter(log_filter(cli.log_debug))
        .with_writer(std::io::stderr);

    if cli.log_json {
        subscriber.json().init();
    } else {
        subscriber.pretty().init();
    }
}

#[test]
fn dependency_warnings_are_limited_to_attestation_and_pccs() {
    for debug in [false, true] {
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(log_filter(debug))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            assert!(tracing::enabled!(target: "attestation::measurements", tracing::Level::WARN));
            assert!(!tracing::enabled!(target: "attestation::measurements", tracing::Level::INFO));
            assert!(tracing::enabled!(target: "pccs", tracing::Level::WARN));
            assert!(!tracing::enabled!(target: "pccs", tracing::Level::INFO));
            assert!(!tracing::enabled!(target: "hyper::client", tracing::Level::WARN));
        });
    }
}
