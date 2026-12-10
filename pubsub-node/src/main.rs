//! The `pubsub-node` binary: parses the command line and hands it to the
//! library, where every command is.

fn main() -> std::process::ExitCode {
    let cli = <pubsub_node::cli::Cli as clap::Parser>::parse();
    std::process::ExitCode::from(pubsub_node::cli::run(cli))
}
