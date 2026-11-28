mod cli;
mod cpe;
mod nvd;
mod search;
mod session;
mod ui;
fn main()->anyhow::Result<()> { session::run(cli::parse(), nvd::Nvd::new()?) }
