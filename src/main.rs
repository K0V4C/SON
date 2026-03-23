use std::panic;

use crate::simulation::Simulation;

pub mod auth_service;
pub mod node;
pub mod simulation;
pub mod snapshot;
pub mod log;

use clap::Parser;

/// Simulaiton program for Byztines generals problem
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// Create new simulation or rehydrate. Options are "New" / "Rehydrate".
    #[arg(short, long)]
    program_type: String,

    /// Number of nodes
    #[arg(short, long, default_value_t = 0)]
    n: usize,

    /// Number of faulty nodes
    #[arg(short, long, default_value_t = 0)]
    m: usize,

    /// Is the original source a faulty node
    #[arg(long)]
    faulty_source: bool,

    /// Original message value from the commander
    #[arg(short, long, default_value = "")]
    original_message: String,

    /// Rehydration file locaiton
    #[arg(short, long, default_value = "")]
    file_location: String,
}

fn main() {
    let args = Args::parse();

    crate::log::set_log_file("simulation_output.log");

    let mut sim = Simulation::new();

    match args.program_type.as_str() {
        "New" => {
            sim.setup(args.n, args.m, args.faulty_source, args.original_message.clone());
        }
        "Rehydrate" => {
            sim.rehydrate(args.file_location);
        }
        _ => {
            panic!("Improper simulation type!")
        }
    }

    sim.run();
}
