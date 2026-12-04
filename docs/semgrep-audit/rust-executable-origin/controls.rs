use std::env::{args, args_os, current_exe as reported_executable};
use std::process::Command;

fn from_reported_path() -> std::io::Result<()> {
    let path = reported_executable()?; // source: current-exe
    Command::new(path).arg("--version").status()?; // finding: current-exe
    Ok(())
}

fn from_argv() -> std::io::Result<()> {
    let path = args().next().expect("executable name"); // source: args
    Command::new(path).arg("--version").output()?; // finding: args
    Ok(())
}

fn from_os_argv() -> std::io::Result<()> {
    let path = args_os().nth(0).expect("executable name"); // source: args-os
    Command::new(path).arg("--version").spawn()?; // finding: args-os
    Ok(())
}

fn display_name() {
    println!("{:?}", reported_executable());
}

fn verified_command(allowed: &std::path::Path) -> std::io::Result<()> {
    let path = reported_executable()?;
    if path == allowed {
        Command::new(allowed).status()?;
    }
    Ok(())
}

fn command_builder() {
    let _command = Command::new(args_os().next().expect("executable name"));
}
