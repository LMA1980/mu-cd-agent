//! Privileged oneshot slot actuation helper invoked via `mu-cd-slot-actuate@<service>.service`.
//!
//! Strictly validates allowlisted service names, `/srv/mucd` (and legacy `/srv/muconde`) roots,
//! `@a`/`@b`/`@snap-*` Btrfs subvolume rules, SHA-256 digests, `/usr/local/bin/<mapped>`
//! installs, and `/var/www/<mapped>` or `/srv/www/<mapped>` static web syncs.

#![deny(unsafe_code)]

use std::path::Path;

use mu_cd_agent::actuator::{execute_request_file, DEFAULT_REQUEST_DIR};
use mu_cd_agent::SystemCommandRunner;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        println!("mu-cd-slot-actuate {}", mu_cd_agent::agent_version());
        return Ok(());
    }
    if args.len() != 1 {
        return Err("Usage: mu-cd-slot-actuate <allowlisted-service>".into());
    }

    let service = &args[0];
    let runner = SystemCommandRunner::new();
    execute_request_file(Path::new(DEFAULT_REQUEST_DIR), service, &runner)?;
    Ok(())
}
