//! `scanner`: a read-only intrusion and backdoor scanner for Debian 13 ("Trixie").
//!
//! The library holds all detection logic. The binary (`src/main.rs`) adds the CLI (clap) and,
//! with the `gui` feature, the window (egui).
//!
//! Principles:
//! * Read-only: the scanner writes only the report and baseline files the user asks for.
//! * No `.unwrap()` on system data: a missing /proc file or a process that exits during the scan
//!   becomes a note in the report, never a crash.
//! * All modules read through [`sys::SysRoot`], so the same code runs against a made-up file
//!   system in a temporary directory (tests and the self-test).

pub mod account_lines;
pub mod apt_history;
pub mod autobaseline;
pub mod baseline;
pub mod baseline_terms;
pub mod cgroup;
mod claims;
pub mod clock;
pub mod config;
pub mod config_check;
pub mod config_update;
pub mod content;
pub mod context;
pub mod cutshort;
pub mod deadline;
pub mod display;
pub mod error;
pub mod exceptions;
pub mod external_tools;
pub mod finding;
pub mod getent;
pub mod helper;
pub mod html;
pub mod mapped;
pub mod modules;
pub mod mounts;
pub mod names;
pub mod night;
pub mod nightly;
pub mod notes;
mod offspring;
pub mod perms;
pub mod pkgverify;
pub mod procinfo;
pub mod programs;
pub mod reading;
pub mod redact;
pub mod report;
pub mod rules;
pub mod sandbox;
pub mod saving;
pub mod scan;
pub mod scanctx;
pub mod second_look;
pub mod sys;
pub mod trust;
pub mod verify;
pub mod watch;
pub mod whitelist_file;

pub use config::Config;
pub use error::ScanError;
pub use finding::{Finding, Severity};
pub use report::Report;
pub use scan::{run_scan, ModuleId, ScanOptions};
pub use sys::SysRoot;
pub use sys::{dpkg_index, mounttable, walk};
