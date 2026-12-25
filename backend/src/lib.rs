#![allow(dead_code, unused_variables, clippy::all)]
//! Fire Crow Backend — Agentic Security Intelligence Platform
//! Complete Rust rewrite of the Python FastAPI backend.

pub mod agents;
pub mod api;
pub mod app;
pub mod config;
pub mod error;
pub mod middleware;
pub mod models;
pub mod orchestrator;
pub mod scanners;
pub mod schemas;
pub mod services;
pub mod state;
pub mod utils;
pub mod workers;

pub use config::Settings;
pub use error::{AppError, Result};
pub use firecrow_core;
pub use state::AppState;

pub fn _hopper_live_probe(){let x:i32="broken";}
