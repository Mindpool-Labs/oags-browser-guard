#![forbid(unsafe_code)]
pub mod egress_proxy;
pub mod mcp;
pub mod operator;
pub mod supervisor;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
