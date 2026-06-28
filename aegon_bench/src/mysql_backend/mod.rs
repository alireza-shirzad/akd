//! MySQL backend for AKD, vendored from
//! facebook-akd/examples/src/mysql_demo/{mysql,mysql_storables}.rs at
//! commit f14dcfa (the akd `main` branch tip we forked from). We vendor
//! rather than depend on `examples` because that crate is a binary, not
//! a library.

pub mod mysql;
pub mod mysql_storables;

pub use mysql::AsyncMySqlDatabase;
