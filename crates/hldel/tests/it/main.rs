//! `hldel`'s config and database, from outside. Each trap SQLite sets has
//! a control beside it: the same thing done without the rule, going wrong.

#[path = "../../../hl-delegation/tests/conformance/mod.rs"]
mod conformance;
#[path = "../../../hl-delegation/tests/near/mod.rs"]
mod near;
#[path = "../../../hl-delegation/tests/oracle/mod.rs"]
mod oracle;

mod damage;
mod fail_closed;
mod processes;
mod store;
mod support;
mod traps;
