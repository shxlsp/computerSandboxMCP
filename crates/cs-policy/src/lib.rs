pub mod engine;
pub mod shell_allowlist;
pub mod shell_ast;

pub use engine::{decide_gate, ApprovalBroker, ApprovalResolution, GateAction, LeaseManager};
pub use shell_allowlist::{
    contains_dangerous_shell_meta, match_shell_allowlist, normalize_shell_input,
    references_data_dir, validate_allowlist_request, NormalizedShellCommand,
};
pub use shell_ast::{analyze_shell_command, CommandVerdict};
