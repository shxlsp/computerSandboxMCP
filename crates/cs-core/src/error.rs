use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Standard MCP & internal error codes aligned with docs/04-mcp-and-ipc-spec.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    AuthInvalid,
    SandboxUnavailable,
    PolicyHardDeny,
    SelfProtected,
    AppNotAuthorized,
    RootOutOfBounds,
    ApprovalDenied,
    ApprovalTimeout,
    PermissionRevoked,
    EmergencyStopped,
    QueueTimeout,
    InvalidArguments,
    NotFound,
    IoError,
    PluginError,
    Internal,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AuthInvalid => "AUTH_INVALID",
            Self::SandboxUnavailable => "SANDBOX_UNAVAILABLE",
            Self::PolicyHardDeny => "POLICY_HARD_DENY",
            Self::SelfProtected => "SELF_PROTECTED",
            Self::AppNotAuthorized => "APP_NOT_AUTHORIZED",
            Self::RootOutOfBounds => "ROOT_OUT_OF_BOUNDS",
            Self::ApprovalDenied => "APPROVAL_DENIED",
            Self::ApprovalTimeout => "APPROVAL_TIMEOUT",
            Self::PermissionRevoked => "PERMISSION_REVOKED",
            Self::EmergencyStopped => "EMERGENCY_STOPPED",
            Self::QueueTimeout => "QUEUE_TIMEOUT",
            Self::InvalidArguments => "INVALID_ARGUMENTS",
            Self::NotFound => "NOT_FOUND",
            Self::IoError => "IO_ERROR",
            Self::PluginError => "PLUGIN_ERROR",
            Self::Internal => "INTERNAL",
        }
    }
}

#[derive(Debug, Error)]
#[error("[{code:?}] {message}")]
pub struct CsError {
    pub code: ErrorCode,
    pub message: String,
}

impl CsError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn auth(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::AuthInvalid, msg)
    }

    pub fn sandbox(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::SandboxUnavailable, msg)
    }

    pub fn hard_deny(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::PolicyHardDeny, msg)
    }

    pub fn self_protected(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::SelfProtected, msg)
    }

    pub fn app_unauthorized(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::AppNotAuthorized, msg)
    }

    pub fn out_of_bounds(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::RootOutOfBounds, msg)
    }

    pub fn invalid_args(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArguments, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, msg)
    }

    pub fn revoked(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::PermissionRevoked, msg)
    }

    pub fn emergency(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::EmergencyStopped, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, msg)
    }
}

impl From<std::io::Error> for CsError {
    fn from(err: std::io::Error) -> Self {
        Self::new(ErrorCode::IoError, err.to_string())
    }
}

impl From<rusqlite::Error> for CsError {
    fn from(err: rusqlite::Error) -> Self {
        Self::new(ErrorCode::Internal, format!("sqlite error: {err}"))
    }
}

impl From<serde_json::Error> for CsError {
    fn from(err: serde_json::Error) -> Self {
        Self::new(ErrorCode::InvalidArguments, format!("json error: {err}"))
    }
}

pub type CsResult<T> = Result<T, CsError>;
