//! Error type of Rugix Ctrl.

use reportify::Report;

reportify::new_whatever_type! {
    /// Error of a Rugix Ctrl command or operation.
    pub SystemError
}

/// Result of a Rugix Ctrl command or operation.
pub type SystemResult<T> = Result<T, Report<SystemError>>;
