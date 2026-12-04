//! Error type of Rugix Ctrl.

use reportify::Report;

reportify::new_whatever_type! {
    /// Error of a Rugix Ctrl command or operation.
    pub CtrlError
}

/// Result of a Rugix Ctrl command or operation.
pub type CtrlResult<T> = Result<T, Report<CtrlError>>;
