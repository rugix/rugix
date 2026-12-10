//! Local execution dependencies and dispatch.

use std::sync::Arc;

use reportify::ResultExt;

use super::EventSink;
use super::Operation;
use crate::apps::manager::AppManager;
use crate::bundle::source::VerificationDeadline;
use crate::error::CtrlResult;
use crate::http_source::Cancellation;
use crate::schema::config::Config;
use crate::trust::DeviceConfiguration;
use rugix_authorization::Authority;
use rugix_bundle_core::TrustConfig;

/// Dependencies available to host-side operation implementations.
pub struct ExecutionContext<'a> {
    device: &'a DeviceConfiguration,
    authority: &'a Authority,
    app_manager: Option<&'a AppManager>,
    verification_deadline: VerificationDeadline,
    cancellation: Arc<Cancellation>,
}

impl ExecutionContext<'_> {
    /// Access the loaded Rugix Ctrl configuration.
    pub(crate) fn config(&self) -> &Config {
        self.device.config()
    }

    /// Whoever requested the operation.
    pub(crate) fn authority(&self) -> &Authority {
        self.authority
    }

    /// Admission policy of the loaded Rugix Ctrl configuration.
    pub(crate) fn admission_policy(&self) -> CtrlResult<rugix_admission::AdmissionPolicy> {
        self.device.admission_policy()
    }

    /// Load the trust anchors of the loaded Rugix Ctrl configuration.
    pub(crate) fn trust(&self) -> CtrlResult<TrustConfig> {
        self.device.trust()
    }

    /// Deadline for verifying a bundle, which bundle installations observe.
    pub(crate) fn verification_deadline(&self) -> &VerificationDeadline {
        &self.verification_deadline
    }

    /// Signal that ends HTTP downloads of bundle installations once canceled.
    pub(crate) fn cancellation(&self) -> &Arc<Cancellation> {
        &self.cancellation
    }

    /// Execute a function with the supplied or lazily loaded application manager.
    pub(crate) fn with_app_manager<T>(
        &self,
        operation: impl FnOnce(&AppManager) -> CtrlResult<T>,
    ) -> CtrlResult<T> {
        match self.app_manager {
            Some(app_manager) => operation(app_manager),
            None => {
                let app_manager =
                    crate::apps::open_manager().whatever("unable to open app manager")?;
                operation(&app_manager)
            }
        }
    }
}

/// Executes operations directly on the host.
///
/// Operations authorize their privileged effects with the executor's [`Authority`]: the
/// root operator for the privileged CLI, or a daemon client limited by the daemon's
/// policy.
pub struct LocalExecutor<'a> {
    context: ExecutionContext<'a>,
}

impl<'a> LocalExecutor<'a> {
    /// Create a local executor using the loaded Rugix Ctrl configuration.
    pub(crate) fn new(device: &'a DeviceConfiguration, authority: &'a Authority) -> Self {
        Self {
            context: ExecutionContext {
                device,
                authority,
                app_manager: None,
                verification_deadline: VerificationDeadline::default(),
                cancellation: Arc::default(),
            },
        }
    }

    /// Fail bundle installations whose bundle is not verified by `deadline`, so that
    /// unverified bundles cannot occupy the executor.
    pub(crate) fn with_verification_deadline(mut self, deadline: VerificationDeadline) -> Self {
        self.context.verification_deadline = deadline;
        self
    }

    /// End HTTP downloads of bundle installations once `cancellation` is canceled, for
    /// example because the client that requested them is gone.
    pub(crate) fn with_cancellation(mut self, cancellation: Arc<Cancellation>) -> Self {
        self.context.cancellation = cancellation;
        self
    }

    /// Execute an operation on this host.
    pub fn execute<O: Operation>(
        &self,
        operation: O,
        input: O::Input,
        events: &mut dyn EventSink<O::Event>,
    ) -> CtrlResult<O::Output> {
        operation.execute(&self.context, input, events)
    }
}
