//! Host authentication state on the admin queue (DH-HMAC-CHAP).
//!
//! A [`Session`] exists for a controller whose host has a key. Until it
//! reports authenticated, the controller refuses admin commands and
//! Property Set, and the registry refuses its IO-queue Connects.

use std::sync::Arc;

use crate::dhchap::HostAuth;

/// One controller's authentication state.
#[derive(Debug)]
pub(crate) struct Session {
    /// The host's settings; the exchange (a later task) reads them.
    #[allow(dead_code)] // read by the exchange, added with the Task 5 handlers
    host: Arc<HostAuth>,
    /// The host has completed the exchange.
    authenticated: bool,
    /// The exchange failed; the controller is on its way down.
    #[allow(dead_code)] // first set by the Task 5 exchange
    failed: bool,
}

impl Session {
    /// A session for a host that has not authenticated yet.
    pub(crate) fn new(host: Arc<HostAuth>) -> Session {
        Session {
            host,
            authenticated: false,
            failed: false,
        }
    }

    /// True while the controller must refuse the host: before it
    /// authenticates, and again once the exchange has failed.
    pub(crate) fn pending(&self) -> bool {
        !self.authenticated || self.failed
    }
}
