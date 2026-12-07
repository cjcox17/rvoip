//! `AcceptBuilder` — SIP_API_DESIGN_2 §3.4.

use std::sync::Arc;

use rvoip_sip_core::types::Method;

use crate::api::handle::{CallId, SessionHandle};
use crate::api::headers::{take_staged, BuilderHeaderState, SipRequestOptions};
use crate::api::unified::UnifiedCoordinator;
use crate::errors::{Result, SessionError};
use crate::session_registry::SessionRegistryHandle;

/// Builds and sends a 200 OK accepting an inbound INVITE.
pub struct AcceptBuilder {
    coord: Arc<UnifiedCoordinator>,
    call_id: CallId,
    lifecycle_handle: Option<SessionRegistryHandle>,
    sdp: Option<String>,
    contact_params: Option<Vec<(String, Option<String>)>>,
    state: BuilderHeaderState,
}

impl AcceptBuilder {
    pub(crate) fn new(coord: Arc<UnifiedCoordinator>, call_id: CallId) -> Self {
        let lifecycle_handle = coord.helpers.state_machine.store.lifecycle_handle(&call_id);
        Self::new_captured(coord, call_id, lifecycle_handle)
    }

    pub(crate) fn new_captured(
        coord: Arc<UnifiedCoordinator>,
        call_id: CallId,
        lifecycle_handle: Option<SessionRegistryHandle>,
    ) -> Self {
        Self {
            coord,
            call_id,
            lifecycle_handle,
            sdp: None,
            contact_params: None,
            state: BuilderHeaderState::default(),
        }
    }

    /// Set the answer SDP for the 200 OK message body.
    pub fn with_sdp(mut self, sdp: impl Into<String>) -> Self {
        self.sdp = Some(sdp.into());
        self
    }

    /// Replace [`Config::contact_params`](crate::Config::contact_params) for
    /// this call: the 200 OK's Contact, and every later re-INVITE, UPDATE
    /// and 2xx answer on the call, carry these header parameters instead of
    /// the configured ones. An empty list sends none. Names and values follow
    /// the [`Config::contact_params`](crate::Config::contact_params) rules;
    /// an invalid entry fails [`send`](Self::send) with
    /// [`SessionError::InvalidInput`] before anything is sent.
    ///
    /// Has no effect when fast auto-accept is on, because the stack has
    /// already answered.
    ///
    /// ```no_run
    /// # async fn example(call: rvoip_sip::IncomingCall) -> rvoip_sip::Result<()> {
    /// let session = call
    ///     .accept_builder()
    ///     .with_contact_params(vec![("video".to_string(), None)])
    ///     .send()
    ///     .await?;
    /// # let _ = session;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_contact_params(mut self, params: Vec<(String, Option<String>)>) -> Self {
        self.contact_params = Some(params);
        self
    }

    /// Send the 200 OK and return a handle to the now-established session.
    pub async fn send(mut self) -> Result<SessionHandle> {
        let lifecycle_handle = self
            .lifecycle_handle
            .clone()
            .ok_or_else(|| SessionError::SessionNotFound(self.call_id.to_string()))?;
        if self.coord.fast_auto_accept_incoming_calls() {
            return Ok(SessionHandle::new_exact(
                self.call_id,
                self.coord,
                lifecycle_handle,
            ));
        }

        if let Some(params) = self.contact_params.take() {
            self.coord.set_call_contact_params(&self.call_id, &params)?;
        }

        let extras = take_staged(&mut self.state);
        self.coord
            .accept_call_with_response(&self.call_id, &lifecycle_handle, self.sdp, extras)
            .await?;

        Ok(SessionHandle::new_exact(
            self.call_id,
            self.coord,
            lifecycle_handle,
        ))
    }
}

impl SipRequestOptions for AcceptBuilder {
    fn method(&self) -> Method {
        Method::Invite
    }
    fn header_state_mut(&mut self) -> &mut BuilderHeaderState {
        &mut self.state
    }
    fn header_state(&self) -> &BuilderHeaderState {
        &self.state
    }
}
