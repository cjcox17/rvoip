//! PBX/proxy interop recovery stubs.

#[path = "support.rs"]
mod support;

use support::{document_stub, ResilienceLayer::ExternalInterop, ResilienceStub};

#[test]
#[ignore = "stub: extend local PBX matrix with restart/drop recovery scenarios"]
fn asterisk_and_freeswitch_restart_mid_call_recover_or_cleanup() {
    document_stub(ResilienceStub {
        id: "Asterisk/FreeSWITCH mid-call recovery interop",
        layer: ExternalInterop,
        existing_coverage: "beta_gate.sh can run local Asterisk and FreeSWITCH PBX matrices; existing checks focus on interoperability, not restart recovery.",
        target: "Bring each PBX up one at a time, establish calls, restart/drop the PBX mid-call, and assert rvoip-sip emits terminal/recovery events and drains media/session/dialog state.",
        next_hardening: "Add docker-controlled PBX restart/drop scenarios under the existing interop harness; fixes may land in rvoip-sip or lower libraries depending on observed failure.",
    });
}
