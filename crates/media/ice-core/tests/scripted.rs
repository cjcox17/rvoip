//! Scripted two-agent scenarios over a virtual wire.
//!
//! This file is the reason the agent is sans-io: a virtual clock advances in
//! 5 ms ticks, datagrams route through an optional port-restricted NAT, and
//! every pathology — loss, role conflicts, wrong passwords, vanished peers —
//! plays out identically on every run.

use rvoip_ice_core::stun::{parse, MessageClass};
use rvoip_ice_core::{
    AgentConfig, Candidate, Credentials, IceAgent, IceEvent, IceRole, IceState, Transmit,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Decides whether one datagram survives the wire. Args: sender name, datagram.
type WireFilter = Box<dyn FnMut(&'static str, &Transmit) -> bool>;

/// A port-restricted NAT: inbound is admitted only from a (address, port)
/// the inside host has already sent to.
struct Nat {
    public_ip: std::net::IpAddr,
    next_port: u16,
    outbound_map: HashMap<SocketAddr, SocketAddr>,
    inbound_map: HashMap<SocketAddr, SocketAddr>,
    allowed: HashSet<(SocketAddr, SocketAddr)>,
}

impl Nat {
    fn new(public_ip: &str) -> Self {
        Self {
            public_ip: public_ip.parse().unwrap(),
            next_port: 40_000,
            outbound_map: HashMap::new(),
            inbound_map: HashMap::new(),
            allowed: HashSet::new(),
        }
    }

    fn outbound(&mut self, inside: SocketAddr, destination: SocketAddr) -> SocketAddr {
        let public = *self.outbound_map.entry(inside).or_insert_with(|| {
            let mapped = SocketAddr::new(self.public_ip, self.next_port);
            self.next_port += 1;
            mapped
        });
        self.inbound_map.insert(public, inside);
        self.allowed.insert((public, destination));
        public
    }

    fn inbound(&self, source: SocketAddr, public: SocketAddr) -> Option<SocketAddr> {
        if !self.allowed.contains(&(public, source)) {
            return None;
        }
        self.inbound_map.get(&public).copied()
    }

    /// Pre-allocate the mapping a STUN discovery would have learned.
    fn mapping_for(&mut self, inside: SocketAddr) -> SocketAddr {
        let server: SocketAddr = "192.0.2.250:3478".parse().unwrap();
        self.outbound(inside, server)
    }
}

struct Host {
    name: &'static str,
    agent: IceAgent,
    addr: SocketAddr,
    nat: Option<Nat>,
    events: Vec<IceEvent>,
    /// First transmission of each request, by transaction id. Retransmits
    /// reuse their id and are governed by RTO, not Ta, so they are recorded
    /// once. Nominations are flagged: Ta paces the generation of *ordinary*
    /// checks (RFC 8445 §14.2), not the nomination that follows a
    /// validation, so the pacing assertion excludes them.
    request_sends: Vec<(Instant, bool)>,
    seen_transactions: HashSet<String>,
}

impl Host {
    fn new(name: &'static str, addr: &str, config: AgentConfig) -> Self {
        let addr: SocketAddr = addr.parse().unwrap();
        let mut agent = IceAgent::new(config);
        agent.add_local_candidate(Candidate::host(addr, 1, 65_535));
        Self {
            name,
            agent,
            addr,
            nat: None,
            events: Vec::new(),
            request_sends: Vec::new(),
            seen_transactions: HashSet::new(),
        }
    }

    fn behind(mut self, nat: Nat) -> Self {
        self.nat = Some(nat);
        self
    }

    fn drain_events(&mut self) {
        while let Some(event) = self.agent.poll_event() {
            self.events.push(event);
        }
    }

    fn selected(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.agent.selected_pair()
    }
}

struct Sim {
    a: Host,
    b: Host,
    now: Instant,
    /// Return false to drop the datagram.
    filter: WireFilter,
}

impl Sim {
    fn new(a: Host, b: Host) -> Self {
        Self {
            a,
            b,
            now: Instant::now(),
            filter: Box::new(|_, _| true),
        }
    }

    /// One 5 ms tick: timers fire, queues drain, packets route.
    fn tick(&mut self) {
        self.a.agent.handle_timeout(self.now);
        self.b.agent.handle_timeout(self.now);
        // Drain until quiescent so responses triggered by deliveries land in
        // the same tick, like a real sub-millisecond RTT would.
        loop {
            let mut moved = false;
            while let Some(transmit) = self.a.agent.poll_transmit() {
                moved = true;
                Self::route(
                    self.now,
                    &mut self.a,
                    &mut self.b,
                    transmit,
                    &mut self.filter,
                );
            }
            while let Some(transmit) = self.b.agent.poll_transmit() {
                moved = true;
                Self::route(
                    self.now,
                    &mut self.b,
                    &mut self.a,
                    transmit,
                    &mut self.filter,
                );
            }
            if !moved {
                break;
            }
        }
        self.a.drain_events();
        self.b.drain_events();
        self.now += Duration::from_millis(5);
    }

    fn route(
        now: Instant,
        from: &mut Host,
        to: &mut Host,
        transmit: Transmit,
        filter: &mut WireFilter,
    ) {
        if let Ok(message) = parse(&transmit.payload) {
            if message.class == MessageClass::Request {
                let id = format!("{:?}", message.transaction_id);
                if from.seen_transactions.insert(id) {
                    from.request_sends.push((now, message.use_candidate));
                }
            }
        }
        if !filter(from.name, &transmit) {
            return;
        }
        // Source address as the wire sees it.
        let wire_source = match from.nat.as_mut() {
            Some(nat) => nat.outbound(transmit.from, transmit.to),
            None => transmit.from,
        };
        // Destination resolution: direct host, or the peer's NAT mapping.
        if transmit.to == to.addr {
            let _ = to
                .agent
                .handle_packet(now, to.addr, wire_source, &transmit.payload);
            return;
        }
        if let Some(nat) = to.nat.as_ref() {
            if let Some(inside) = nat.inbound(wire_source, transmit.to) {
                let _ = to
                    .agent
                    .handle_packet(now, inside, wire_source, &transmit.payload);
            }
        }
        // Anything else is an unroutable address: silently dropped, exactly
        // like the internet would.
    }

    fn run_until(&mut self, deadline: Duration, mut done: impl FnMut(&Sim) -> bool) -> bool {
        let end = self.now + deadline;
        while self.now < end {
            self.tick();
            if done(self) {
                return true;
            }
        }
        false
    }
}

/// Exchange credentials and (by default) host candidates, as SDP would.
fn signal(a: &mut Host, b: &mut Host) {
    let a_creds = a.agent.local_credentials().clone();
    let b_creds = b.agent.local_credentials().clone();
    let a_candidates: Vec<Candidate> = a.agent.local_candidates().to_vec();
    let b_candidates: Vec<Candidate> = b.agent.local_candidates().to_vec();
    a.agent.set_remote_credentials(b_creds);
    b.agent.set_remote_credentials(a_creds);
    for candidate in b_candidates {
        a.agent.add_remote_candidate(candidate);
    }
    for candidate in a_candidates {
        b.agent.add_remote_candidate(candidate);
    }
}

fn creds(ufrag: &str, pwd: &str) -> Credentials {
    Credentials {
        ufrag: ufrag.into(),
        pwd: pwd.into(),
    }
}

fn full(role: IceRole, ufrag: &str, tie: u64) -> AgentConfig {
    let mut config = AgentConfig::full(role, creds(ufrag, &format!("{ufrag}-password-of-22ch")));
    config.tie_breaker = tie;
    config
}

#[test]
fn two_direct_agents_complete_and_agree() {
    let mut a = Host::new(
        "a",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "aaaa", 10),
    );
    let mut b = Host::new(
        "b",
        "198.51.100.2:5004",
        full(IceRole::Controlled, "bbbb", 5),
    );
    signal(&mut a, &mut b);
    let mut sim = Sim::new(a, b);
    assert!(
        sim.run_until(Duration::from_secs(5), |sim| {
            sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
        }),
        "both agents complete"
    );
    assert_eq!(
        sim.a.selected().unwrap(),
        (
            "198.51.100.1:5004".parse().unwrap(),
            "198.51.100.2:5004".parse().unwrap()
        )
    );
    assert_eq!(
        sim.b.selected().unwrap(),
        (
            "198.51.100.2:5004".parse().unwrap(),
            "198.51.100.1:5004".parse().unwrap()
        )
    );
}

#[test]
fn a_lite_server_admits_a_natted_full_client() {
    let server = Host::new(
        "server",
        "198.51.100.5:5004",
        AgentConfig::lite(creds("srvr", "server-password-of-22char")),
    );
    let mut nat = Nat::new("203.0.113.9");
    let client_inside: SocketAddr = "10.0.0.2:5004".parse().unwrap();
    let mapped = nat.mapping_for(client_inside);
    let mut client = Host::new(
        "client",
        "10.0.0.2:5004",
        full(IceRole::Controlling, "clnt", 99),
    )
    .behind(nat);
    // The client signals host + srflx, the server only its public host —
    // exactly what the SDP exchange would carry.
    client
        .agent
        .add_local_candidate(Candidate::server_reflexive(
            mapped,
            client_inside,
            "192.0.2.250:3478".parse().unwrap(),
            1,
            65_534,
        ));
    let mut server = server;
    signal(&mut client, &mut server);
    let mut sim = Sim::new(client, server);
    assert!(
        sim.run_until(Duration::from_secs(5), |sim| {
            sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
        }),
        "client and lite server complete"
    );
    // The server must have selected the NAT mapping, not the unroutable
    // inside address the client also signaled.
    let (_, server_remote) = sim.b.selected().unwrap();
    assert_eq!(server_remote, mapped);
    assert!(sim
        .b
        .events
        .iter()
        .any(|event| matches!(event, IceEvent::Selected { .. })));
}

#[test]
fn a_lost_first_check_is_retransmitted_to_success() {
    let mut a = Host::new(
        "a",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "aaaa", 10),
    );
    let mut b = Host::new(
        "b",
        "198.51.100.2:5004",
        full(IceRole::Controlled, "bbbb", 5),
    );
    signal(&mut a, &mut b);
    let mut sim = Sim::new(a, b);
    let drop_first_request = std::cell::Cell::new(true);
    sim.filter = Box::new(move |sender, transmit| {
        if sender == "a" && drop_first_request.get() {
            if let Ok(message) = parse(&transmit.payload) {
                if message.class == MessageClass::Request {
                    drop_first_request.set(false);
                    return false;
                }
            }
        }
        true
    });
    assert!(
        sim.run_until(Duration::from_secs(10), |sim| {
            sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
        }),
        "retransmission recovers the lost check"
    );
}

#[test]
fn both_controlling_repairs_by_tiebreaker_and_completes() {
    let mut a = Host::new(
        "a",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "aaaa", 100),
    );
    let mut b = Host::new(
        "b",
        "198.51.100.2:5004",
        full(IceRole::Controlling, "bbbb", 7),
    );
    signal(&mut a, &mut b);
    let mut sim = Sim::new(a, b);
    assert!(
        sim.run_until(Duration::from_secs(10), |sim| {
            sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
        }),
        "role conflict repairs and completes"
    );
    let a_changed = sim
        .a
        .events
        .iter()
        .any(|e| matches!(e, IceEvent::RoleChanged(_)));
    let b_changed = sim
        .b
        .events
        .iter()
        .any(|e| matches!(e, IceEvent::RoleChanged(_)));
    assert!(
        a_changed ^ b_changed,
        "exactly one side must repair its role (a: {a_changed}, b: {b_changed})"
    );
    // The higher tie-breaker keeps control.
    assert_eq!(sim.a.agent.role(), IceRole::Controlling);
    assert_eq!(sim.b.agent.role(), IceRole::Controlled);
}

#[test]
fn an_unsignaled_natted_peer_is_learned_as_prflx() {
    let a = Host::new(
        "a",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "aaaa", 10),
    );
    let nat = Nat::new("203.0.113.20");
    let b = Host::new("b", "10.0.0.7:5004", full(IceRole::Controlled, "bbbb", 5)).behind(nat);
    let mut a = a;
    let mut b = b;
    // b signals ONLY its unroutable inside address: a must discover the real
    // path from the source address of b's checks.
    signal(&mut a, &mut b);
    let mut sim = Sim::new(a, b);
    assert!(
        sim.run_until(Duration::from_secs(10), |sim| {
            sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
        }),
        "prflx discovery completes"
    );
    let (_, a_remote) = sim.a.selected().unwrap();
    assert_eq!(
        a_remote,
        "203.0.113.20:40000".parse::<SocketAddr>().unwrap(),
        "a must select b's NAT mapping, never the 10.x address it signaled"
    );
}

#[test]
fn consent_expires_when_the_peer_vanishes() {
    let mut a = Host::new(
        "a",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "aaaa", 10),
    );
    let mut b = Host::new(
        "b",
        "198.51.100.2:5004",
        full(IceRole::Controlled, "bbbb", 5),
    );
    signal(&mut a, &mut b);
    let mut sim = Sim::new(a, b);
    assert!(sim.run_until(Duration::from_secs(5), |sim| {
        sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
    }));
    // The peer disappears: every subsequent datagram is lost.
    sim.filter = Box::new(|_, _| false);
    assert!(
        sim.run_until(Duration::from_secs(120), |sim| {
            sim.a
                .events
                .iter()
                .any(|event| matches!(event, IceEvent::ConsentExpired))
        }),
        "the controlling side notices the peer is gone"
    );
}

#[test]
fn restart_completes_a_second_time_with_new_credentials() {
    let mut a = Host::new(
        "a",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "aaaa", 10),
    );
    let mut b = Host::new(
        "b",
        "198.51.100.2:5004",
        full(IceRole::Controlled, "bbbb", 5),
    );
    signal(&mut a, &mut b);
    let mut sim = Sim::new(a, b);
    assert!(sim.run_until(Duration::from_secs(5), |sim| {
        sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
    }));

    // Re-INVITE with new ufrag/pwd on both sides (RFC 8445 §9).
    sim.a
        .agent
        .restart(creds("aaa2", "aaa2-password-of-22char!"));
    sim.b
        .agent
        .restart(creds("bbb2", "bbb2-password-of-22char!"));
    signal(&mut sim.a, &mut sim.b);
    assert!(
        sim.run_until(Duration::from_secs(10), |sim| {
            sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
        }),
        "a restarted session completes again"
    );
    let selected_events = sim
        .a
        .events
        .iter()
        .filter(|event| matches!(event, IceEvent::Selected { .. }))
        .count();
    assert!(
        selected_events >= 2,
        "selection happened before and after restart"
    );
}

#[test]
fn ordinary_checks_are_paced_at_ta() {
    let mut a = Host::new(
        "a",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "aaaa", 10),
    );
    // Several remote candidates so multiple ordinary checks queue up.
    let mut b = Host::new(
        "b",
        "198.51.100.2:5004",
        full(IceRole::Controlled, "bbbb", 5),
    );
    b.agent.add_local_candidate(Candidate::host(
        "198.51.100.2:5006".parse().unwrap(),
        1,
        65_534,
    ));
    b.agent.add_local_candidate(Candidate::host(
        "198.51.100.2:5008".parse().unwrap(),
        1,
        65_533,
    ));
    signal(&mut a, &mut b);
    let mut sim = Sim::new(a, b);
    sim.run_until(Duration::from_secs(3), |sim| {
        sim.a.agent.state() == IceState::Completed
    });
    // Ordinary checks only: retransmits are RTO-governed and the nomination
    // is a consequence of a validation, so neither is Ta's business.
    let ordinary: Vec<Instant> = sim
        .a
        .request_sends
        .iter()
        .filter(|(_, nomination)| !nomination)
        .map(|(at, _)| *at)
        .collect();
    assert!(
        ordinary.len() >= 3,
        "expected several ordinary checks, saw {}",
        ordinary.len()
    );
    for window in ordinary.windows(2) {
        let gap = window[1].saturating_duration_since(window[0]);
        assert!(
            gap >= Duration::from_millis(45),
            "two ordinary checks {gap:?} apart violate Ta pacing"
        );
    }
}

#[test]
fn wrong_passwords_never_validate_and_fail_closed() {
    let mut a = Host::new(
        "a",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "aaaa", 10),
    );
    let mut b = Host::new(
        "b",
        "198.51.100.2:5004",
        full(IceRole::Controlled, "bbbb", 5),
    );
    // Deliberately cross the wires: both sides hold wrong peer passwords.
    let a_candidates: Vec<Candidate> = a.agent.local_candidates().to_vec();
    let b_candidates: Vec<Candidate> = b.agent.local_candidates().to_vec();
    a.agent
        .set_remote_credentials(creds("bbbb", "not-the-real-password-1"));
    b.agent
        .set_remote_credentials(creds("aaaa", "not-the-real-password-2"));
    for candidate in b_candidates {
        a.agent.add_remote_candidate(candidate);
    }
    for candidate in a_candidates {
        b.agent.add_remote_candidate(candidate);
    }
    let mut sim = Sim::new(a, b);
    assert!(
        sim.run_until(Duration::from_secs(30), |sim| {
            sim.a.agent.state() == IceState::Failed && sim.b.agent.state() == IceState::Failed
        }),
        "authentication failure must converge to Failed, not hang"
    );
    assert!(
        !sim.a
            .events
            .iter()
            .any(|e| matches!(e, IceEvent::PairValidated { .. })),
        "nothing may validate across a wrong password"
    );
}

/// Send one binding request to a lite `agent` on `local` from `source`,
/// authenticated with `as_peer_of` (the lite agent's credentials as the
/// peer knows them), and return the reply's class and error code.
fn lite_check(
    agent: &mut IceAgent,
    now: Instant,
    local: SocketAddr,
    source: SocketAddr,
    as_peer_of: &Credentials,
    use_candidate: bool,
) -> (MessageClass, Option<u16>) {
    use rvoip_ice_core::stun::{Attribute, StunMessage, TransactionId};
    let mut request = StunMessage::binding(MessageClass::Request, TransactionId::random())
        .with(Attribute::Username(format!("{}:peer", as_peer_of.ufrag)))
        .with(Attribute::Priority(1_845_501_695))
        .with(Attribute::IceControlling(42));
    if use_candidate {
        request = request.with(Attribute::UseCandidate);
    }
    let payload = request.encode(Some(as_peer_of.pwd.as_bytes()), true);
    agent
        .handle_packet(now, local, source, &payload)
        .expect("valid STUN");
    let reply = agent
        .poll_transmit()
        .expect("a lite agent answers every check");
    assert_eq!(
        reply.to, source,
        "the reply goes back to the check's source"
    );
    let parsed = parse(&reply.payload).expect("reply parses");
    (parsed.class, parsed.error.map(|(code, _)| code))
}

fn drain(agent: &mut IceAgent) -> Vec<IceEvent> {
    std::iter::from_fn(|| agent.poll_event()).collect()
}

/// RFC 8445 §9: after an ICE restart the lite agent answers only the new
/// credentials, and a USE-CANDIDATE check from a new source address (the
/// peer moved networks) replaces the selected pair.
#[test]
fn a_restarted_lite_agent_rejects_old_credentials_and_adopts_a_new_address() {
    let local: SocketAddr = "198.51.100.5:5004".parse().unwrap();
    let old_source: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let new_source: SocketAddr = "203.0.113.77:51000".parse().unwrap();
    let old = creds("srvr", "server-password-of-22char");
    let new = creds("srv2", "server-password-2-of-22ch");
    let mut agent = IceAgent::new(AgentConfig::lite(old.clone()));
    agent.add_local_candidate(Candidate::host(local, 1, 65_535));
    let start = Instant::now();

    assert_eq!(
        lite_check(&mut agent, start, local, old_source, &old, true),
        (MessageClass::SuccessResponse, None)
    );
    assert_eq!(agent.selected_pair(), Some((local, old_source)));
    drain(&mut agent);

    agent.restart(new.clone());
    assert_eq!(agent.local_credentials(), &new);
    let later = start + Duration::from_secs(1);
    assert_eq!(
        lite_check(&mut agent, later, local, old_source, &old, true),
        (MessageClass::ErrorResponse, Some(401)),
        "the old credentials are rejected after a restart"
    );
    assert!(
        !drain(&mut agent)
            .iter()
            .any(|event| matches!(event, IceEvent::Selected { .. })),
        "an unauthenticated check selects nothing"
    );

    assert_eq!(
        lite_check(&mut agent, later, local, new_source, &new, true),
        (MessageClass::SuccessResponse, None)
    );
    assert_eq!(agent.selected_pair(), Some((local, new_source)));
    assert!(drain(&mut agent).contains(&IceEvent::Selected {
        local_base: local,
        remote: new_source,
    }));
}

/// RFC 7675 for a lite agent: it never sends checks, so the peer's checks
/// are its only evidence the peer is still there. Silence for
/// `consent_expiry` after a selection reports `ConsentExpired` once; the
/// next authenticated check reports `ConsentResumed` with the silence.
#[test]
fn a_lite_agent_reports_consent_expiry_and_resumption() {
    let server = Host::new(
        "server",
        "198.51.100.5:5004",
        AgentConfig::lite(creds("srvr", "server-password-of-22char")),
    );
    let mut client = Host::new(
        "client",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "clnt", 99),
    );
    let mut server = server;
    signal(&mut client, &mut server);
    let mut sim = Sim::new(client, server);
    assert!(sim.run_until(Duration::from_secs(5), |sim| {
        sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
    }));
    // The lite agent needs the clock for the consent deadline.
    assert!(
        sim.b.agent.poll_timeout(sim.now).is_some(),
        "a lite agent with a selection must schedule its consent deadline"
    );

    // Checks keep arriving (the client's 15 s consent cadence): no expiry.
    sim.run_until(Duration::from_secs(45), |_| false);
    assert!(
        !sim.b
            .events
            .iter()
            .any(|event| matches!(event, IceEvent::ConsentExpired)),
        "consent must not expire while the peer keeps checking"
    );

    // The peer's network goes away.
    sim.filter = Box::new(|_, _| false);
    assert!(
        sim.run_until(Duration::from_secs(40), |sim| {
            sim.b
                .events
                .iter()
                .any(|event| matches!(event, IceEvent::ConsentExpired))
        }),
        "the lite side notices the peer stopped checking"
    );
    sim.run_until(Duration::from_secs(30), |_| false);
    assert_eq!(
        sim.b
            .events
            .iter()
            .filter(|event| matches!(event, IceEvent::ConsentExpired))
            .count(),
        1,
        "expiry is reported once"
    );

    // The path comes back: the next consent check resumes.
    sim.filter = Box::new(|_, _| true);
    assert!(
        sim.run_until(Duration::from_secs(20), |sim| {
            sim.b
                .events
                .iter()
                .any(|event| matches!(event, IceEvent::ConsentResumed { .. }))
        }),
        "the next authenticated check resumes consent"
    );
    let silent = sim
        .b
        .events
        .iter()
        .find_map(|event| match event {
            IceEvent::ConsentResumed { silent } => Some(*silent),
            _ => None,
        })
        .unwrap();
    assert!(
        silent > Duration::from_secs(30),
        "the silence covers at least the expiry: {silent:?}"
    );
}

/// A lite restart keeps the consent clock: a peer that sent the restart
/// offer and then never checks again (no UDP on its new network) must still
/// be reported gone.
#[test]
fn a_lite_restart_without_new_checks_still_expires_consent() {
    let local: SocketAddr = "198.51.100.5:5004".parse().unwrap();
    let source: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let old = creds("srvr", "server-password-of-22char");
    let mut agent = IceAgent::new(AgentConfig::lite(old.clone()));
    agent.add_local_candidate(Candidate::host(local, 1, 65_535));
    let start = Instant::now();
    lite_check(&mut agent, start, local, source, &old, true);
    drain(&mut agent);

    let restart_at = start + Duration::from_secs(10);
    agent.handle_timeout(restart_at);
    agent.restart(creds("srv2", "server-password-2-of-22ch"));
    let deadline = agent
        .poll_timeout(restart_at)
        .expect("the consent deadline survives the restart");
    assert_eq!(deadline, start + Duration::from_secs(30));
    agent.handle_timeout(deadline + Duration::from_millis(1));
    assert!(drain(&mut agent).contains(&IceEvent::ConsentExpired));
}

/// A lite agent that never had a selection has nothing to expire.
#[test]
fn a_lite_agent_without_a_selection_never_expires_consent() {
    let mut agent = IceAgent::new(AgentConfig::lite(creds(
        "srvr",
        "server-password-of-22char",
    )));
    agent.add_local_candidate(Candidate::host(
        "198.51.100.5:5004".parse().unwrap(),
        1,
        65_535,
    ));
    let now = Instant::now();
    assert_eq!(agent.poll_timeout(now), None);
    agent.handle_timeout(now + Duration::from_secs(120));
    assert!(drain(&mut agent).is_empty());
}

/// Peers that keep the selected pair alive with Binding Indications (RFC
/// 8445 §11) rather than checks keep consent on a lite agent; an indication
/// from any other address does not.
#[test]
fn a_lite_agent_counts_indications_from_the_selected_pair_as_consent() {
    use rvoip_ice_core::stun::{StunMessage, TransactionId};
    let local: SocketAddr = "198.51.100.5:5004".parse().unwrap();
    let source: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let stranger: SocketAddr = "203.0.113.66:40000".parse().unwrap();
    let ours = creds("srvr", "server-password-of-22char");
    let mut agent = IceAgent::new(AgentConfig::lite(ours.clone()));
    agent.add_local_candidate(Candidate::host(local, 1, 65_535));
    let start = Instant::now();
    lite_check(&mut agent, start, local, source, &ours, true);
    drain(&mut agent);
    let indication =
        StunMessage::binding(MessageClass::Indication, TransactionId::random()).encode(None, true);

    // Indications from the selected peer every 15 s: consent holds.
    for step in 1..=4 {
        let at = start + Duration::from_secs(15 * step);
        agent.handle_timeout(at);
        agent.handle_packet(at, local, source, &indication).unwrap();
    }
    agent.handle_timeout(start + Duration::from_secs(80));
    assert!(drain(&mut agent).is_empty(), "indications keep consent");

    // Indications from another address do not.
    for step in 1..=4 {
        let at = start + Duration::from_secs(60 + 10 * step);
        agent
            .handle_packet(at, local, stranger, &indication)
            .unwrap();
    }
    agent.handle_timeout(start + Duration::from_secs(91));
    assert!(drain(&mut agent).contains(&IceEvent::ConsentExpired));
}

/// LOW: attributes after MESSAGE-INTEGRITY are not covered by it and are
/// ignored (RFC 8489 §14.5), FINGERPRINT excepted. An unauthenticated
/// USE-CANDIDATE appended to a real check must not nominate anything.
#[test]
fn low_attributes_after_message_integrity_are_ignored() {
    use rvoip_ice_core::stun::{Attribute, StunMessage, TransactionId};
    let local: SocketAddr = "198.51.100.5:5004".parse().unwrap();
    let source: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let server = creds("srvr", "server-password-of-22char");
    let mut agent = IceAgent::new(AgentConfig::lite(server.clone()));
    agent.add_local_candidate(Candidate::host(local, 1, 65_535));

    let mut payload = StunMessage::binding(MessageClass::Request, TransactionId::random())
        .with(Attribute::Username(format!("{}:peer", server.ufrag)))
        .with(Attribute::Priority(1_845_501_695))
        .with(Attribute::IceControlling(42))
        .encode(Some(server.pwd.as_bytes()), false);
    // USE-CANDIDATE (0x0025, no value) appended behind MESSAGE-INTEGRITY.
    payload.extend_from_slice(&[0x00, 0x25, 0x00, 0x00]);
    let length = (payload.len() - 20) as u16;
    payload[2..4].copy_from_slice(&length.to_be_bytes());

    let parsed = parse(&payload).expect("still a valid message");
    assert!(parsed.verify_integrity(server.pwd.as_bytes()));
    assert!(
        !parsed.use_candidate,
        "an attribute after MESSAGE-INTEGRITY was honoured"
    );
    agent
        .handle_packet(Instant::now(), local, source, &payload)
        .expect("valid STUN");
    assert_eq!(agent.selected_pair(), None);
}

/// LOW: a request with a comprehension-required attribute this agent does
/// not know is answered 420 with UNKNOWN-ATTRIBUTES (RFC 8489 §6.3.1).
#[test]
fn low_an_unknown_required_attribute_is_answered_420() {
    use rvoip_ice_core::stun::{Attribute, StunMessage, TransactionId};
    let local: SocketAddr = "198.51.100.5:5004".parse().unwrap();
    let source: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let server = creds("srvr", "server-password-of-22char");
    let mut agent = IceAgent::new(AgentConfig::lite(server.clone()));
    agent.add_local_candidate(Candidate::host(local, 1, 65_535));

    let check = |unknown: u16| {
        StunMessage::binding(MessageClass::Request, TransactionId::random())
            .with(Attribute::Username(format!("{}:peer", server.ufrag)))
            .with(Attribute::Priority(1_845_501_695))
            .with(Attribute::IceControlling(42))
            .with(Attribute::UseCandidate)
            .with(Attribute::Raw(unknown, vec![1, 2, 3, 4]))
            .encode(Some(server.pwd.as_bytes()), true)
    };
    agent
        .handle_packet(Instant::now(), local, source, &check(0x7F01))
        .expect("valid STUN");
    let reply = agent.poll_transmit().expect("a reply");
    let parsed = parse(&reply.payload).expect("reply parses");
    assert_eq!(parsed.class, MessageClass::ErrorResponse);
    assert_eq!(parsed.error.map(|(code, _)| code), Some(420));
    assert_eq!(agent.selected_pair(), None);

    // A comprehension-optional attribute (0x8000 and up) is just ignored.
    agent
        .handle_packet(Instant::now(), local, source, &check(0xC057))
        .expect("valid STUN");
    let reply = agent.poll_transmit().expect("a reply");
    assert_eq!(
        parse(&reply.payload).expect("reply parses").class,
        MessageClass::SuccessResponse
    );
}

/// Item 8a: every STUN message an agent sends ends with a FINGERPRINT that
/// verifies, and every connectivity check and its success response carries
/// a MESSAGE-INTEGRITY made with the right password (RFC 8445 §7.1, §7.3).
#[test]
fn low8a_everything_an_agent_sends_carries_fingerprint_and_integrity() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let mut a = Host::new(
        "a",
        "198.51.100.1:5004",
        full(IceRole::Controlling, "aaaa", 10),
    );
    let mut b = Host::new(
        "b",
        "198.51.100.2:5004",
        full(IceRole::Controlled, "bbbb", 5),
    );
    signal(&mut a, &mut b);
    let passwords = [
        ("a", a.agent.local_credentials().pwd.clone()),
        ("b", b.agent.local_credentials().pwd.clone()),
    ];
    let mut sim = Sim::new(a, b);
    // (requests, success responses, others) seen on the wire.
    let seen = Rc::new(RefCell::new((0usize, 0usize, 0usize)));
    let counted = Rc::clone(&seen);
    sim.filter = Box::new(move |sender, transmit| {
        let message = parse(&transmit.payload).expect("the agent sent valid STUN");
        assert!(
            message.has_fingerprint,
            "{sender} sent a {:?} without FINGERPRINT",
            message.class
        );
        let n = transmit.payload.len();
        assert_eq!(
            &transmit.payload[n - 8..n - 4],
            &[0x80, 0x28, 0x00, 0x04],
            "FINGERPRINT is the last attribute"
        );
        let own = &passwords
            .iter()
            .find(|(name, _)| *name == sender)
            .unwrap()
            .1;
        let peer = &passwords
            .iter()
            .find(|(name, _)| *name != sender)
            .unwrap()
            .1;
        let mut seen = counted.borrow_mut();
        match message.class {
            // A check is keyed with the password of the agent it goes to.
            MessageClass::Request => {
                assert!(
                    message.verify_integrity(peer.as_bytes()),
                    "check from {sender}"
                );
                seen.0 += 1;
            }
            // Its answer with the same key: the answering agent's own.
            MessageClass::SuccessResponse => {
                assert!(
                    message.verify_integrity(own.as_bytes()),
                    "answer from {sender}"
                );
                seen.1 += 1;
            }
            _ => seen.2 += 1,
        }
        true
    });
    assert!(
        sim.run_until(Duration::from_secs(5), |sim| {
            sim.a.agent.state() == IceState::Completed && sim.b.agent.state() == IceState::Completed
        }),
        "both agents complete"
    );
    // Keepalives and consent checks after completion are covered too.
    sim.run_until(Duration::from_secs(20), |_| false);
    let seen = seen.borrow();
    assert!(
        seen.0 >= 4 && seen.1 >= 4,
        "too little traffic checked: {seen:?}"
    );
}

/// Item 8a: a STUN message whose FINGERPRINT does not verify is dropped
/// before anything acts on it, and so is one with anything after its
/// FINGERPRINT. Neither is answered.
#[test]
fn low8a_a_bad_fingerprint_is_dropped_unanswered() {
    use rvoip_ice_core::stun::{Attribute, StunError, StunMessage, TransactionId};
    let local: SocketAddr = "198.51.100.5:5004".parse().unwrap();
    let source: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let server = creds("srvr", "server-password-of-22char");
    let mut agent = IceAgent::new(AgentConfig::lite(server.clone()));
    agent.add_local_candidate(Candidate::host(local, 1, 65_535));
    let check = || {
        StunMessage::binding(MessageClass::Request, TransactionId::random())
            .with(Attribute::Username(format!("{}:peer", server.ufrag)))
            .with(Attribute::Priority(1_845_501_695))
            .with(Attribute::IceControlling(42))
            .with(Attribute::UseCandidate)
            .encode(Some(server.pwd.as_bytes()), true)
    };

    // The CRC itself is wrong.
    let mut bad_crc = check();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0x01;
    // The CRC is intact but a byte it covers changed (the HMAC value, so
    // only the fingerprint can tell at parse time).
    let mut bad_body = check();
    let inside_hmac = bad_body.len() - 8 - 10;
    bad_body[inside_hmac] ^= 0x80;
    for (what, datagram) in [("CRC", bad_crc), ("covered byte", bad_body)] {
        assert!(
            matches!(
                agent.handle_packet(Instant::now(), local, source, &datagram),
                Err(StunError::FingerprintMismatch)
            ),
            "{what}"
        );
        assert!(agent.poll_transmit().is_none(), "{what}: it was answered");
        assert_eq!(agent.selected_pair(), None, "{what}");
    }

    // An attribute behind FINGERPRINT: the header length says it is part of
    // the message, so the message is not one FINGERPRINT ends.
    let mut trailing = check();
    trailing.extend_from_slice(&[0x00, 0x25, 0x00, 0x00]);
    let length = (trailing.len() - 20) as u16;
    trailing[2..4].copy_from_slice(&length.to_be_bytes());
    assert!(agent
        .handle_packet(Instant::now(), local, source, &trailing)
        .is_err());
    assert!(agent.poll_transmit().is_none());
    assert_eq!(agent.selected_pair(), None);

    // The untouched check is accepted, so the drops above were the damage.
    agent
        .handle_packet(Instant::now(), local, source, &check())
        .expect("valid STUN");
    let reply = agent.poll_transmit().expect("a reply");
    let parsed = parse(&reply.payload).expect("reply parses");
    assert_eq!(parsed.class, MessageClass::SuccessResponse);
    assert!(parsed.has_fingerprint && parsed.verify_integrity(server.pwd.as_bytes()));
    assert_eq!(agent.selected_pair(), Some((local, source)));
}
