//! A real registrar challenge over a private loopback socket. Lives here
//! because the registrar itself depends on the dialog crate.
use rvoip_sip_dialog::{
    api::unified::UnifiedDialogApi,
    config::DialogManagerConfig,
    transaction::transport::{TransportManager, TransportManagerConfig},
    transaction::TransactionManager,
};
use std::sync::Arc;
use tokio::time::Duration;

/// Helper to create a test dialog API
async fn create_test_dialog_api(port: u16) -> Arc<UnifiedDialogApi> {
    // Create transport config
    let transport_config = TransportManagerConfig {
        enable_udp: true,
        bind_addresses: vec![format!("127.0.0.1:{}", port).parse().unwrap()],
        enable_tcp: false,
        enable_tls: false,
        ..Default::default()
    };

    let (mut transport, transport_rx) = TransportManager::new(transport_config)
        .await
        .expect("Failed to create transport");

    // Initialize transport
    transport
        .initialize()
        .await
        .expect("Failed to initialize transport");

    let (transaction_manager, global_rx) =
        TransactionManager::with_transport_manager(transport, transport_rx, Some(100))
            .await
            .expect("Failed to create transaction manager");

    // Create dialog config
    let dialog_config = DialogManagerConfig::hybrid(format!("127.0.0.1:{}", port).parse().unwrap())
        .with_from_uri(&format!("sip:test@127.0.0.1:{}", port))
        .build();

    // Create dialog API
    let dialog_api = UnifiedDialogApi::with_global_events(
        Arc::new(transaction_manager),
        global_rx,
        dialog_config,
    )
    .await
    .expect("Failed to create dialog API");

    dialog_api
        .start()
        .await
        .expect("Failed to start dialog API");

    Arc::new(dialog_api)
}

#[tokio::test]
async fn register_with_local_registrar_receives_digest_challenge() {
    use rvoip_sip_core::{
        types::{
            header::HeaderName,
            headers::{HeaderAccess, HeaderValue},
            TypedHeader,
        },
        Message, StatusCode,
    };
    use rvoip_sip_dialog::transaction::utils::response_builders::create_response;
    use rvoip_sip_registrar::{api::ServiceMode, types::RegistrarConfig, RegistrarService};
    let registrar = RegistrarService::with_auth(
        ServiceMode::B2BUA,
        RegistrarConfig::default(),
        "rvoip.local",
    )
    .await
    .unwrap();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("sip:{}", socket.local_addr().unwrap());
    let client = create_test_dialog_api(0).await;
    let serve = async {
        let mut buf = [0; 8192];
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        let Message::Request(req) = rvoip_sip_core::parser::parse_message(&buf[..n]).unwrap()
        else {
            panic!("expected REGISTER")
        };
        assert_eq!(req.method(), rvoip_sip_core::Method::Register);
        assert!(req.raw_header_value(&HeaderName::Authorization).is_none());
        let (accepted, challenge) = registrar
            .authenticate_register("alice", None, "REGISTER", &uri)
            .await
            .unwrap();
        assert!(!accepted);
        let mut response = create_response(&req, StatusCode::Unauthorized);
        response.headers.push(TypedHeader::Other(
            HeaderName::WwwAuthenticate,
            HeaderValue::Raw(challenge.unwrap().into_bytes()),
        ));
        socket
            .send_to(&Message::Response(response).to_bytes(), from)
            .await
            .unwrap();
    };
    let register = client.send_register(
        &uri,
        "sip:alice@127.0.0.1",
        "sip:alice@127.0.0.1:6005",
        60,
        None,
    );
    let (_, response) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve, register)
    })
    .await
    .unwrap();
    let response = response.unwrap();
    assert_eq!(response.status_code(), 401);
    let challenge = response
        .raw_header_value(&HeaderName::WwwAuthenticate)
        .unwrap();
    assert!(
        challenge.contains("Digest")
            && challenge.contains("rvoip.local")
            && challenge.contains("nonce=")
    );
    client.stop().await.unwrap();
}
