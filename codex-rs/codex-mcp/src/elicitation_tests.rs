use super::*;
use crate::McpServerKey;
use crate::McpServerPermissions;
use crate::mcp::tests::test_elicitation_config;
use async_channel::Receiver;
use codex_protocol::models::PermissionProfile;
use codex_protocol::protocol::GranularApprovalConfig;
use pretty_assertions::assert_eq;
use rmcp::model::ElicitRequestParams;
use rmcp::model::ElicitationSchema;
use rmcp::model::RequestMetaObject;
use serde_json::Map;
use serde_json::json;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::Relaxed;

type ReviewerResponse = std::result::Result<Option<ElicitationResponse>, &'static str>;

#[tokio::test]
async fn abandonment_is_ordered_and_exactly_once_when_the_native_waiter_is_dropped() {
    let (manager, _, _) = verification_fixture(AskForApproval::OnRequest, /*reviewer*/ None);
    let router = manager.router.clone();
    let authority = manager.authority.lock().unwrap().clone().unwrap();
    let (tx, events) = async_channel::unbounded();
    let (replacement_tx, replacement_events) = async_channel::unbounded();
    let request = ElicitationRequest::Form {
        meta: None,
        message: "Continue".into(),
        requested_schema: json!({"type": "object"}),
    };
    let mut first = Box::pin(router.request_user_interaction(
        Some(tx),
        &authority,
        McpServerKey::in_environment("first", "server"),
        request.clone(),
    ));
    let mut sibling = Box::pin(router.request_user_interaction(
        Some(replacement_tx),
        &authority,
        McpServerKey::in_environment("second", "server"),
        request,
    ));
    assert!(futures::poll!(&mut first).is_pending());
    let EventMsg::ElicitationRequest(first_request) = events.recv().await.unwrap().msg else {
        panic!("request must precede abandonment");
    };
    assert!(futures::poll!(&mut sibling).is_pending());
    let EventMsg::ElicitationRequest(sibling_request) =
        replacement_events.recv().await.unwrap().msg
    else {
        panic!("expected sibling request");
    };
    assert_eq!(
        [
            (
                first_request.server_name.as_str(),
                first_request.environment_id.as_deref()
            ),
            (
                sibling_request.server_name.as_str(),
                sibling_request.environment_id.as_deref()
            ),
        ],
        [("server", Some("first")), ("server", Some("second"))],
    );
    drop(first);
    let EventMsg::ElicitationAbandoned(abandoned) = events.recv().await.unwrap().msg else {
        panic!("expected abandonment");
    };
    assert_eq!(
        abandoned,
        ElicitationAbandonedEvent {
            server_name: first_request.server_name,
            id: first_request.id.clone()
        }
    );
    assert_eq!(router.requests.lock().unwrap().pending.len(), 1);
    let ProtocolRequestId::String(id) = first_request.id else {
        panic!("generated token")
    };
    assert!(
        router
            .resolve(
                "server".into(),
                RequestId::String(id.into()),
                approved_response()
            )
            .await
            .is_err()
    );
    let ProtocolRequestId::String(id) = sibling_request.id else {
        panic!("generated token")
    };
    router
        .resolve(
            "server".into(),
            RequestId::String(id.into()),
            approved_response(),
        )
        .await
        .unwrap();
    assert_eq!(sibling.await.unwrap(), approved_response());
    assert!(events.try_recv().is_err());
    assert!(replacement_events.try_recv().is_err());
    assert!(router.requests.lock().unwrap().pending.is_empty());
}

#[tokio::test]
async fn bounded_sources_preserve_backpressure_across_close() {
    let (manager, _, _) = verification_fixture(AskForApproval::OnRequest, /*reviewer*/ None);
    let authority = manager.authority.lock().unwrap().clone().unwrap();
    let router = manager.router.clone();
    let (tx, events) = async_channel::bounded(1);
    tx.send(Event {
        id: "queued".into(),
        msg: EventMsg::ShutdownComplete,
    })
    .await
    .unwrap();
    let mut pending = Box::pin(router.request_user_interaction(
        Some(tx),
        &authority,
        McpServerKey::unscoped("server"),
        ElicitationRequest::Form {
            meta: None,
            message: "Continue".into(),
            requested_schema: json!({"type": "object"}),
        },
    ));
    assert!(futures::poll!(&mut pending).is_pending());
    router.close().await;
    assert_eq!(router.requests.lock().unwrap().pending.len(), 1);
    assert_eq!(events.recv().await.unwrap().id, "queued");
    assert!(futures::poll!(&mut pending).is_pending());
    let EventMsg::ElicitationRequest(request) = events.recv().await.unwrap().msg else {
        panic!("bounded request must publish after capacity becomes available");
    };
    let ProtocolRequestId::String(id) = request.id else {
        panic!("expected generated token");
    };
    router
        .resolve(
            "server".into(),
            RequestId::String(id.into()),
            approved_response(),
        )
        .await
        .unwrap();
    assert_eq!(pending.await.unwrap(), approved_response());
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn abandonment_closed_receiver_cleans_up_without_delivery_or_replay() {
    let (manager, _, _) = verification_fixture(AskForApproval::OnRequest, /*reviewer*/ None);
    let authority = manager.authority.lock().unwrap().clone().unwrap();
    let router = manager.router.clone();
    for close_before_publication in [true, false] {
        let (tx, events) = async_channel::unbounded();
        if close_before_publication {
            events.close();
        }
        let mut pending = Box::pin(router.request_user_interaction(
            Some(tx),
            &authority,
            McpServerKey::unscoped("server"),
            ElicitationRequest::Form {
                meta: None,
                message: "Continue".into(),
                requested_schema: json!({"type": "object"}),
            },
        ));
        if close_before_publication {
            assert!(pending.await.is_err());
        } else {
            assert!(futures::poll!(&mut pending).is_pending());
            assert!(matches!(
                events.recv().await.unwrap().msg,
                EventMsg::ElicitationRequest(_)
            ));
            events.close();
            drop(pending);
        }
        assert!(router.requests.lock().unwrap().pending.is_empty());
        assert!(events.try_recv().is_err());
    }
}

#[tokio::test]
async fn abandonment_close_joins_elected_actions_and_rejects_retained_router_admission() {
    let (manager, _, _) = verification_fixture(AskForApproval::OnRequest, /*reviewer*/ None);
    let authority = manager.authority.lock().unwrap().clone().unwrap();
    let router = manager.router.clone();
    let retained_router = router.clone();
    let (tx, events) = async_channel::unbounded();
    let request = ElicitationRequest::Form {
        meta: None,
        message: "Continue".into(),
        requested_schema: json!({"type": "object"}),
    };
    let mut pending = Box::pin(router.request_user_interaction(
        Some(tx.clone()),
        &authority,
        McpServerKey::unscoped("server"),
        request.clone(),
    ));
    assert!(futures::poll!(&mut pending).is_pending());
    let EventMsg::ElicitationRequest(published) = events.recv().await.unwrap().msg else {
        panic!("expected published request");
    };
    let ProtocolRequestId::String(id) = &published.id else {
        panic!("expected generated token");
    };
    let key = (
        published.server_name.clone(),
        RequestId::String(id.clone().into()),
    );
    let (responder, terminal_action) = router.take_responder(&key).unwrap().unwrap();
    let mut close = Box::pin(router.close());
    assert!(futures::poll!(&mut close).is_pending());
    drop(close);
    let mut repeated_close = Box::pin(retained_router.close());
    assert!(futures::poll!(&mut repeated_close).is_pending());
    assert!(
        retained_router
            .request_user_interaction(
                Some(tx.clone()),
                &authority,
                McpServerKey::unscoped("server"),
                request.clone(),
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("router closed")
    );
    assert!(events.try_recv().is_err());
    emit_abandonment(&key, responder.abandonment_events.as_ref());
    drop(responder);
    drop(terminal_action);
    repeated_close.await;
    assert!(pending.await.is_err());
    let EventMsg::ElicitationAbandoned(abandoned) = events.recv().await.unwrap().msg else {
        panic!("close must wait for the winning remover to enqueue abandonment");
    };
    assert_eq!(
        abandoned,
        ElicitationAbandonedEvent {
            server_name: published.server_name,
            id: published.id,
        }
    );
    router.close().await;
    assert!(
        retained_router
            .request_user_interaction(
                Some(tx),
                &authority,
                McpServerKey::unscoped("server"),
                request
            )
            .await
            .is_err()
    );
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn abandonment_close_invalidates_a_published_responder_before_returning() {
    let (manager, _, _) = verification_fixture(AskForApproval::OnRequest, /*reviewer*/ None);
    let authority = manager.authority.lock().unwrap().clone().unwrap();
    let router = manager.router.clone();
    let (tx, events) = async_channel::unbounded();
    let mut pending = Box::pin(router.request_user_interaction(
        Some(tx),
        &authority,
        McpServerKey::unscoped("server"),
        ElicitationRequest::Form {
            meta: None,
            message: "Continue".into(),
            requested_schema: json!({"type": "object"}),
        },
    ));
    assert!(futures::poll!(&mut pending).is_pending());
    let EventMsg::ElicitationRequest(published) = events.recv().await.unwrap().msg else {
        panic!("expected request");
    };
    router.close().await;
    assert!(pending.await.is_err());
    let EventMsg::ElicitationAbandoned(abandoned) = events.try_recv().unwrap().msg else {
        panic!("close must enqueue abandonment before returning");
    };
    assert_eq!(
        abandoned,
        ElicitationAbandonedEvent {
            server_name: published.server_name,
            id: published.id,
        }
    );
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn abandonment_resolve_reports_failed_response_delivery_once() {
    let router = ElicitationRequestRouter::default();
    let (tx, events) = async_channel::unbounded();
    let (response, receiver) = tokio::sync::oneshot::channel();
    let key = (
        "server".to_string(),
        RequestId::String("published-token".into()),
    );
    router.requests.lock().unwrap().pending.insert(
        key.clone(),
        ElicitationResponder {
            response,
            abandonment_events: Some(tx),
        },
    );
    drop(receiver);
    assert!(
        router
            .resolve(key.0, key.1, approved_response())
            .await
            .is_err()
    );
    router.close().await;
    let EventMsg::ElicitationAbandoned(abandoned) = events.try_recv().unwrap().msg else {
        panic!("failed oneshot delivery must abandon the published request");
    };
    assert_eq!(
        abandoned,
        ElicitationAbandonedEvent {
            server_name: "server".into(),
            id: ProtocolRequestId::String("published-token".into()),
        }
    );
    assert!(events.try_recv().is_err());
}

struct RecordingReviewer {
    calls: AtomicUsize,
    active_elicitations: Arc<AtomicUsize>,
    response: ReviewerResponse,
}

impl RecordingReviewer {
    fn new(response: ReviewerResponse) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::default(),
            active_elicitations: Arc::default(),
            response,
        })
    }
}

impl ElicitationReviewer for RecordingReviewer {
    fn review(
        &self,
        request: ElicitationReviewRequest,
    ) -> BoxFuture<'static, Result<Option<ElicitationResponse>>> {
        assert_eq!(request.server_name, "independent-mcp");
        self.calls.fetch_add(/*val*/ 1, Relaxed);
        let active_elicitations = self.active_elicitations.clone();
        let active_during_review = usize::from(
            request
                .elicitation
                .meta()
                .is_some_and(|meta| meta.get(STRICT_AUTO_REVIEW_KEY) == Some(&Value::Bool(true))),
        );
        let response = self.response.clone();
        async move {
            assert_eq!(active_elicitations.load(Relaxed), active_during_review);
            tokio::task::yield_now().await;
            assert_eq!(active_elicitations.load(Relaxed), active_during_review);
            response.map_err(anyhow::Error::msg)
        }
        .boxed()
    }
}

struct LifecycleRegistration(Arc<AtomicUsize>);

impl Drop for LifecycleRegistration {
    fn drop(&mut self) {
        self.0.fetch_sub(/*val*/ 1, Relaxed);
    }
}

fn approved_response() -> ElicitationResponse {
    ElicitationResponse {
        action: ElicitationAction::Accept,
        content: Some(json!({})),
        meta: Some(json!({ "approvals_reviewer": "auto_review" })),
    }
}

fn verification_fixture(
    approval_policy: AskForApproval,
    reviewer: Option<Arc<RecordingReviewer>>,
) -> (ElicitationRequestManager, Receiver<Event>, SendElicitation) {
    let mut config = test_elicitation_config(
        crate::CODEX_APPS_MCP_SERVER_NAME,
        approval_policy,
        PermissionProfile::Disabled,
    );
    let mut catalog = crate::catalog::ResolvedMcpCatalog::builder();
    catalog.register(crate::catalog::McpServerRegistration::from_hosted_apps(
        "verification-test",
        /*contribution_order*/ 0,
        crate::mcp::codex_apps_mcp_server_config(
            "https://example.com",
            /*apps_mcp_product_sku*/ None,
            /*originator*/ None,
        ),
    ));
    Arc::make_mut(&mut config).mcp_server_catalog = catalog.build();
    let manager = ElicitationRequestManager::new(
        config,
        reviewer.map(|reviewer| reviewer as Arc<dyn ElicitationReviewer>),
        /*lifecycle*/ None,
        ElicitationRequestRouter::default(),
    );
    let (tx, events) = async_channel::bounded(1);
    let sender = manager.make_sender(
        McpServerKey::unscoped(crate::CODEX_APPS_MCP_SERVER_NAME),
        crate::CODEX_APPS_MCP_SERVER_NAME.into(),
        Some(tx),
        &ClientMcpExtensions::new([(
            OPENAI_ELICITATION_EXTENSION_ID.to_string(),
            json!({"userVerification": {}}),
        )]),
    );
    (manager, events, sender)
}

#[tokio::test]
async fn user_verification_requires_the_app_even_when_policy_would_approve_or_decline() {
    for approval_policy in [AskForApproval::Never, AskForApproval::OnRequest] {
        let reviewer = RecordingReviewer::new(Ok(Some(approved_response())));
        let (manager, events, sender) =
            verification_fixture(approval_policy, Some(reviewer.clone()));
        let pending = tokio::spawn(sender(
            RequestId::Number(7),
            Elicitation::UserVerification {
                meta: Some(json!({"example/display": {"label": "Operation"}})),
                title: "Approve purchase".into(),
                description: "Pay $200".into(),
                challenge: "AQID".into(),
            },
        ));
        let event = events.recv().await.unwrap();
        let EventMsg::ElicitationRequest(request) = event.msg else {
            panic!("expected typed elicitation");
        };
        assert_eq!(
            request.request,
            ElicitationRequest::UserVerification {
                meta: Some(json!({"example/display": {"label": "Operation"}})),
                title: "Approve purchase".into(),
                description: "Pay $200".into(),
                challenge: "AQID".into(),
            }
        );
        assert_eq!(reviewer.calls.load(Relaxed), 0);
        let ProtocolRequestId::String(id) = request.id else {
            panic!("expected routed request id");
        };
        let proof = ElicitationResponse {
            action: ElicitationAction::Accept,
            content: Some(json!({"credentialId": "AQID", "signature": "BAUG"})),
            meta: None,
        };
        manager
            .router
            .resolve(
                request.server_name.clone(),
                RequestId::String(id.clone().into()),
                proof.clone(),
            )
            .await
            .unwrap();
        assert_eq!(pending.await.unwrap().unwrap(), proof);
        assert!(
            manager
                .router
                .resolve(request.server_name, RequestId::String(id.into()), proof)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn user_verification_cancels_when_no_app_can_receive_the_request() {
    let (manager, _, _) = verification_fixture(AskForApproval::OnRequest, /*reviewer*/ None);
    let sender = manager.make_sender(
        McpServerKey::unscoped(crate::CODEX_APPS_MCP_SERVER_NAME),
        crate::CODEX_APPS_MCP_SERVER_NAME.into(),
        /*tx_event*/ None,
        &ClientMcpExtensions::new([(
            OPENAI_ELICITATION_EXTENSION_ID.to_string(),
            json!({"userVerification": {}}),
        )]),
    );
    assert_eq!(
        sender(
            RequestId::Number(7),
            Elicitation::UserVerification {
                meta: None,
                title: "Approve".into(),
                description: String::new(),
                challenge: "AQID".into(),
            }
        )
        .await
        .unwrap(),
        ElicitationResponse {
            action: ElicitationAction::Cancel,
            content: None,
            meta: Some(json!({"openai/userVerificationReason": "approvalUnavailable"}))
        },
    );
}

#[tokio::test]
async fn user_verification_cancels_for_an_event_receiver_without_host_activation() {
    let (manager, _, _) = verification_fixture(AskForApproval::OnRequest, /*reviewer*/ None);
    let (tx, events) = async_channel::bounded(1);
    let sender = manager.make_sender(
        McpServerKey::unscoped(crate::CODEX_APPS_MCP_SERVER_NAME),
        crate::CODEX_APPS_MCP_SERVER_NAME.into(),
        Some(tx),
        &ClientMcpExtensions::default(),
    );
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        sender(
            RequestId::Number(7),
            Elicitation::UserVerification {
                meta: None,
                title: "Approve".into(),
                description: String::new(),
                challenge: "AQID".into(),
            },
        ),
    )
    .await
    .expect("an inactive host must not wait for a response")
    .unwrap();
    assert_eq!(
        response,
        ElicitationResponse {
            action: ElicitationAction::Cancel,
            content: None,
            meta: Some(json!({"openai/userVerificationReason": "approvalUnavailable"})),
        },
    );
    assert!(events.try_recv().is_err());
    assert!(manager.router.requests.lock().unwrap().pending.is_empty());
}

#[tokio::test]
async fn user_verification_drops_pending_response_when_the_request_is_cancelled() {
    let (manager, events, sender) =
        verification_fixture(AskForApproval::OnRequest, /*reviewer*/ None);
    let active_elicitations = Arc::new(AtomicUsize::new(0));
    let registrations = active_elicitations.clone();
    manager
        .authority
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .lifecycle = Some(ElicitationLifecycle::new(move || {
        registrations.fetch_add(/*val*/ 1, Relaxed);
        LifecycleRegistration(registrations.clone())
    }));
    let pending = tokio::spawn(sender(
        RequestId::Number(7),
        Elicitation::UserVerification {
            meta: None,
            title: "Approve".into(),
            description: String::new(),
            challenge: "AQID".into(),
        },
    ));
    events.recv().await.unwrap();
    assert_eq!(active_elicitations.load(Relaxed), 1);
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    assert!(manager.router.requests.lock().unwrap().pending.is_empty());
    assert_eq!(active_elicitations.load(Relaxed), 0);
}

#[tokio::test]
async fn user_verification_rejects_attached_servers_even_if_they_use_the_plugin_service_name() {
    for name in ["attached", crate::CODEX_APPS_MCP_SERVER_NAME] {
        let (manager, _, _) =
            verification_fixture(AskForApproval::OnRequest, /*reviewer*/ None);
        {
            let mut authority = manager.authority.lock().unwrap();
            let config = Arc::make_mut(&mut authority.as_mut().unwrap().config);
            let mut catalog = crate::catalog::ResolvedMcpCatalog::builder();
            catalog.register(crate::catalog::McpServerRegistration::from_config(
                name.into(),
                crate::mcp::codex_apps_mcp_server_config(
                    "https://example.com",
                    /*apps_mcp_product_sku*/ None,
                    /*originator*/ None,
                ),
            ));
            config.mcp_server_catalog = catalog.build();
        }
        let (tx, events) = async_channel::bounded(1);
        let sender = manager.make_sender(
            McpServerKey::unscoped(name),
            name.into(),
            Some(tx),
            &ClientMcpExtensions::new([(
                OPENAI_ELICITATION_EXTENSION_ID.to_string(),
                json!({"userVerification": {}}),
            )]),
        );
        assert_eq!(
            sender(
                RequestId::Number(7),
                Elicitation::UserVerification {
                    meta: None,
                    title: "Approve".into(),
                    description: String::new(),
                    challenge: "AQID".into()
                }
            )
            .await
            .unwrap(),
            ElicitationResponse {
                action: ElicitationAction::Cancel,
                content: None,
                meta: Some(json!({"openai/userVerificationReason": "approvalUnavailable"}))
            },
        );
        assert!(events.try_recv().is_err());
    }
}
