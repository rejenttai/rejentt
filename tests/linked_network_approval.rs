#![cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]

// A separate integration-test crate links the ordinary feature-built library,
// not its cfg(test) Core. The fixed probe creates no native process or socket.
use rejentt::frontend::network_approval_qualification::{
    ControlledApprovalProbe, NetworkApprovalProtocol, NetworkApprovalResponseError,
};
use uuid::Uuid;

#[test]
fn linked_core_reviewer_delivers_only_the_exact_one_shot() {
    for approved in [false, true] {
        let mut host = ControlledApprovalProbe::start().unwrap();
        let request = host.take_pending().unwrap();
        let view = request.view();
        let identity = view.identity;
        assert_eq!(
            (
                identity.session_id,
                identity.current_task,
                identity.current_turn
            ),
            host.context()
        );
        assert_eq!(
            (identity.origin_task, identity.origin_turn),
            (identity.current_task, identity.current_turn)
        );
        assert_eq!(view.host, "example.invalid");
        assert_eq!(view.protocol, NetworkApprovalProtocol::HttpsConnect);
        assert_eq!(view.port, 443);
        assert!(request.is_live());
        assert!(!format!("{view:?}").contains("execution_id"));
        request.respond(identity, approved).unwrap();
        assert_eq!(host.finish().unwrap(), approved);
    }
}

#[test]
fn linked_core_reviewer_wrong_nonce_or_dropped_handle_is_denied() {
    let mut host = ControlledApprovalProbe::start().unwrap();
    let request = host.take_pending().unwrap();
    let mut wrong = request.view().identity;
    wrong.request_id = Uuid::new_v4();
    assert_eq!(
        request.respond(wrong, true),
        Err(NetworkApprovalResponseError::WrongRequest),
    );
    assert!(!host.finish().unwrap());

    let mut host = ControlledApprovalProbe::start().unwrap();
    let request = host.take_pending().unwrap();
    drop(request);
    assert!(!host.finish().unwrap());

    let mut host = ControlledApprovalProbe::start().unwrap();
    let request = host.take_pending().unwrap();
    let identity = request.view().identity;
    drop(host);
    assert_eq!(
        request.respond(identity, true),
        Err(NetworkApprovalResponseError::ExpiredOrRevoked)
    );
}
