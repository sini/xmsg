use super::*;
use std::net::{Ipv4Addr, TcpListener, TcpStream};

#[tokio::test]
async fn g7_native_outlives_parent_browser_idle_but_not_absolute_expiry() {
    let (directory, config) = super::tests::fixture(GrantPolicy::default());
    let authority = Authority::open(directory.path(), config).unwrap();
    let owner = authority
        .login(
            "owner@example.test",
            "https://identity.example.test",
            "owner",
            None,
        )
        .unwrap();
    let native = authority.issue_native(&owner.record.record_id).unwrap();
    let idle = owner.record.idle_expires_at;
    let absolute = owner.record.absolute_expires_at;
    assert!(authority
        .admit_at(&native.handle, Carrier::Bearer, idle - 1)
        .is_ok());
    assert!(
        authority
            .admit_at(&native.handle, Carrier::Bearer, idle + 1)
            .is_ok(),
        "native admission must survive the parent's browser idle expiry"
    );
    assert!(authority
        .admit_at(&native.handle, Carrier::Bearer, absolute)
        .is_err());

    authority.edit_fixture_record(&owner.record.record_id, |parent| {
        parent.idle_expires_at = now() - 1;
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, _) = listener.accept().unwrap();
    let live = authority
        .register(
            &native.record,
            Instant::now() + Duration::from_secs(10),
            socket,
        )
        .unwrap();
    assert!(
        live.authorize_send(None, || ()).is_ok(),
        "native stream lease must survive the parent's browser idle expiry"
    );
}
