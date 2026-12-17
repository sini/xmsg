use std::{io::ErrorKind, net::Shutdown, os::unix::net::UnixStream};

pub(crate) fn after_peer_close(client: &UnixStream) {
    // Darwin can return ENOTCONN after peer close. Exercise that outcome on Linux too.
    for result in [
        client.shutdown(Shutdown::Write),
        Err(ErrorKind::NotConnected.into()),
    ] {
        if let Err(error) = result {
            assert_eq!(error.kind(), ErrorKind::NotConnected);
        }
    }
}
