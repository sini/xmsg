//! Connection bounds for the enrollment listener. Application work has its own deadlines.

use axum::body::Body;
use futures_util::StreamExt;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::watch,
};

const HEADER_DEADLINE: Duration = Duration::from_secs(15);
const IDLE: Duration = Duration::from_secs(15);

fn transient_accept(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) || matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

pub(super) async fn accept<F>(mut next: impl FnMut() -> F) -> io::Result<(TcpStream, SocketAddr)>
where
    F: Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send,
{
    let mut backoff =
        crate::backoff::Backoff::new(Duration::from_millis(25), Duration::from_secs(1));
    loop {
        match next().await {
            Err(error) if transient_accept(&error) => {
                tracing::debug!(kind = ?error.kind(), "enrollment accept retry");
                tokio::time::sleep(backoff.delay()).await;
            }
            result => return result,
        }
    }
}

struct RequestGuard(watch::Sender<usize>);

impl RequestGuard {
    fn begin(active: watch::Sender<usize>) -> Self {
        active.send_modify(|count| *count += 1);
        Self(active)
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

async fn idle(mut active: watch::Receiver<usize>) {
    while active.wait_for(|count| *count == 0).await.is_ok() {
        match tokio::time::timeout(IDLE, active.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return,
        }
    }
}

fn idle_body(incoming: Incoming) -> Body {
    let stream = Body::new(incoming).into_data_stream();
    Body::from_stream(futures_util::stream::unfold(Some(stream), |state| async {
        let mut stream = state?;
        match tokio::time::timeout(IDLE, stream.next()).await {
            Ok(Some(item)) => Some((item, Some(stream))),
            Ok(None) => None,
            Err(_) => Some((
                Err(axum::Error::new(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "enrollment request body idle",
                ))),
                None,
            )),
        }
    }))
}

struct WriteProgress<I> {
    io: I,
    progress: watch::Sender<()>,
}

impl<I: AsyncRead + Unpin> AsyncRead for WriteProgress<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for WriteProgress<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.progress.send_replace(());
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

pub(super) async fn serve(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    router: axum::Router,
    peer: super::Peer,
) {
    use tower::ServiceExt;

    let (active, requests) = watch::channel(0);
    let handler = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
        let guard = RequestGuard::begin(active.clone());
        let mut request = request.map(idle_body);
        request.extensions_mut().insert(peer.clone());
        let router = router.clone();
        async move {
            let _guard = guard;
            router.oneshot(request).await
        }
    });
    let (progress, mut writes) = watch::channel(());
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_DEADLINE);
    let connection =
        builder.serve_connection(TokioIo::new(WriteProgress { io, progress }), handler);
    tokio::pin!(connection);
    tokio::select! {
        biased;
        _ = &mut connection => return,
        () = idle(requests) => connection.as_mut().graceful_shutdown(),
    }
    // Finish writing a response already in flight as long as the transport is making progress.
    loop {
        tokio::select! {
            biased;
            _ = &mut connection => return,
            result = tokio::time::timeout(IDLE, writes.changed()) => {
                if !matches!(result, Ok(Ok(()))) {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Bytes, routing::post, Router};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn connection(router: Router) -> (DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(serve(
            server,
            router,
            super::super::Peer {
                ip: std::net::Ipv4Addr::LOCALHOST.into(),
                certificates: Vec::new(),
            },
        ));
        (client, task)
    }

    #[tokio::test(start_paused = true)]
    async fn listener_releases_idle_connections_and_preserves_progressing_requests() {
        let (_client, task) = connection(Router::new());
        tokio::time::timeout(IDLE + Duration::from_secs(1), task)
            .await
            .expect("idle protocol detection retained the connection")
            .unwrap();

        let (mut client, task) = connection(Router::new());
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(HEADER_DEADLINE / 2).await;
        client.write_all(b"Host: fixture\r\n").await.unwrap();
        tokio::time::advance(HEADER_DEADLINE / 2 + Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("header progress reset its total deadline")
            .unwrap();

        let started = Arc::new(tokio::sync::Notify::new());
        let resume = Arc::new(tokio::sync::Notify::new());
        let router = Router::new().route(
            "/",
            post({
                let started = started.clone();
                let resume = resume.clone();
                move |body: Bytes| async move {
                    assert_eq!(&body[..], b"abc");
                    started.notify_one();
                    resume.notified().await;
                    "finished"
                }
            }),
        );
        let (mut client, task) = connection(router);
        client
            .write_all(b"POST / HTTP/1.1\r\nHost: fixture\r\nContent-Length: 3\r\nConnection: close\r\n\r\na")
            .await
            .unwrap();
        tokio::task::yield_now().await;
        for chunk in [b"b", b"c"] {
            tokio::time::advance(IDLE * 3 / 4).await;
            client.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .expect("progressing body did not reach the handler");
        tokio::time::advance(IDLE * 3).await;
        assert!(
            !task.is_finished(),
            "active application request was cut off"
        );
        resume.notify_one();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(response.ends_with("finished"), "{response}");
        task.await.unwrap();

        let (mut client, task) = connection(Router::new().route("/", post(|_: Bytes| async {})));
        client
            .write_all(b"POST / HTTP/1.1\r\nHost: fixture\r\nContent-Length: 2\r\nConnection: close\r\n\r\na")
            .await
            .unwrap();
        tokio::time::timeout(IDLE * 2 + Duration::from_secs(1), task)
            .await
            .expect("stalled body retained the connection")
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn listener_retries_transient_accept_errors_with_backoff() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut attempts = 0;
        let start = tokio::time::Instant::now();
        let listener = &listener;
        accept(|| {
            attempts += 1;
            let transient = attempts < 3;
            async move {
                if transient {
                    return Err(io::Error::from_raw_os_error(libc::EMFILE));
                }
                listener.accept().await
            }
        })
        .await
        .unwrap();
        assert_eq!(attempts, 3);
        assert!((Duration::from_millis(37)..=Duration::from_millis(75)).contains(&start.elapsed()));

        let error = accept(|| async { Err(io::Error::from(io::ErrorKind::InvalidInput)) })
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
