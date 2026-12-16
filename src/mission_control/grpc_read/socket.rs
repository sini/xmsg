use std::{
    io,
    net::TcpStream,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tonic::transport::server::Connected;

pub(super) struct Socket(tokio::net::TcpStream, Arc<TcpStream>);

impl Socket {
    pub(super) fn new(tcp: tokio::net::TcpStream) -> io::Result<Self> {
        let tcp = tcp.into_std()?;
        Ok(Self(
            tokio::net::TcpStream::from_std(tcp.try_clone()?)?,
            Arc::new(tcp),
        ))
    }
}
impl Connected for Socket {
    type ConnectInfo = Arc<TcpStream>;
    fn connect_info(&self) -> Self::ConnectInfo {
        self.1.clone()
    }
}
impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
