//! Running under the T3rnel supervisor.
//!
//! A supervised plugin is started inside the sandbox with **no network at all**.
//! The supervisor hands it two already-connected streams at fixed descriptors,
//! named by the `T3RNEL_HOST_STREAMS` environment variable (`"<host>,<callbacks>"`):
//!
//! - the **host stream**: this plugin is the client of the core's 14 host
//!   services (http, storage, memory, auth, ...), through [`GrpcHostClient`];
//! - the **callbacks stream**: this plugin is the server of `PluginCallbacks`
//!   (health, scheduled ticks, route hits, briefing and status queries), through
//!   [`Supervised::serve`].
//!
//! The plugin has no other way to reach anything, which is the point: it can
//! only ask the core, and the core decides.
//!
//! When the variable is absent the plugin was started by hand for development,
//! [`attach`] returns `None`, and the plugin uses its file-backed development
//! host and local HTTP listener instead.

use std::os::fd::FromRawFd;
use std::sync::Arc;

use axum::Router;
use hyper_util::rt::TokioIo;
use tonic::transport::{Endpoint, Uri};

use crate::grpc::GrpcHostClient;
use crate::host::HostError;

/// Environment variable naming the two inherited descriptors.
pub const STREAMS_ENV: &str = "T3RNEL_HOST_STREAMS";

fn parse_fds(value: &str) -> Option<(i32, i32)> {
    let (host, cb) = value.split_once(',')?;
    let (host, cb): (i32, i32) = (host.trim().parse().ok()?, cb.trim().parse().ok()?);
    // 0, 1 and 2 are stdin, stdout and stderr; the two streams must be distinct.
    (host > 2 && cb > 2 && host != cb).then_some((host, cb))
}

/// The descriptors the supervisor named, if this process is supervised.
pub fn streams_from_env() -> Option<(i32, i32)> {
    parse_fds(&std::env::var(STREAMS_ENV).ok()?)
}

fn stream_on(fd: i32) -> Result<tokio::net::UnixStream, HostError> {
    // SAFETY: the supervisor placed a connected stream at this descriptor and
    // nothing else in this process owns it. It is taken exactly once.
    let std_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    std_stream
        .set_nonblocking(true)
        .map_err(|e| HostError::Refused(format!("stream {fd}: {e}")))?;
    tokio::net::UnixStream::from_std(std_stream)
        .map_err(|e| HostError::Refused(format!("stream {fd}: {e}")))
}

/// A gRPC channel over the single stream `stream` (there is no address to dial).
pub async fn channel_over(
    stream: tokio::net::UnixStream,
) -> Result<tonic::transport::Channel, HostError> {
    let slot = Arc::new(std::sync::Mutex::new(Some(stream)));
    Endpoint::try_from("http://t3rnel.host.invalid")
        .map_err(|e| HostError::Refused(format!("endpoint: {e}")))?
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let slot = slot.clone();
            async move {
                let stream = slot
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or_else(|| std::io::Error::other("the host stream was already used"))?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .map_err(|e| HostError::Refused(format!("host stream: {e}")))
}

/// A stream that tells us when the connection it carries has ended.
///
/// tonic's `serve_with_incoming` returns as soon as the incoming stream is
/// exhausted, while the connection it accepted carries on in the background. A
/// plugin whose `main` is just "serve" would then exit the moment the core
/// connected. So the server is given a stream that never ends and a shutdown
/// signal that fires when this connection is dropped, i.e. when the core has
/// closed it.
pub struct Watched {
    inner: tokio::net::UnixStream,
    closed: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for Watched {
    fn drop(&mut self) {
        if let Some(tx) = self.closed.take() {
            let _ = tx.send(());
        }
    }
}

impl tokio::io::AsyncRead for Watched {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Watched {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl tonic::transport::server::Connected for Watched {
    type ConnectInfo = ();
    fn connect_info(&self) -> Self::ConnectInfo {}
}

/// The one connection on `stream`, as a server input: the incoming stream
/// (never ends) and the shutdown future (resolves when the connection closes).
pub fn single_connection(
    stream: tokio::net::UnixStream,
) -> (
    impl tokio_stream::Stream<Item = Result<Watched, std::io::Error>>,
    impl std::future::Future<Output = ()>,
) {
    use tokio_stream::StreamExt;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let incoming = tokio_stream::once(Ok(Watched {
        inner: stream,
        closed: Some(tx),
    }))
    .chain(tokio_stream::pending());
    (incoming, async move {
        let _ = rx.await;
    })
}

/// What a supervised plugin gets.
pub struct Supervised {
    /// The host services, over the host stream.
    pub host: Arc<GrpcHostClient>,
    channel: tonic::transport::Channel,
    plugin_id: String,
    callbacks: tokio::net::UnixStream,
}

/// Take the two inherited streams, if this process is supervised.
pub async fn attach(plugin_id: &str) -> Result<Option<Supervised>, HostError> {
    let Some((host_fd, cb_fd)) = streams_from_env() else {
        return Ok(None);
    };
    let channel = channel_over(stream_on(host_fd)?).await?;
    Ok(Some(Supervised {
        host: Arc::new(GrpcHostClient::from_channel(channel.clone(), plugin_id)),
        channel,
        plugin_id: plugin_id.to_string(),
        callbacks: stream_on(cb_fd)?,
    }))
}

impl Supervised {
    /// The host-services channel, for a plugin with its own typed host client (comms).
    pub fn channel(&self) -> tonic::transport::Channel {
        self.channel.clone()
    }

    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// Serve `PluginCallbacks` for a plugin that already speaks HTTP through an
    /// axum `router`: the core's calls are handed to the same handlers the
    /// development listener uses, in-process, with no socket. Returns when the
    /// core closes the stream (it stopped the plugin).
    pub async fn serve(self, router: Router) -> Result<(), HostError> {
        crate::callbacks::serve_router(router, self.plugin_id, self.callbacks).await
    }

    /// The raw callbacks stream, for a plugin with its own typed
    /// `PluginCallbacks` implementation (comms).
    pub fn into_callbacks_stream(self) -> tokio::net::UnixStream {
        self.callbacks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_are_parsed_strictly() {
        assert_eq!(parse_fds("3,4"), Some((3, 4)));
        assert_eq!(parse_fds(" 5 , 9 "), Some((5, 9)));
        for bad in [
            "", "3", "3,", ",4", "3,3", "0,4", "1,4", "2,4", "3,2", "-1,4", "a,b", "3,4,5",
        ] {
            assert_eq!(parse_fds(bad), None, "{bad:?}");
        }
    }
}
