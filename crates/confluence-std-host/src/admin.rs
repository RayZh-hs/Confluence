//! Portable owner-only Unix domain `AdminSocket` server (`feature = "admin-local"`).
//!
//! Enforces mode `0600`, verifies `peer_cred()?.uid() == socket_metadata.uid()` with zero `unsafe`,
//! bounds lines to `1024 B`, enforces `2 s` monotonic [`Clock`] timeouts, dispatches Core lifecycle
//! commands + [`crate::registry::AdminRegistry`] custom commands, and returns `ERR <static_code>`
//! without echoing untrusted input.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use confluence_core::runtime::{Clock, Runtime};
use confluence_std_util::time::with_clock_timeout;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};

use crate::error::HostError;
use crate::registry::{AdminContext, AdminRegistry, dispatch_admin_command};

/// Maximum permitted length of a single incoming admin command line in bytes (excluding `\n`).
pub const MAX_ADMIN_LINE_BYTES: usize = 1024;

/// Monotonic timeout applied to reading/writing each admin command frame (`2 s`).
pub const ADMIN_CMD_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum number of simultaneously connected local admin clients.
pub const MAX_ADMIN_CLIENTS: usize = 16;

const ADMIN_ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(10);
const MAX_CLIENT_RESPONSE_BYTES: usize = 1024 * 1024;

/// Stoppable handle for a running owner-only Unix domain `AdminSocket` server.
///
/// Unlinks the socket path cleanly on [`Self::shutdown`] or [`Drop`].
pub struct AdminServerHandle {
    path: PathBuf,
    unlinked: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    stopped_rx: watch::Receiver<bool>,
}

impl AdminServerHandle {
    /// Returns the filesystem path of the bound Unix domain socket.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stops accepting new admin connections, waits for the accept loop to exit, and unlinks the
    /// socket path cleanly.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let mut rx = self.stopped_rx.clone();
        if !*rx.borrow_and_update() {
            while rx.changed().await.is_ok() {
                if *rx.borrow_and_update() {
                    break;
                }
            }
        }
        self.unlink_once();
    }

    fn unlink_once(&self) {
        if !self.unlinked.swap(true, Ordering::AcqRel) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Drop for AdminServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.unlink_once();
    }
}

impl fmt::Debug for AdminServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminServerHandle")
            .field("path", &self.path)
            .finish()
    }
}

/// Binds an owner-only `0600` Unix domain `AdminSocket` at `path` and spawns the command loop
/// on `runtime.spawner`.
pub fn bind_admin_socket(
    path: PathBuf,
    ctx: Arc<AdminContext>,
    registry: Arc<AdminRegistry>,
    runtime: Runtime,
) -> Result<AdminServerHandle, HostError> {
    if path.as_os_str().is_empty() {
        return Err(HostError::Io {
            context: "binding admin unix socket",
            path: Some(path),
            source: io::Error::new(io::ErrorKind::InvalidInput, "admin socket path is empty"),
        });
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| HostError::Io {
            context: "creating admin socket parent directory",
            path: Some(parent.to_path_buf()),
            source,
        })?;
    }

    let listener = UnixListener::bind(&path).map_err(|source| HostError::Io {
        context: "binding admin unix socket",
        path: Some(path.clone()),
        source,
    })?;

    if let Err(source) = fs::set_permissions(&path, Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = fs::remove_file(&path);
        return Err(HostError::Io {
            context: "setting 0600 permissions on admin unix socket",
            path: Some(path),
            source,
        });
    }

    let owner_uid = match fs::metadata(&path) {
        Ok(meta) => meta.uid(),
        Err(source) => {
            drop(listener);
            let _ = fs::remove_file(&path);
            return Err(HostError::Io {
                context: "reading admin unix socket metadata",
                path: Some(path),
                source,
            });
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (stopped_tx, stopped_rx) = watch::channel(false);
    let client_sem = Arc::new(Semaphore::new(MAX_ADMIN_CLIENTS));

    let spawner = Arc::clone(&runtime.spawner);
    spawner.spawn(Box::pin(async move {
        run_admin_accept_loop(
            listener,
            owner_uid,
            ctx,
            registry,
            runtime,
            client_sem,
            shutdown_rx,
            stopped_tx,
        )
        .await;
    }));

    Ok(AdminServerHandle {
        path,
        unlinked: Arc::new(AtomicBool::new(false)),
        shutdown_tx,
        stopped_rx,
    })
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

enum Either2<A, B> {
    First(A),
    Second(B),
}

async fn race2_biased<A, B, FA, FB>(first: FA, second: FB) -> Either2<A, B>
where
    FA: Future<Output = A>,
    FB: Future<Output = B>,
{
    let mut first = pin!(first);
    let mut second = pin!(second);
    poll_fn(|cx| {
        if let Poll::Ready(v) = first.as_mut().poll(cx) {
            return Poll::Ready(Either2::First(v));
        }
        if let Poll::Ready(v) = second.as_mut().poll(cx) {
            return Poll::Ready(Either2::Second(v));
        }
        Poll::Pending
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_admin_accept_loop(
    listener: UnixListener,
    owner_uid: u32,
    ctx: Arc<AdminContext>,
    registry: Arc<AdminRegistry>,
    runtime: Runtime,
    client_sem: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
    stopped_tx: watch::Sender<bool>,
) {
    loop {
        if *shutdown_rx.borrow_and_update() {
            break;
        }

        let accepted = match race2_biased(wait_shutdown(&mut shutdown_rx), listener.accept()).await
        {
            Either2::First(()) => break,
            Either2::Second(res) => res,
        };

        let (stream, _addr) = match accepted {
            Ok(pair) => pair,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(_) => {
                match race2_biased(
                    wait_shutdown(&mut shutdown_rx),
                    runtime.clock.sleep(ADMIN_ACCEPT_ERROR_BACKOFF),
                )
                .await
                {
                    Either2::First(()) => break,
                    Either2::Second(()) => continue,
                }
            }
        };

        // Fail-closed owner UID verification via kernel peer credentials (zero unsafe).
        let peer_uid = match stream.peer_cred() {
            Ok(cred) => cred.uid(),
            Err(_) => {
                tracing::warn!("rejected admin connection: unable to inspect peer_cred");
                drop(stream);
                continue;
            }
        };
        if peer_uid != owner_uid {
            tracing::warn!("rejected admin connection: peer uid mismatch");
            drop(stream);
            continue;
        }

        let Ok(permit) = Arc::clone(&client_sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };

        let task_ctx = Arc::clone(&ctx);
        let task_reg = Arc::clone(&registry);
        let task_clock = Arc::clone(&runtime.clock);
        let task_shutdown = shutdown_rx.clone();
        runtime.spawner.spawn(Box::pin(async move {
            let _permit = permit;
            serve_admin_client(stream, task_ctx, task_reg, task_clock, task_shutdown).await;
        }));
    }

    drop(listener);
    let _ = stopped_tx.send(true);
}

enum LineRead {
    Line(Vec<u8>),
    TooLong,
    Timeout,
    Eof,
    Closed,
}

async fn read_bounded_line(
    stream: &mut UnixStream,
    buf: &mut Vec<u8>,
    clock: &dyn Clock,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> LineRead {
    let deadline = clock.now().saturating_add(ADMIN_CMD_TIMEOUT);
    let mut tmp = [0u8; 512];

    loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if pos > MAX_ADMIN_LINE_BYTES {
                buf.clear();
                return LineRead::TooLong;
            }
            let mut line = buf[..pos].to_vec();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            buf.drain(..=pos);
            return LineRead::Line(line);
        }

        if buf.len() > MAX_ADMIN_LINE_BYTES {
            buf.clear();
            return LineRead::TooLong;
        }

        let remaining_budget = deadline.saturating_duration_since(clock.now());
        if remaining_budget.is_zero() {
            return LineRead::Timeout;
        }

        let remaining_bytes = (MAX_ADMIN_LINE_BYTES + 1).saturating_sub(buf.len());
        let to_read = remaining_bytes.min(tmp.len());

        let evt = match race2_biased(
            wait_shutdown(shutdown_rx),
            with_clock_timeout(clock, remaining_budget, stream.read(&mut tmp[..to_read])),
        )
        .await
        {
            Either2::First(()) => return LineRead::Closed,
            Either2::Second(res) => res,
        };

        match evt {
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return LineRead::Eof;
                }
                return LineRead::Timeout;
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return LineRead::Closed,
            Err(_) => return LineRead::Timeout,
        }
    }
}

async fn write_response(stream: &mut UnixStream, clock: &dyn Clock, response: &str) -> bool {
    let mut framed = String::with_capacity(response.len() + 1);
    framed.push_str(response);
    if !framed.ends_with('\n') {
        framed.push('\n');
    }
    matches!(
        with_clock_timeout(
            clock,
            ADMIN_CMD_TIMEOUT,
            stream.write_all(framed.as_bytes())
        )
        .await,
        Ok(Ok(()))
    )
}

async fn serve_admin_client(
    mut stream: UnixStream,
    ctx: Arc<AdminContext>,
    registry: Arc<AdminRegistry>,
    clock: Arc<dyn Clock>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = Vec::with_capacity(256);
    loop {
        let reply = match read_bounded_line(&mut stream, &mut buf, clock.as_ref(), &mut shutdown_rx)
            .await
        {
            LineRead::Line(raw) => match core::str::from_utf8(&raw) {
                Ok(text) => match dispatch_admin_command(text, &ctx, &registry).await {
                    Ok(ok_payload) => format!("OK {ok_payload}"),
                    Err(err) => format!("ERR {}", err.static_code()),
                },
                Err(_) => "ERR invalid_utf8".to_string(),
            },
            LineRead::TooLong => {
                let _ = write_response(&mut stream, clock.as_ref(), "ERR line_too_long").await;
                break;
            }
            LineRead::Timeout => {
                let _ = write_response(&mut stream, clock.as_ref(), "ERR timeout").await;
                break;
            }
            LineRead::Eof | LineRead::Closed => break,
        };

        if !write_response(&mut stream, clock.as_ref(), &reply).await {
            break;
        }
    }
}

/// Sends a single command line to a local owner-only `AdminSocket` and returns the response
/// line (without trailing `\n`).
pub async fn send_admin_command(
    path: &Path,
    command: &str,
    clock: &dyn Clock,
) -> Result<String, HostError> {
    let mut stream = UnixStream::connect(path)
        .await
        .map_err(|source| HostError::Io {
            context: "connecting to admin unix socket",
            path: Some(path.to_path_buf()),
            source,
        })?;

    let mut wire = String::with_capacity(command.len() + 1);
    wire.push_str(command);
    if !wire.ends_with('\n') {
        wire.push('\n');
    }

    with_clock_timeout(clock, ADMIN_CMD_TIMEOUT, stream.write_all(wire.as_bytes()))
        .await
        .map_err(HostError::from)?
        .map_err(|source| HostError::Io {
            context: "writing admin command",
            path: Some(path.to_path_buf()),
            source,
        })?;

    let mut resp = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = resp.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&resp[..pos])
                .trim_end_matches('\r')
                .to_owned();
            return Ok(line);
        }
        if resp.len() >= MAX_CLIENT_RESPONSE_BYTES {
            return Err(HostError::AdminCommand {
                code: "response_too_large",
                message: "admin response exceeded maximum size".into(),
            });
        }
        let n = with_clock_timeout(clock, ADMIN_CMD_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(HostError::from)?
            .map_err(|source| HostError::Io {
                context: "reading admin response",
                path: Some(path.to_path_buf()),
                source,
            })?;
        if n == 0 {
            return Ok(String::from_utf8_lossy(&resp).trim().to_owned());
        }
        resp.extend_from_slice(&tmp[..n]);
    }
}
