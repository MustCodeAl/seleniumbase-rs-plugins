//! Fakes and helpers shared by the integration tests: a SOCKS5 server that
//! stands in for Tor's `SocksPort` and records what it was sent, a listener that
//! counts connections, and small socket helpers.
#![allow(
    dead_code,
    reason = "shared Tor integration test support used across multiple test binaries; individual binaries use subsets"
)]

pub(crate) mod control;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// Runs a future on a small runtime.
pub(crate) fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(future)
}

/// Runs a future on a small runtime whose clock stands still until every task
/// waits for it, then jumps to the next timer.
pub(crate) fn run_paused<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a runtime")
        .block_on(future)
}

/// What one connection to the fake `SocksPort` sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Seen {
    /// The greeting: version, method count, methods.
    pub(crate) greeting: Vec<u8>,
    /// The RFC 1929 request: version, user name length, user name, password length, password.
    pub(crate) auth: Vec<u8>,
    /// The CONNECT request, from the version byte to the port.
    pub(crate) request: Vec<u8>,
}

/// How the fake `SocksPort` answers a CONNECT.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Answer {
    /// Success, then echo every byte back.
    Succeed,
    /// This reply code, then close.
    Reply(u8),
    /// Refuse the user name and password.
    RefuseAuth,
    /// Reply with SOCKS5 `0xFF` indicating no client authentication method was accepted.
    NoAcceptableMethod,
}

/// A SOCKS5 server on a loopback port that records what it receives.
pub(crate) struct FakeSocksUpstream {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    task: JoinHandle<()>,
}

impl FakeSocksUpstream {
    pub(crate) async fn start(answer: Answer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let log = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                connections.spawn(serve(stream, answer, Arc::clone(&log)));
            }
        });
        Self { addr, seen, task }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.seen).clone()
    }
}

impl Drop for FakeSocksUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_vec(stream: &mut TcpStream, length: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; length];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn serve(mut stream: TcpStream, answer: Answer, log: Arc<Mutex<Vec<Seen>>>) {
    if serve_inner(&mut stream, answer, &log).await.is_err() {
        // Test peers intentionally send malformed/truncated handshakes and disconnect early.
    }
}

async fn serve_inner(
    stream: &mut TcpStream,
    answer: Answer,
    log: &Mutex<Vec<Seen>>,
) -> io::Result<()> {
    let push = |entry: Seen| seleniumbase_rs_plugin::lock_unpoisoned(log).push(entry);
    let mut greeting = read_vec(stream, 2).await?;
    let methods = read_vec(stream, usize::from(greeting[1])).await?;
    greeting.extend_from_slice(&methods);
    let mut entry = Seen {
        greeting,
        ..Seen::default()
    };
    if matches!(answer, Answer::NoAcceptableMethod) {
        push(entry);
        return stream.write_all(&[5, 0xff]).await;
    }
    if !methods.contains(&2) {
        push(entry);
        stream.write_all(&[5, 0]).await?;
        let mut rest = [0u8; 64];
        while stream.read(&mut rest).await? != 0 {}
        return Ok(());
    }
    stream.write_all(&[5, 2]).await?;
    let mut auth = read_vec(stream, 2).await?;
    auth.extend(read_vec(stream, usize::from(auth[1])).await?);
    let password_length = read_vec(stream, 1).await?;
    auth.extend_from_slice(&password_length);
    auth.extend(read_vec(stream, usize::from(password_length[0])).await?);
    entry.auth = auth;
    if matches!(answer, Answer::RefuseAuth) {
        push(entry);
        return stream.write_all(&[1, 1]).await;
    }
    stream.write_all(&[1, 0]).await?;
    let mut request = read_vec(stream, 4).await?;
    match request[3] {
        1 => request.extend(read_vec(stream, 4 + 2).await?),
        4 => request.extend(read_vec(stream, 16 + 2).await?),
        _ => {
            let length = read_vec(stream, 1).await?;
            request.extend_from_slice(&length);
            request.extend(read_vec(stream, usize::from(length[0]) + 2).await?);
        }
    }
    entry.request = request;
    push(entry);
    if let Answer::Reply(code) = answer {
        stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
    } else {
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut buffer = [0u8; 1024];
        loop {
            let bytes_read = stream.read(&mut buffer).await?;
            if bytes_read == 0 {
                return Ok(());
            }
            stream.write_all(&buffer[..bytes_read]).await?;
        }
    }
}

/// A listener that only counts the connections it accepts: the "target".
pub(crate) struct CountingListener {
    addr: SocketAddr,
    count: Arc<AtomicUsize>,
    accepted_notify: Arc<Notify>,
    task: JoinHandle<()>,
}

impl CountingListener {
    pub(crate) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let count = Arc::new(AtomicUsize::new(0));
        let accepted_notify = Arc::new(Notify::new());
        let counter = Arc::clone(&count);
        let notify = Arc::clone(&accepted_notify);
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                notify.notify_waiters();
                held.push(stream);
            }
        });
        Self {
            addr,
            count,
            accepted_notify,
            task,
        }
    }

    pub(crate) fn port(&self) -> u16 {
        self.addr.port()
    }

    pub(crate) fn accepted(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    /// Connects a sentinel client and waits for the listener loop to accept it
    /// so any connection queued earlier has already been counted, then returns
    /// the number of non-sentinel connections accepted.
    pub(crate) async fn sync_accepted(self) -> usize {
        let before = self.accepted();
        let notified = self.accepted_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let probe = TcpStream::connect(self.addr).await.expect("sync probe");
        tokio::time::timeout(Duration::from_secs(3), async {
            while self.accepted() <= before {
                notified.as_mut().await;
                notified.set(self.accepted_notify.notified());
                notified.as_mut().enable();
            }
        })
        .await
        .expect("timed out waiting for sentinel connection to be accepted");
        drop(probe);
        self.accepted() - 1
    }
}

impl Drop for CountingListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A loopback address nothing listens on.
pub(crate) fn dead_address() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("address")
}

/// `05 01 00 03 <len> <host> <port>`: CONNECT to a name.
pub(crate) fn request_name(host: &str, port: u16) -> Vec<u8> {
    let length = u8::try_from(host.len()).expect("a name of at most 255 bytes");
    [
        &[5, 1, 0, 3, length][..],
        host.as_bytes(),
        &port.to_be_bytes(),
    ]
    .concat()
}

/// `05 01 00 01 <ip> <port>`: CONNECT to an IPv4 address.
pub(crate) fn request_v4(ip: [u8; 4], port: u16) -> Vec<u8> {
    [&[5, 1, 0, 1][..], &ip, &port.to_be_bytes()].concat()
}

/// Reads exactly `count` bytes, or fails the test after five seconds.
pub(crate) async fn read_n(stream: &mut TcpStream, count: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; count];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut bytes))
        .await
        .expect("timed out waiting for bytes")
        .expect("the connection ended before the bytes came");
    bytes
}

/// Reads until the peer closes, or fails the test after three seconds.
pub(crate) async fn expect_closed(stream: &mut TcpStream) {
    let mut sink = [0u8; 512];
    loop {
        match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut sink)).await {
            Err(elapsed) => panic!("the connection is still open after {elapsed}"),
            Ok(Ok(0) | Err(_)) => return,
            Ok(Ok(_)) => {}
        }
    }
}

/// Yields to the runtime until `condition` becomes true, or fails after three seconds.
pub(crate) async fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

/// Yields until `address` stops accepting connections, or fails after three seconds.
pub(crate) async fn wait_until_closed(address: SocketAddr) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            tokio::task::yield_now().await;
            if TcpStream::connect(address).await.is_err() {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{address} is still listening"));
}

/// Connects to `addr`, offers no authentication and checks the answer.
pub(crate) async fn open(addr: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(&[5, 1, 0]).await.expect("greeting");
    assert_eq!(
        read_n(&mut stream, 2).await,
        [5, 0],
        "expected SOCKS5 no-auth selection reply"
    );
    stream
}
