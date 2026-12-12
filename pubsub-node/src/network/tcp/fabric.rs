//! What the transport runs over: something that opens a byte stream to an
//! address and accepts byte streams opened to its own.
//!
//! Everything above this file (the two handshakes, the frames, the dial
//! procedure, the table of sessions) is written against [`Fabric`] and
//! knows a connection as a stream of bytes that arrive in order, with
//! nothing lost and nothing repeated, and nothing else about it. The types
//! of a TCP socket are named in this file and in no other.
//!
//! There are two fabrics. [`TcpFabric`] is the one a node runs on. The
//! test build has a second, `DuplexFabric`, of pipes in memory, so that
//! every rule that depends on time can be tested on a paused clock, which
//! sockets of the operating system do not follow.

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};

/// A way to open and to accept connections.
///
/// A connection is a [`Stream`](Self::Stream): bytes in both directions,
/// each direction delivering what was written, in order and once, or
/// failing. The session handshake and the frames need that much and
/// assume no more.
pub(crate) trait Fabric: Send + Sync + 'static {
    /// One connection.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Opens a connection to `addr`. The caller bounds the time it may
    /// take.
    fn connect(&self, addr: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send;

    /// The next connection opened to this fabric's own address, with the
    /// address it comes from: one the other side has answered from, and
    /// not one it only claimed. Over TCP that is any address a connection
    /// completes from. What the transport allows a source, and what it
    /// holds against one, rests on this.
    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;

    /// The address this fabric accepts connections on.
    fn local_addr(&self) -> SocketAddr;
}

/// TCP: one listening socket, and a socket for each connection.
pub(crate) struct TcpFabric {
    listener: TcpListener,
    local: SocketAddr,
}

impl TcpFabric {
    /// Listens on `addr`. A port of 0 is a port the operating system
    /// chooses, which [`local_addr`](Fabric::local_addr) then gives.
    pub(crate) async fn bind(addr: SocketAddr) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        Ok(Self { listener, local })
    }
}

impl Fabric for TcpFabric {
    type Stream = TcpStream;

    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let stream = TcpStream::connect(addr).await?;
        // A frame is written when it is ready and is not held back for
        // more bytes to fill a segment.
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, from) = self.listener.accept().await?;
        // A connection on which the option cannot be set has already
        // failed; its handshake finds that out.
        let _ = stream.set_nodelay(true);
        Ok((stream, from))
    }

    fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

#[cfg(test)]
pub(crate) use duplex::{DuplexFabric, DuplexNet};

#[cfg(test)]
mod duplex {
    //! A fabric of pipes in memory, for the tests.

    use std::collections::{HashMap, HashSet};
    use std::future::pending;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use tokio::io::DuplexStream;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

    use super::Fabric;

    /// How many bytes one direction of a pipe holds before a writer waits.
    pub(crate) const PIPE_BYTES: usize = 64 * 1024;

    /// What a listener's `accept` gives next: a connection, or the error
    /// a test had it fail with.
    type Incoming = io::Result<(DuplexStream, SocketAddr)>;

    /// The network the fabrics of a test share: who listens where, which
    /// addresses answer nothing, and every connection that was asked for.
    #[derive(Default)]
    pub(crate) struct DuplexNet {
        listeners: Mutex<HashMap<SocketAddr, UnboundedSender<Incoming>>>,
        silent: Mutex<HashSet<SocketAddr>>,
        connects: Mutex<Vec<SocketAddr>>,
    }

    impl DuplexNet {
        /// A fabric that listens on `addr`, in place of whatever listened
        /// there.
        pub(crate) fn listen(self: &Arc<Self>, addr: SocketAddr) -> DuplexFabric {
            let (tx, rx) = unbounded_channel();
            self.listeners
                .lock()
                .expect("not poisoned")
                .insert(addr, tx);
            DuplexFabric {
                net: Arc::clone(self),
                local: addr,
                incoming: tokio::sync::Mutex::new(rx),
            }
        }

        /// From now on a connection to `addr` is never opened and never
        /// refused: the caller waits for as long as it is willing to.
        pub(crate) fn make_silent(&self, addr: SocketAddr) {
            self.silent.lock().expect("not poisoned").insert(addr);
        }

        /// Has the next `accept` of the fabric that listens on `addr`
        /// fail with `error`, ahead of the connections opened after this
        /// call.
        pub(crate) fn fail_accept(&self, addr: SocketAddr, error: io::Error) {
            let listeners = self.listeners.lock().expect("not poisoned");
            let listener = listeners.get(&addr).expect("something listens there");
            listener.send(Err(error)).expect("the listener is there");
        }

        /// Every address a connection was asked to, in the order asked.
        pub(crate) fn connects(&self) -> Vec<SocketAddr> {
            self.connects.lock().expect("not poisoned").clone()
        }

        /// Opens a connection from `from` to whatever listens on `to`.
        pub(crate) async fn connect(
            &self,
            from: SocketAddr,
            to: SocketAddr,
        ) -> io::Result<DuplexStream> {
            self.connects.lock().expect("not poisoned").push(to);
            if self.silent.lock().expect("not poisoned").contains(&to) {
                return pending().await;
            }
            let listener = self
                .listeners
                .lock()
                .expect("not poisoned")
                .get(&to)
                .cloned();
            let refused = || io::Error::from(io::ErrorKind::ConnectionRefused);
            let listener = listener.ok_or_else(refused)?;
            let (near, far) = tokio::io::duplex(PIPE_BYTES);
            // A listener that was dropped accepts nothing more.
            listener.send(Ok((far, from))).map_err(|_| refused())?;
            Ok(near)
        }
    }

    /// One listener of a [`DuplexNet`].
    pub(crate) struct DuplexFabric {
        net: Arc<DuplexNet>,
        local: SocketAddr,
        incoming: tokio::sync::Mutex<UnboundedReceiver<Incoming>>,
    }

    impl Fabric for DuplexFabric {
        type Stream = DuplexStream;

        async fn connect(&self, addr: SocketAddr) -> io::Result<DuplexStream> {
            self.net.connect(self.local, addr).await
        }

        async fn accept(&self) -> io::Result<(DuplexStream, SocketAddr)> {
            let mut incoming = self.incoming.lock().await;
            match incoming.recv().await {
                Some(accepted) => accepted,
                // The listener's entry was replaced: nothing more comes.
                None => pending().await,
            }
        }

        fn local_addr(&self) -> SocketAddr {
            self.local
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{DuplexNet, Fabric, TcpFabric};

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    /// What `stream` gives after `bytes` were written to the other end.
    async fn carried<S: tokio::io::AsyncRead + Unpin>(stream: &mut S, len: usize) -> Vec<u8> {
        let mut got = vec![0; len];
        stream.read_exact(&mut got).await.expect("the bytes arrive");
        got
    }

    // The fabric a node runs on: a listener on a port the operating system
    // chose, a connection to it, and bytes in both directions. Loopback
    // only.
    #[tokio::test]
    async fn the_tcp_fabric_connects_accepts_and_carries_bytes_both_ways() {
        let listener = TcpFabric::bind(addr("127.0.0.1:0")).await.expect("binds");
        let dialler = TcpFabric::bind(addr("127.0.0.1:0")).await.expect("binds");
        assert_ne!(listener.local_addr().port(), 0, "the port that was chosen");

        let (opened, accepted) =
            tokio::join!(dialler.connect(listener.local_addr()), listener.accept());
        let mut opened = opened.expect("connects");
        let (mut accepted, from) = accepted.expect("accepts");
        assert!(from.ip().is_loopback());
        assert!(opened.nodelay().expect("readable"), "on the dialling side");
        assert!(
            accepted.nodelay().expect("readable"),
            "on the accepting side"
        );

        opened.write_all(b"to the listener").await.expect("written");
        assert_eq!(carried(&mut accepted, 15).await, b"to the listener");
        accepted.write_all(b"and back").await.expect("written");
        assert_eq!(carried(&mut opened, 8).await, b"and back");
    }

    // An address nothing listens on refuses, and the error is the
    // caller's to read: no panic and no wait.
    #[tokio::test]
    async fn the_tcp_fabric_reports_a_refused_connection() {
        let gone = TcpFabric::bind(addr("127.0.0.1:0")).await.expect("binds");
        let free = gone.local_addr();
        drop(gone);
        let dialler = TcpFabric::bind(addr("127.0.0.1:0")).await.expect("binds");
        assert!(dialler.connect(free).await.is_err());
    }

    // The fabric of the tests behaves as a fabric: a connection reaches
    // the listener of its address with the address it came from, nothing
    // listening refuses, and each attempt is recorded.
    #[tokio::test]
    async fn the_duplex_fabric_connects_accepts_refuses_and_records() {
        let net = Arc::new(DuplexNet::default());
        let a = net.listen(addr("10.0.0.1:4000"));
        let b = net.listen(addr("10.0.0.2:4000"));

        let mut opened = a.connect(b.local_addr()).await.expect("connects");
        let (mut accepted, from) = b.accept().await.expect("accepts");
        assert_eq!(from, a.local_addr());
        opened.write_all(b"over a pipe").await.expect("written");
        assert_eq!(carried(&mut accepted, 11).await, b"over a pipe");

        let nobody = addr("10.0.0.9:4000");
        let refused = a.connect(nobody).await.expect_err("nothing listens");
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);

        drop(b);
        assert!(a.connect(addr("10.0.0.2:4000")).await.is_err(), "gone");
        assert_eq!(
            net.connects(),
            [addr("10.0.0.2:4000"), nobody, addr("10.0.0.2:4000")]
        );
    }

    // An accept a test had fail fails once, with that error, and the
    // connection opened after it is accepted next.
    #[tokio::test]
    async fn the_duplex_fabric_fails_an_accept_when_told_to() {
        let net = Arc::new(DuplexNet::default());
        let a = net.listen(addr("10.0.0.1:4000"));
        let b = net.listen(addr("10.0.0.2:4000"));
        net.fail_accept(b.local_addr(), std::io::ErrorKind::ConnectionAborted.into());
        let _opened = a.connect(b.local_addr()).await.expect("connects");

        let failed = b.accept().await.expect_err("told to fail");
        assert_eq!(failed.kind(), std::io::ErrorKind::ConnectionAborted);
        let (_accepted, from) = b.accept().await.expect("the connection after it");
        assert_eq!(from, a.local_addr());
    }

    // A silent address neither opens nor refuses.
    #[tokio::test(start_paused = true)]
    async fn a_connection_to_a_silent_address_never_completes() {
        let net = Arc::new(DuplexNet::default());
        let a = net.listen(addr("10.0.0.1:4000"));
        let silent = addr("10.0.0.3:4000");
        net.make_silent(silent);
        let waited =
            tokio::time::timeout(std::time::Duration::from_secs(3_600), a.connect(silent)).await;
        assert!(waited.is_err(), "still waiting after an hour");
    }
}
