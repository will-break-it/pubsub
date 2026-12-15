//! A network of one node whose other end is a test.
//!
//! The test delivers what a network would deliver, a frame as a reader
//! would (waiting on the window when the network has one) or the word that
//! a session ended, and reads back what the node asked of its network:
//! what it sent, which peers it reported, and when it had the network
//! write what waited and close.

use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use super::{
    Inbound, InboundWindow, Network, NetworkHandle, NetworkSender, RoutingFrame, SessionPolicy,
};
use crate::error::NetworkError;
use crate::message::Message;
use crate::peer::PeerId;

/// What the node asked of the network, in the order it asked.
#[derive(Default)]
struct Asked {
    sent: Vec<(PeerId, Message)>,
    reported: Vec<PeerId>,
    /// How many messages had been sent each time the node had the network
    /// write what waited and close.
    flushed_after: Vec<usize>,
    /// The node's answers about its peers, once the node gave them.
    policy: Option<Arc<dyn SessionPolicy>>,
}

/// The sender of a [`ProbeNetwork`]: it keeps what it is asked.
#[derive(Clone, Default)]
pub(crate) struct ProbeSender {
    asked: Arc<Mutex<Asked>>,
}

impl ProbeSender {
    pub(super) fn sent(&self, to: &PeerId, message: Message) {
        let mut asked = self.asked.lock().expect("not poisoned");
        asked.sent.push((to.clone(), message));
    }

    pub(super) fn reported(&self, peer: &PeerId) {
        let mut asked = self.asked.lock().expect("not poisoned");
        asked.reported.push(peer.clone());
    }

    pub(super) fn attached(&self, policy: Arc<dyn SessionPolicy>) {
        let mut asked = self.asked.lock().expect("not poisoned");
        asked.policy = Some(policy);
    }

    pub(super) fn flushed(&self) {
        let mut asked = self.asked.lock().expect("not poisoned");
        let sent = asked.sent.len();
        asked.flushed_after.push(sent);
    }
}

/// The network: it registers one node, once.
pub(crate) struct ProbeNetwork {
    mailbox: Mutex<Option<UnboundedReceiver<Inbound>>>,
    sender: ProbeSender,
    window: Option<Arc<InboundWindow>>,
}

/// The test's end of a [`ProbeNetwork`].
pub(crate) struct Probe {
    inbound: UnboundedSender<Inbound>,
    sender: ProbeSender,
    window: Option<Arc<InboundWindow>>,
}

impl ProbeNetwork {
    /// A network whose handle has a window of `window` frames, or none,
    /// and the test's end of it.
    pub(crate) fn new(window: Option<usize>) -> (Self, Probe) {
        let (inbound, mailbox) = unbounded_channel();
        let sender = ProbeSender::default();
        let window = window.map(|frames| Arc::new(InboundWindow::new(frames)));
        let network = Self {
            mailbox: Mutex::new(Some(mailbox)),
            sender: sender.clone(),
            window: window.clone(),
        };
        let probe = Probe {
            inbound,
            sender,
            window,
        };
        (network, probe)
    }
}

impl Network for ProbeNetwork {
    async fn register(&self, id: PeerId) -> Result<NetworkHandle, NetworkError> {
        let mailbox = self.mailbox.lock().expect("not poisoned").take();
        let Some(mailbox) = mailbox else {
            return Err(NetworkError::DuplicateRegistration(id));
        };
        Ok(NetworkHandle::new(
            id,
            NetworkSender::Probe(self.sender.clone()),
            mailbox,
            self.window.clone(),
        ))
    }
}

impl Probe {
    /// Deliver `message` as from `from`, as a reader of the network does:
    /// it takes a place in the window first, waiting for one, when the
    /// network has a window.
    pub(crate) async fn deliver(&self, from: PeerId, message: Message) {
        if let Some(window) = &self.window {
            window.admit().await;
        }
        self.hand_over(Inbound::Frame(RoutingFrame { from, message }));
    }

    /// Put `inbound` in the mailbox as it is, taking no place in the
    /// window: for a frame whose place the test took itself.
    pub(crate) fn hand_over(&self, inbound: Inbound) {
        let _ = self.inbound.send(inbound);
    }

    /// Say that the session with `peer` ended.
    pub(crate) fn disconnect(&self, peer: PeerId) {
        self.hand_over(Inbound::PeerDisconnected(peer));
    }

    /// The network's window.
    ///
    /// # Panics
    ///
    /// If the network was made without one.
    pub(crate) fn window(&self) -> &InboundWindow {
        self.window.as_deref().expect("a network with a window")
    }

    /// The network's window, to be held by something that outlives the
    /// borrow of the probe.
    ///
    /// # Panics
    ///
    /// If the network was made without one.
    pub(crate) fn shared_window(&self) -> Arc<InboundWindow> {
        Arc::clone(self.window.as_ref().expect("a network with a window"))
    }

    /// A sender of this network, as the node's handle holds one.
    pub(crate) fn sender(&self) -> NetworkSender {
        NetworkSender::Probe(self.sender.clone())
    }

    /// What the node sent, in order.
    pub(crate) fn sent(&self) -> Vec<(PeerId, Message)> {
        self.sender.asked.lock().expect("not poisoned").sent.clone()
    }

    /// How many messages the node had sent each time it had the network
    /// write what waited and close.
    pub(crate) fn flushed_after(&self) -> Vec<usize> {
        let asked = self.sender.asked.lock().expect("not poisoned");
        asked.flushed_after.clone()
    }

    /// The node's answers about its peers, as the node gave them to its
    /// network; `None` if it gave none.
    pub(crate) fn policy(&self) -> Option<Arc<dyn SessionPolicy>> {
        let asked = self.sender.asked.lock().expect("not poisoned");
        asked.policy.clone()
    }

    /// The peers the node reported, in order.
    pub(crate) fn reported(&self) -> Vec<PeerId> {
        let asked = self.sender.asked.lock().expect("not poisoned");
        asked.reported.clone()
    }
}
