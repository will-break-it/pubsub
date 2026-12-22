//! The registries as the chain's transactions leave them, and the rules by
//! which an output counts as an entry.
//!
//! A [`RegistryIndex`] is given every confirmed transaction that touches the
//! deployment's scripts, in the order of the chain, and holds what they
//! leave unspent. Its [view](RegistryIndex::view) is the registries at the
//! position of the last transaction applied: the parameters, one entry for
//! each node identity and one for each topic.
//!
//! # Why the reader has rules of its own
//!
//! A script runs when an output it locks is spent. Nothing runs when an
//! output is created: anyone can pay to a script's address, with any datum.
//! So an output at a registry is at first only a claim, written by whoever
//! submitted the transaction, and the reader decides whether it is an
//! entry. What it holds an output to:
//!
//! - **The parameter output.** Exactly one output at the parameter script
//!   whose datum decodes and which, if the deployment names a token, holds
//!   exactly one of it. None, or more than one, and there is no view. The
//!   two registries, the beacon, the cutoff margin, the minimum notice, the
//!   deposit and the withdrawal delay must be those of the first parameter
//!   output the index read, or there is no view.
//! - **A node entry.** The datum carries a signature by the node's identity
//!   key over that key and the operator credential; the operator is a
//!   verification key whose hash is among the required signers of the
//!   transaction that created the entry; the entry was created active, not
//!   withdrawing; the output holds at least the deposit, and the datum
//!   states at least the deposit. Of several such entries with one identity
//!   key the earliest registered is the entry and the others do not exist.
//! - **A topic entry.** Its identifier is the one derived from the first
//!   input of the transaction that created it. An output with any other
//!   identifier is not an output of the topic at all. Of several outputs
//!   of one topic the earliest is the entry.
//! - **The entry token.** On a deployment whose parameter output is marked
//!   by a token, which is every deployment on a Cardano network, each
//!   registry is also the minting policy of its entries' tokens (ADR 0068).
//!   An entry's output holds one token under the registry's script hash,
//!   named by the identity key or the topic identifier, and no other token
//!   of that policy. The script mints one only for an output that meets
//!   every rule of a registration or a creation, and the token stays with
//!   the entry's continuations, so an output without it was paid to the
//!   registry by anyone. A node output without its token is no entry, and
//!   hands on nothing to an output that continues it; a topic output
//!   without its token is not read. On a devnet, which runs no script and
//!   marks no parameter output, there are no entry tokens and the rules
//!   above are all there is.
//!
//! Spending an entry does run its script. A transaction that spends an
//! entry and pays the registry an output with the same identity key, or the
//! same topic identifier, continues it: the new output stands where the
//! spent one stood, as early as it was registered and, for a node, as
//! authorised by its operator as it was. The reader relies on the script
//! for who may do that, and for when an entry may become withdrawing: an
//! entry that was registered active may be continued as a withdrawing one,
//! and is an entry until its output is spent. What the reader does not
//! take from the spent entry it checks again on every output: the proof,
//! the deposit, and the signature of an operator the entry did not have
//! before.
//!
//! If a transaction spends several node outputs with one key, the new
//! output continues the earliest registered of those that passed every
//! rule, or of them all if none did. An output that is no entry, which
//! anyone can pay the registry, so takes nothing from an entry it is spent
//! with. With entry tokens it hands on nothing at all: the new output
//! continues only an output that passed every rule.
//!
//! # What does not count
//!
//! An output at a registry created before the transaction that creates the
//! first parameter output is not read: until then the index does not know
//! which scripts are the registries.
//!
//! An output with no inline datum, or with a datum that does not decode,
//! is not an entry. Neither is an output at the topic registry whose
//! identifier its transaction does not derive, unless it continues an
//! output of that topic. These are [counted](RegistryIndex::unread) and
//! otherwise ignored: the index does not hold them, and a transaction that
//! spends one spends nothing of the registries.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use super::datum::{
    decode_node, decode_parameters, decode_topic, BeaconSource, Credential, DatumPolicy, NodeDatum,
    NodeEntryState, ParametersDatum, TopicAuthority, TopicDatum,
};
use super::types::{ChainTx, Hash28, OutputRef, Token, TxOutput, TxPosition};
use crate::cip::{registration, topic_id};
use crate::crypto::ed25519::Ed25519Verifier;

/// What identifies a deployment on the chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeploymentConfig {
    /// The hash of the script that locks the parameter output.
    pub parameter_script: Hash28,
    /// The minting policy and the asset name of the token that marks the
    /// parameter output. `None` only on a devnet, where every output at the
    /// script with a datum that decodes is taken for a parameter output.
    /// A deployment that names one also has entry tokens: an output at a
    /// registry is an entry only if it holds its own (see the module
    /// documentation).
    pub parameter_token: Option<(Hash28, Vec<u8>)>,
}

/// The two checks of an entry that are computed from the CIP's encodings.
/// They are a trait so that the index can be tested apart from them.
pub trait RegistryRules: Send + Sync {
    /// Whether `proof` is a signature by the node identity key `node_id`
    /// that binds it to `operator`: of version 2, binding it also to the
    /// deployment `deployment` (the parameter script's hash) and to the
    /// post-quantum root `root`, when `deployment` is given, and of the
    /// CIP's version 1 when it is not.
    fn proof_valid(
        &self,
        deployment: Option<&Hash28>,
        node_id: &[u8; 32],
        operator: &Credential,
        root: Option<&[u8; 32]>,
        proof: &[u8; 64],
    ) -> bool;

    /// The identifier of a topic created by a transaction whose first
    /// input, in the CIP's order, is `first_input`, under `authority`: the
    /// version 2 derivation for a post-quantum authority, which binds it,
    /// and the CIP's for a classical one.
    fn topic_id(&self, first_input: &OutputRef, authority: &TopicAuthority) -> [u8; 32];
}

/// The checks as the CIP states them: the registration proof is an Ed25519
/// signature by the node identity key, verified strictly, over the key and
/// the raw hash of the operator credential; a topic's identifier is the
/// CIP's derivation from an output reference.
#[derive(Clone, Copy, Debug, Default)]
pub struct CipRules;

impl RegistryRules for CipRules {
    fn proof_valid(
        &self,
        deployment: Option<&Hash28>,
        node_id: &[u8; 32],
        operator: &Credential,
        root: Option<&[u8; 32]>,
        proof: &[u8; 64],
    ) -> bool {
        let (Credential::Key(hash) | Credential::Script(hash)) = operator;
        match deployment {
            Some(deployment) => registration::verify_proof_v2(
                &Ed25519Verifier,
                deployment,
                node_id,
                hash,
                root,
                proof,
            ),
            None => registration::verify_proof(&Ed25519Verifier, node_id, hash, proof),
        }
    }

    fn topic_id(&self, first_input: &OutputRef, authority: &TopicAuthority) -> [u8; 32] {
        match authority {
            TopicAuthority::PostQuantum { .. } => {
                topic_id::derive_v2(first_input, &authority.hash())
            }
            TopicAuthority::Key(_) | TopicAuthority::Script(_) => topic_id::derive(first_input),
        }
    }
}

/// The registries at one position of the chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryView {
    /// The parameter output's datum.
    pub parameters: ParametersDatum,
    /// The node entries, by identity key. A datum here passed the reader's
    /// rules; its identity key is not thereby a key the node accepts.
    pub nodes: BTreeMap<[u8; 32], NodeDatum>,
    /// The topic entries, by topic identifier.
    pub topics: BTreeMap<[u8; 32], TopicDatum>,
}

/// Why the registries cannot be read at a position.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ViewError {
    /// No output is the parameter output.
    #[error("no readable parameter output")]
    ParameterAbsent,
    /// More than one output could be the parameter output.
    #[error("more than one candidate parameter output")]
    ParameterAmbiguous,
    /// The parameter output names other registries than it first did.
    #[error("registry script hashes changed")]
    RegistriesChanged,
    /// The parameter output states another beacon, cutoff margin, minimum
    /// notice, deposit or withdrawal delay than it first did.
    #[error("beacon, cutoff margin, notice, deposit or withdrawal delay changed")]
    ImmutableFieldChanged,
}

/// A transaction was given to the index that does not come after the last
/// one it applied. Nothing of it was applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "transaction {} of block {} does not follow transaction {} of block {}",
    got.tx_index, got.height, last.tx_index, last.height
)]
pub struct OutOfOrder {
    /// The position of the last transaction applied.
    pub last: TxPosition,
    /// The position of the transaction that was refused.
    pub got: TxPosition,
}

/// What applying one transaction did that the registries' view at the end
/// of a range of transactions does not show.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Applied {
    /// For each topic one of whose outputs the transaction spent or
    /// created: the identifier, and the publication policy the topic's
    /// entry states after the transaction, or `None` if the topic has no
    /// entry after it. Ascending by identifier.
    ///
    /// Each is a state the chain confirms at the transaction's position.
    /// It need not differ from the one before. A topic with no entry has
    /// no policy that could authorise anyone: whoever narrows an epoch's
    /// publishers by these states has to take `None` into account, or a
    /// topic whose entry went away would keep the publishers of the
    /// epoch's snapshot.
    pub policies: Vec<([u8; 32], Option<DatumPolicy>)>,
}

/// Where an entry was registered: the position of the transaction that
/// created the first output of its line of continuations, and that output's
/// index. The derived order is the order of registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Root {
    position: TxPosition,
    index: u32,
}

/// The order of precedence among outputs with one identity key or one
/// topic identifier: by where they were registered, then by output
/// reference. The first valid one in this order is the entry.
type Precedence = (Root, OutputRef);

/// What of the first parameter output read stays the measure of every later
/// one.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Fixed {
    node_registry: Hash28,
    topic_registry: Hash28,
    beacon: BeaconSource,
    cutoff_margin: u64,
    min_notice: u64,
    deposit: u64,
    withdrawal_delay: u64,
}

impl Fixed {
    fn of(parameters: &ParametersDatum) -> Self {
        Self {
            node_registry: parameters.node_registry,
            topic_registry: parameters.topic_registry,
            beacon: parameters.beacon.clone(),
            cutoff_margin: parameters.cutoff_margin,
            min_notice: parameters.min_notice,
            deposit: parameters.deposit,
            withdrawal_delay: parameters.withdrawal_delay,
        }
    }
}

/// An unspent output at the node registry whose datum decodes.
#[derive(Clone, Debug)]
struct NodeOutput {
    datum: NodeDatum,
    root: Root,
    /// Whether the operator authorised the entry: decided when the entry
    /// was registered and again whenever its operator changed.
    operator_ok: bool,
    /// Whether the entry was active when it was registered. One that was
    /// registered withdrawing states an epoch from which it can be claimed
    /// that no script computed.
    registered_active: bool,
}

/// An unspent output of a topic: at the topic registry, with a datum that
/// decodes, and with the identifier derived from the first input of the
/// transaction that created the first output of its line of continuations.
#[derive(Clone, Debug)]
struct TopicOutput {
    datum: TopicDatum,
    root: Root,
}

/// What a spent node output hands on to an output that continues it.
#[derive(Clone, Copy, Debug)]
struct NodeLine {
    /// Whether the spent output passed every rule.
    valid: bool,
    precedence: Precedence,
    operator: Credential,
    operator_ok: bool,
    registered_active: bool,
}

/// What a spent topic output hands on to an output that continues it.
#[derive(Clone, Copy, Debug)]
struct TopicLine {
    precedence: Precedence,
}

/// What the inputs of one transaction spent, by identity key and by topic
/// identifier, whatever the order of the inputs. Of several spent node
/// outputs with one key the first in precedence among the valid ones is
/// kept, or among them all if none was valid. Of several spent outputs of
/// one topic the first in precedence is kept.
#[derive(Debug, Default)]
struct Spent {
    nodes: BTreeMap<[u8; 32], NodeLine>,
    topics: BTreeMap<[u8; 32], TopicLine>,
}

/// The registries as the transactions applied so far leave them. See the
/// [module documentation](self).
///
/// The index holds every unspent output at the node registry whose datum
/// decodes, entry or not: an output that is no entry can be spent and
/// continued, and what continues it stands where it stood and can be an
/// entry. What bounds [their number](Self::node_outputs) is what the
/// ledger asks of whoever creates an output. Of the topic registry it
/// holds the outputs of topics only: an output whose identifier was not
/// derived can never be an entry, and neither can what spends it, so
/// nothing is lost by not holding it.
#[derive(Clone)]
pub struct RegistryIndex {
    config: DeploymentConfig,
    rules: Arc<dyn RegistryRules>,
    /// The position of the last transaction applied.
    last: Option<TxPosition>,
    /// The fixed values of the first parameter output read.
    fixed: Option<Fixed>,
    parameters: BTreeMap<OutputRef, ParametersDatum>,
    nodes: BTreeMap<OutputRef, NodeOutput>,
    topics: BTreeMap<OutputRef, TopicOutput>,
    /// The valid node outputs, by identity key, in precedence.
    node_order: BTreeMap<[u8; 32], BTreeSet<Precedence>>,
    /// The topic outputs, by topic identifier, in precedence.
    topic_order: BTreeMap<[u8; 32], BTreeSet<Precedence>>,
    unread: u64,
}

impl RegistryIndex {
    /// An index of the deployment `config` names that has applied nothing.
    #[must_use]
    pub fn new(config: DeploymentConfig, rules: Arc<dyn RegistryRules>) -> Self {
        Self {
            config,
            rules,
            last: None,
            fixed: None,
            parameters: BTreeMap::new(),
            nodes: BTreeMap::new(),
            topics: BTreeMap::new(),
            node_order: BTreeMap::new(),
            topic_order: BTreeMap::new(),
            unread: 0,
        }
    }

    /// Applies one confirmed transaction.
    ///
    /// Transactions are applied in the order of the chain: one whose
    /// position is not after that of the last one applied is refused, and
    /// the index is as it was.
    ///
    /// The transaction has to carry every output it pays to a credential
    /// that is [watched](Self::watched) once it is applied. A source that
    /// was asked for the parameter script alone leaves the registries'
    /// outputs out of the transaction that names the registries, so that
    /// transaction, and those after it, are asked for again with the
    /// registries watched and applied to the index as it was before.
    pub fn apply(&mut self, tx: &ChainTx) -> Result<Applied, OutOfOrder> {
        if let Some(last) = self.last {
            if tx.position <= last {
                return Err(OutOfOrder {
                    last,
                    got: tx.position,
                });
            }
        }
        self.last = Some(tx.position);

        // What the transaction spends, and the topics it touches.
        let mut spent = Spent::default();
        let mut touched = BTreeSet::new();
        for input in &tx.inputs {
            self.spend(input, &mut spent, &mut touched);
        }

        // Its outputs, by index: nothing below depends on the order in
        // which a source lists them.
        let mut outputs: Vec<&TxOutput> = tx.outputs.iter().collect();
        outputs.sort_by_key(|output| output.index);

        // Parameter outputs first, so that the registries a transaction
        // names are known for its other outputs.
        let mut others = Vec::with_capacity(outputs.len());
        for output in outputs {
            if !self.read_parameters(tx, output) {
                others.push(output);
            }
        }
        for output in others {
            let read = self.read_node(tx, output, &spent)
                || self.read_topic(tx, output, &spent, &mut touched);
            if !read && self.watches(&output.payment) {
                self.unread = self.unread.saturating_add(1);
            }
        }

        let policies = touched
            .into_iter()
            .map(|id| {
                (
                    id,
                    self.entry_of_topic(&id).map(|entry| entry.policy.clone()),
                )
            })
            .collect();
        Ok(Applied { policies })
    }

    /// The payment credentials whose transactions the index has to be
    /// given: the parameter script, and both registries from the first
    /// parameter output on.
    #[must_use]
    pub fn watched(&self) -> Vec<Hash28> {
        let mut watched = vec![self.config.parameter_script];
        if let Some(fixed) = &self.fixed {
            for registry in [fixed.node_registry, fixed.topic_registry] {
                if !watched.contains(&registry) {
                    watched.push(registry);
                }
            }
        }
        watched
    }

    /// The registries at the position of the last transaction applied.
    pub fn view(&self) -> Result<RegistryView, ViewError> {
        let mut outputs = self.parameters.values();
        let (Some(parameters), Some(fixed)) = (outputs.next(), &self.fixed) else {
            return Err(ViewError::ParameterAbsent);
        };
        if outputs.next().is_some() {
            return Err(ViewError::ParameterAmbiguous);
        }
        let now = Fixed::of(parameters);
        if (now.node_registry, now.topic_registry) != (fixed.node_registry, fixed.topic_registry) {
            return Err(ViewError::RegistriesChanged);
        }
        if now != *fixed {
            return Err(ViewError::ImmutableFieldChanged);
        }

        let nodes = self
            .node_order
            .iter()
            .filter_map(|(id, order)| {
                let (_, entry) = order.first()?;
                Some((*id, self.nodes.get(entry)?.datum.clone()))
            })
            .collect();
        let topics = self
            .topic_order
            .keys()
            .filter_map(|id| Some((*id, self.entry_of_topic(id)?.clone())))
            .collect();
        Ok(RegistryView {
            parameters: parameters.clone(),
            nodes,
            topics,
        })
    }

    /// How many outputs at a watched credential were read as nothing: with
    /// no inline datum, with a datum that does not decode as what the
    /// credential holds, at the parameter script without the token, or at
    /// the topic registry with an identifier that was not derived.
    #[must_use]
    pub fn unread(&self) -> u64 {
        self.unread
    }

    /// How many unspent outputs at the node registry the index holds,
    /// entries or not. Each holds what its creator paid into it; that is
    /// the only bound on their number.
    #[must_use]
    pub fn node_outputs(&self) -> usize {
        self.nodes.len()
    }

    /// The datum of the entry of the topic `id`, if the topic has one: of
    /// its outputs, the first in precedence.
    fn entry_of_topic(&self, id: &[u8; 32]) -> Option<&TopicDatum> {
        let (_, entry) = self.topic_order.get(id)?.first()?;
        Some(&self.topics.get(entry)?.datum)
    }

    /// Whether the deployment's registries mint entry tokens: whether its
    /// parameter output is marked by one.
    fn entry_tokens(&self) -> bool {
        self.config.parameter_token.is_some()
    }

    fn watches(&self, payment: &Hash28) -> bool {
        *payment == self.config.parameter_script
            || self.fixed.as_ref().is_some_and(|fixed| {
                *payment == fixed.node_registry || *payment == fixed.topic_registry
            })
    }

    /// Removes the output `input` names, if the index holds it, and notes
    /// in `spent` what it hands on, and in `touched` the topic it was an
    /// output of.
    fn spend(&mut self, input: &OutputRef, spent: &mut Spent, touched: &mut BTreeSet<[u8; 32]>) {
        if self.parameters.remove(input).is_some() {
            return;
        }
        if let Some((output, valid)) = self.forget_node(input) {
            let line = NodeLine {
                valid,
                precedence: (output.root, *input),
                operator: output.datum.operator,
                operator_ok: output.operator_ok,
                registered_active: output.registered_active,
            };
            spent
                .nodes
                .entry(output.datum.node_id)
                .and_modify(|kept| {
                    // A valid output before one that is not, then by
                    // precedence.
                    if (!line.valid, line.precedence) < (!kept.valid, kept.precedence) {
                        *kept = line;
                    }
                })
                .or_insert(line);
        } else if let Some(output) = self.forget_topic(input) {
            let line = TopicLine {
                precedence: (output.root, *input),
            };
            touched.insert(output.datum.topic_id);
            spent
                .topics
                .entry(output.datum.topic_id)
                .and_modify(|kept| {
                    if line.precedence < kept.precedence {
                        *kept = line;
                    }
                })
                .or_insert(line);
        }
    }

    /// Removes the node output under `reference`, if the index holds one,
    /// and returns it with whether it was valid.
    fn forget_node(&mut self, reference: &OutputRef) -> Option<(NodeOutput, bool)> {
        let output = self.nodes.remove(reference)?;
        let mut valid = false;
        if let Some(order) = self.node_order.get_mut(&output.datum.node_id) {
            valid = order.remove(&(output.root, *reference));
            if order.is_empty() {
                self.node_order.remove(&output.datum.node_id);
            }
        }
        Some((output, valid))
    }

    fn forget_topic(&mut self, reference: &OutputRef) -> Option<TopicOutput> {
        let output = self.topics.remove(reference)?;
        if let Some(order) = self.topic_order.get_mut(&output.datum.topic_id) {
            order.remove(&(output.root, *reference));
            if order.is_empty() {
                self.topic_order.remove(&output.datum.topic_id);
            }
        }
        Some(output)
    }

    /// Makes room for an output under `reference`. A reference the index
    /// already holds can only come from a source that gave one transaction
    /// identifier, or one output index, twice; what it held goes.
    fn replace(&mut self, reference: &OutputRef) {
        self.parameters.remove(reference);
        self.forget_node(reference);
        self.forget_topic(reference);
    }

    /// Reads `output` as a parameter output, if it is one: at the parameter
    /// script, with a datum that decodes, and holding exactly one of the
    /// token if the deployment has one.
    fn read_parameters(&mut self, tx: &ChainTx, output: &TxOutput) -> bool {
        if output.payment != self.config.parameter_script {
            return false;
        }
        // The token first: anyone can pay the script an output with a
        // datum, and telling that it lacks the token costs no decoding.
        if let Some((policy, name)) = &self.config.parameter_token {
            if held(&output.tokens, policy, name) != Some(1) {
                return false;
            }
        }
        let Some(Ok(datum)) = output.inline_datum.as_deref().map(decode_parameters) else {
            return false;
        };
        let reference = reference(tx, output);
        self.replace(&reference);
        if self.fixed.is_none() {
            self.fixed = Some(Fixed::of(&datum));
        }
        self.parameters.insert(reference, datum);
        true
    }

    /// Reads `output` as a node registration, if it is at the node registry
    /// and its datum decodes as one. Whether it is an entry is decided here
    /// too: an output without its token, on a deployment with entry tokens,
    /// is held but is none.
    fn read_node(&mut self, tx: &ChainTx, output: &TxOutput, spent: &Spent) -> bool {
        let Some(fixed) = &self.fixed else {
            return false;
        };
        if output.payment != fixed.node_registry {
            return false;
        }
        let deposit = fixed.deposit;
        let Some(Ok(datum)) = output.inline_datum.as_deref().map(decode_node) else {
            return false;
        };
        let reference = reference(tx, output);
        // With entry tokens, an output that held none was no entry: an
        // output that continues it is a registration of its own, judged as
        // one, and the contract minted it a token if it is one.
        let tokened = !self.entry_tokens()
            || holds_entry_token(&output.tokens, &fixed.node_registry, &datum.node_id);
        let continued = spent
            .nodes
            .get(&datum.node_id)
            .filter(|line| line.valid || !self.entry_tokens());
        let root = continued.map_or(
            Root {
                position: tx.position,
                index: output.index,
            },
            |line| line.precedence.0,
        );
        let operator_ok = match continued {
            Some(line) if line.operator == datum.operator => line.operator_ok,
            _ => matches!(
                datum.operator,
                Credential::Key(hash) if tx.required_signers.contains(&hash)
            ),
        };
        // Retiring an entry spends it, which runs the registry's script. A
        // registration runs none, so one that says it is withdrawing is
        // held to be none, with everything that continues it.
        let registered_active = continued.map_or(datum.state == NodeEntryState::Active, |line| {
            line.registered_active
        });
        // Whether the output passes every rule, and so is among those of
        // which the first in precedence is the entry. The signature is
        // verified last: it is what costs.
        let valid = tokened
            && operator_ok
            && registered_active
            && output.lovelace >= deposit
            && datum.deposit >= deposit
            && self.rules.proof_valid(
                self.entry_tokens().then_some(&self.config.parameter_script),
                &datum.node_id,
                &datum.operator,
                datum.pq_root.as_ref().map(|root| &root.key),
                &datum.proof,
            );

        self.replace(&reference);
        if valid {
            self.node_order
                .entry(datum.node_id)
                .or_default()
                .insert((root, reference));
        }
        self.nodes.insert(
            reference,
            NodeOutput {
                datum,
                root,
                operator_ok,
                registered_active,
            },
        );
        true
    }

    /// Reads `output` as an output of a topic, if it is one: at the topic
    /// registry, with a datum that decodes, holding the topic's token if the
    /// deployment has entry tokens, and either continuing an output of the
    /// topic that the transaction spends or carrying the identifier the
    /// transaction derives.
    fn read_topic(
        &mut self,
        tx: &ChainTx,
        output: &TxOutput,
        spent: &Spent,
        touched: &mut BTreeSet<[u8; 32]>,
    ) -> bool {
        let Some(fixed) = &self.fixed else {
            return false;
        };
        if output.payment != fixed.topic_registry {
            return false;
        }
        let Some(Ok(datum)) = output.inline_datum.as_deref().map(decode_topic) else {
            return false;
        };
        if self.entry_tokens()
            && !holds_entry_token(&output.tokens, &fixed.topic_registry, &datum.topic_id)
        {
            return false;
        }
        let root = if let Some(line) = spent.topics.get(&datum.topic_id) {
            line.precedence.0
        } else {
            let derived = tx.inputs.iter().min().is_some_and(|first| {
                self.rules.topic_id(first, &datum.authority) == datum.topic_id
            });
            if !derived {
                return false;
            }
            Root {
                position: tx.position,
                index: output.index,
            }
        };

        let reference = reference(tx, output);
        self.replace(&reference);
        touched.insert(datum.topic_id);
        self.topic_order
            .entry(datum.topic_id)
            .or_default()
            .insert((root, reference));
        self.topics.insert(reference, TopicOutput { datum, root });
        true
    }
}

/// The reference of `output`, which `tx` created.
fn reference(tx: &ChainTx, output: &TxOutput) -> OutputRef {
    OutputRef {
        tx_id: tx.tx_hash,
        index: output.index,
    }
}

/// How many of the token `name` under `policy` the list `tokens` holds, or
/// `None` if the quantities do not add up within 64 bits.
fn held(tokens: &[Token], policy: &Hash28, name: &[u8]) -> Option<u64> {
    tokens
        .iter()
        .filter(|token| token.policy == *policy && token.name == name)
        .try_fold(0_u64, |sum, token| sum.checked_add(token.quantity))
}

/// Whether `tokens` hold one token `id` under the registry's policy
/// `policy`, and no other token of that policy: what an entry's output
/// holds.
fn holds_entry_token(tokens: &[Token], policy: &Hash28, id: &[u8; 32]) -> bool {
    tokens
        .iter()
        .filter(|token| token.policy == *policy)
        .all(|token| token.name == id)
        && held(tokens, policy, id) == Some(1)
}

impl fmt::Debug for RegistryIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryIndex")
            .field("config", &self.config)
            .field("last", &self.last)
            .field("parameter_outputs", &self.parameters.len())
            .field("node_outputs", &self.nodes.len())
            .field("topic_outputs", &self.topics.len())
            .field("unread", &self.unread)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, OnceLock};

    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::{
        Applied, CipRules, DeploymentConfig, OutOfOrder, RegistryIndex, RegistryRules,
        RegistryView, ViewError,
    };
    use crate::chain::{
        decode_node, decode_parameters, decode_topic, encode_node, encode_parameters, encode_topic,
        Authority, BeaconSource, ChainSource, ChainTx, ClockAnchor, Credential, DatumPolicy,
        Hash28, MemoryChain, MemoryOutput, MemoryTx, NetworkKind, NodeDatum, NodeEntryState,
        OutputRef, ParametersDatum, PendingChange, Slot, Token, TopicAuthority, TopicDatum,
        TopicEntryState, TxOutput, TxPosition,
    };
    use crate::cip::registration::{sign_proof, sign_proof_v2, verify_proof};
    use crate::cip::topic_id;
    use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
    use crate::epoch::EpochIndex;

    // ---- the deployment of the tests ----

    const PARAMS: Hash28 = [0x50; 28];
    const NODES: Hash28 = [0x4e; 28];
    const TOPICS: Hash28 = [0x54; 28];
    const ELSEWHERE: Hash28 = [0xee; 28];
    const DEPOSIT: u64 = 100;

    /// The token of the deployments that have one.
    const POLICY: Hash28 = [0x70; 28];
    const NAME: &[u8] = b"params";

    /// Operators' key hashes. Mallory's is the one an adversary signs with.
    const ALICE: Hash28 = [0xa1; 28];
    const BOB: Hash28 = [0xb0; 28];
    const MALLORY: Hash28 = [0x66; 28];

    fn parameters() -> ParametersDatum {
        ParametersDatum {
            node_registry: NODES,
            topic_registry: TOPICS,
            t_epoch: 600,
            anchor_epoch: EpochIndex::new(2),
            anchor_slot: Slot(1000),
            pending: None,
            authority: Authority::Authorised(Credential::Key([0xa7; 28])),
            cutoff_margin: 5,
            min_notice: 20,
            deposit: DEPOSIT,
            withdrawal_delay: 2,
            beacon: BeaconSource::Deterministic {
                seed: b"seed".to_vec(),
                lead: 10,
            },
        }
    }

    fn signer(n: u8) -> Ed25519Signer {
        Ed25519Signer::from_seed(&[n; 32])
    }

    /// The identity key of node `n`.
    fn key(n: u8) -> [u8; 32] {
        signer(n).public_key_bytes()
    }

    /// The proof by node `n`'s key that binds it to `operator`.
    fn proof(n: u8, operator: &Hash28) -> [u8; 64] {
        sign_proof(&signer(n), operator).expect("an Ed25519 signer")
    }

    /// The registration of node `n` under `operator` on a deployment with
    /// entry tokens: its proof is of version 2, for the deployment `PARAMS`
    /// and no root.
    fn registration_v2(n: u8, operator: Credential) -> NodeDatum {
        let (Credential::Key(hash) | Credential::Script(hash)) = operator;
        NodeDatum {
            proof: sign_proof_v2(&signer(n), &PARAMS, &hash, None).expect("an Ed25519 signer"),
            ..registration(n, operator)
        }
    }

    /// The registration of node `n` under `operator`, with its proof and
    /// the deposit.
    fn registration(n: u8, operator: Credential) -> NodeDatum {
        let (Credential::Key(hash) | Credential::Script(hash)) = operator;
        NodeDatum {
            node_id: key(n),
            pq_root: None,
            seq: 0,
            operator,
            topics: BTreeSet::from([[0x71; 32]]),
            endpoints: Vec::new(),
            deposit: DEPOSIT,
            registered_epoch: EpochIndex::new(3),
            state: NodeEntryState::Active,
            proof: proof(n, &hash),
        }
    }

    fn topic(id: [u8; 32], policy: DatumPolicy) -> TopicDatum {
        TopicDatum {
            topic_id: id,
            authority: crate::chain::TopicAuthority::of(Credential::Key([0x0e; 28])),
            quorum: 1,
            pending: None,
            seq: 0,
            policy,
            retention: 3,
            state: TopicEntryState::Live,
        }
    }

    fn restricted(publishers: &[u8]) -> DatumPolicy {
        DatumPolicy::restricted_ed25519(publishers.iter().map(|byte| [*byte; 32]))
    }

    /// The identifier a topic has whose creating transaction's first input
    /// is `seed`.
    fn derived(seed: OutputRef) -> [u8; 32] {
        topic_id::derive(&seed)
    }

    // ---- transactions ----

    fn r(tx: u8, index: u32) -> OutputRef {
        OutputRef {
            tx_id: [tx; 32],
            index,
        }
    }

    /// A transaction under construction. Its identifier is `id` repeated;
    /// its outputs are numbered as they are added.
    #[derive(Clone, Debug)]
    struct Tx {
        id: u8,
        inputs: Vec<OutputRef>,
        outputs: Vec<TxOutput>,
        signers: Vec<Hash28>,
    }

    fn tx(id: u8) -> Tx {
        Tx {
            id,
            inputs: Vec::new(),
            outputs: Vec::new(),
            signers: Vec::new(),
        }
    }

    impl Tx {
        fn spends(self, tx: u8, index: u32) -> Self {
            self.spends_ref(r(tx, index))
        }

        fn spends_ref(mut self, input: OutputRef) -> Self {
            self.inputs.push(input);
            self
        }

        fn signed_by(mut self, signer: Hash28) -> Self {
            self.signers.push(signer);
            self
        }

        fn with(mut self, mut output: TxOutput) -> Self {
            output.index = u32::try_from(self.outputs.len()).expect("a few outputs");
            self.outputs.push(output);
            self
        }

        fn pays(self, payment: Hash28, lovelace: u64, datum: Option<Vec<u8>>) -> Self {
            self.with(TxOutput {
                index: 0,
                payment,
                lovelace,
                tokens: Vec::new(),
                inline_datum: datum,
            })
        }

        fn parameters(self, datum: &ParametersDatum) -> Self {
            self.pays(PARAMS, 2, Some(encode_parameters(datum)))
        }

        fn node(self, datum: &NodeDatum) -> Self {
            self.pays(NODES, DEPOSIT, Some(encode_node(datum)))
        }

        fn topic(self, datum: &TopicDatum) -> Self {
            self.pays(TOPICS, 2, Some(encode_topic(datum)))
        }

        /// The transaction as the index is given it, at a position.
        fn placed(self, height: u64, tx_index: u32) -> ChainTx {
            ChainTx {
                position: TxPosition { height, tx_index },
                slot: Slot(height),
                tx_hash: [self.id; 32],
                inputs: self.inputs,
                outputs: self.outputs,
                required_signers: self.signers,
            }
        }

        fn at(&self, height: u64, tx_index: u32) -> ChainTx {
            self.clone().placed(height, tx_index)
        }
    }

    fn index_of(config: DeploymentConfig) -> RegistryIndex {
        RegistryIndex::new(config, Arc::new(CipRules))
    }

    fn untokened() -> DeploymentConfig {
        DeploymentConfig {
            parameter_script: PARAMS,
            parameter_token: None,
        }
    }

    fn tokened() -> DeploymentConfig {
        DeploymentConfig {
            parameter_script: PARAMS,
            parameter_token: Some((POLICY, NAME.to_vec())),
        }
    }

    /// An index and the height of the last block given to it: each
    /// transaction applied is a block of its own.
    struct Reader {
        index: RegistryIndex,
        height: u64,
    }

    impl Reader {
        fn of(config: DeploymentConfig) -> Self {
            Self {
                index: index_of(config),
                height: 0,
            }
        }

        /// A reader of a deployment with no token that has read nothing.
        fn new() -> Self {
            Self::of(untokened())
        }

        /// A reader that has read the parameter output, which transaction
        /// `d0` created as its output 0.
        fn deployed() -> Self {
            let mut reader = Self::new();
            reader.apply(tx(0xd0).parameters(&parameters()));
            reader
        }

        fn apply(&mut self, tx: Tx) -> Applied {
            self.height += 1;
            self.index
                .apply(&tx.placed(self.height, 0))
                .expect("a transaction after the last")
        }

        fn view(&self) -> RegistryView {
            self.index.view().expect("the registries can be read")
        }

        fn node(&self, n: u8) -> Option<NodeDatum> {
            self.view().nodes.get(&key(n)).cloned()
        }

        fn topic(&self, id: [u8; 32]) -> Option<TopicDatum> {
            self.view().topics.get(&id).cloned()
        }
    }

    // ---- the parameter output ----

    #[test]
    fn without_a_parameter_output_there_is_no_view() {
        let mut reader = Reader::new();
        assert_eq!(reader.index.view(), Err(ViewError::ParameterAbsent));
        assert_eq!(reader.index.watched(), [PARAMS]);

        reader.apply(tx(1).pays(ELSEWHERE, 5, None));
        reader.apply(
            tx(2)
                .signed_by(ALICE)
                .node(&registration(1, Credential::Key(ALICE))),
        );
        assert_eq!(reader.index.view(), Err(ViewError::ParameterAbsent));
        assert_eq!(reader.index.watched(), [PARAMS]);
    }

    #[test]
    fn the_parameter_output_is_read() {
        let mut reader = Reader::new();
        let applied = reader.apply(tx(1).parameters(&parameters()));
        assert_eq!(
            reader.index.view(),
            Ok(RegistryView {
                parameters: parameters(),
                nodes: BTreeMap::new(),
                topics: BTreeMap::new(),
            }),
        );
        assert_eq!(reader.index.watched(), [PARAMS, NODES, TOPICS]);
        assert_eq!(reader.index.unread(), 0);
        assert_eq!(applied, Applied::default());
    }

    #[test]
    fn an_output_whose_datum_is_not_parameters_is_no_parameter_output() {
        let node = encode_node(&registration(1, Credential::Key(ALICE)));
        let mut cut = encode_parameters(&parameters());
        cut.pop();
        let cases: Vec<(&str, Option<Vec<u8>>)> = vec![
            ("no inline datum", None),
            ("no bytes", Some(Vec::new())),
            ("not Plutus Data", Some(vec![0xff])),
            ("another datum", Some(node)),
            ("cut short", Some(cut)),
        ];
        for (what, datum) in cases {
            let mut reader = Reader::new();
            reader.apply(tx(1).pays(PARAMS, 2, datum));
            assert_eq!(
                reader.index.view(),
                Err(ViewError::ParameterAbsent),
                "{what}"
            );
            assert_eq!(reader.index.watched(), [PARAMS], "{what}");
            assert_eq!(reader.index.unread(), 1, "{what}");
        }

        // The datum at another credential is nothing to the reader.
        let mut reader = Reader::new();
        reader.apply(tx(1).pays(ELSEWHERE, 2, Some(encode_parameters(&parameters()))));
        assert_eq!(reader.index.view(), Err(ViewError::ParameterAbsent));
        assert_eq!(reader.index.unread(), 0);
    }

    /// No script runs when an output is created, so anyone can pay the
    /// parameter script a second output. Without a token to tell them
    /// apart the reader has no parameters.
    #[test]
    fn a_second_parameter_output_makes_the_parameters_ambiguous() {
        let mut theirs = parameters();
        theirs.t_epoch = 1;
        for second in [parameters(), theirs] {
            let mut reader = Reader::deployed();
            reader.apply(tx(1).parameters(&second));
            assert_eq!(reader.index.view(), Err(ViewError::ParameterAmbiguous));

            // Until one of the two is spent.
            reader.apply(tx(2).spends(1, 0));
            assert_eq!(reader.view().parameters, parameters());
        }
    }

    #[test]
    fn two_parameter_outputs_of_one_transaction_are_ambiguous() {
        let mut reader = Reader::new();
        reader.apply(tx(1).parameters(&parameters()).parameters(&parameters()));
        assert_eq!(reader.index.view(), Err(ViewError::ParameterAmbiguous));
    }

    #[test]
    fn a_spent_parameter_output_is_absent_until_it_is_made_again() {
        let mut reader = Reader::deployed();
        reader.apply(tx(1).spends(0xd0, 0));
        assert_eq!(reader.index.view(), Err(ViewError::ParameterAbsent));
        // The registries stay watched: their entries are still followed.
        assert_eq!(reader.index.watched(), [PARAMS, NODES, TOPICS]);

        reader.apply(tx(2).parameters(&parameters()));
        assert_eq!(reader.view().parameters, parameters());
    }

    fn token(policy: Hash28, name: &[u8], quantity: u64) -> Token {
        Token {
            policy,
            name: name.to_vec(),
            quantity,
        }
    }

    /// An output at the parameter script with the deployment's parameters
    /// and these tokens.
    fn holding(tokens: Vec<Token>) -> TxOutput {
        TxOutput {
            index: 0,
            payment: PARAMS,
            lovelace: 2,
            tokens,
            inline_datum: Some(encode_parameters(&parameters())),
        }
    }

    #[test]
    fn with_a_token_the_parameter_output_is_the_one_that_holds_exactly_one() {
        let other_policy = [0x71; 28];
        let refused: Vec<(&str, Vec<Token>)> = vec![
            ("no token", vec![]),
            ("another policy", vec![token(other_policy, NAME, 1)]),
            ("a shorter name", vec![token(POLICY, b"param", 1)]),
            ("a longer name", vec![token(POLICY, b"params2", 1)]),
            ("no name", vec![token(POLICY, b"", 1)]),
            ("none of it", vec![token(POLICY, NAME, 0)]),
            ("two of it", vec![token(POLICY, NAME, 2)]),
            (
                "one and one",
                vec![token(POLICY, NAME, 1), token(POLICY, NAME, 1)],
            ),
            (
                "quantities that wrap around to one",
                vec![token(POLICY, NAME, u64::MAX), token(POLICY, NAME, 2)],
            ),
        ];
        for (what, tokens) in refused {
            let mut reader = Reader::of(tokened());
            reader.apply(tx(1).with(holding(tokens)));
            assert_eq!(
                reader.index.view(),
                Err(ViewError::ParameterAbsent),
                "{what}"
            );
            assert_eq!(reader.index.watched(), [PARAMS], "{what}");
            assert_eq!(reader.index.unread(), 1, "{what}");
        }

        let accepted: Vec<(&str, Vec<Token>)> = vec![
            ("one", vec![token(POLICY, NAME, 1)]),
            (
                "one beside other tokens",
                vec![
                    token(other_policy, NAME, 5),
                    token(POLICY, NAME, 1),
                    token(POLICY, b"other", 3),
                ],
            ),
            (
                "one and none",
                vec![token(POLICY, NAME, 0), token(POLICY, NAME, 1)],
            ),
        ];
        for (what, tokens) in accepted {
            let mut reader = Reader::of(tokened());
            reader.apply(tx(1).with(holding(tokens)));
            assert_eq!(reader.view().parameters, parameters(), "{what}");
            assert_eq!(reader.index.unread(), 0, "{what}");
        }
    }

    /// Someone pays the parameter script outputs that name registries of
    /// their own, before the deployment's output and after it. They hold no
    /// token: they are not parameter outputs, do not make the parameters
    /// ambiguous, and their registries are never watched.
    #[test]
    fn an_output_without_the_token_is_no_second_parameter_output() {
        let mut theirs = parameters();
        theirs.node_registry = [0x99; 28];
        theirs.topic_registry = [0x98; 28];
        theirs.deposit = 1;

        let mut reader = Reader::of(tokened());
        reader.apply(tx(1).parameters(&theirs));
        reader.apply(tx(2).with(holding(vec![token(POLICY, NAME, 1)])));
        reader.apply(tx(3).parameters(&theirs));

        assert_eq!(reader.view().parameters, parameters());
        assert_eq!(reader.index.watched(), [PARAMS, NODES, TOPICS]);
        assert_eq!(reader.index.unread(), 2);
    }

    /// One change to the parameters.
    type Change = Box<dyn Fn(&mut ParametersDatum)>;

    /// The view after the parameter output is spent and made again with
    /// `change` made to its datum.
    fn after(change: &dyn Fn(&mut ParametersDatum)) -> Result<RegistryView, ViewError> {
        let mut reader = Reader::deployed();
        let mut changed = parameters();
        change(&mut changed);
        assert_ne!(changed, parameters(), "the change changes something");
        reader.apply(tx(1).spends(0xd0, 0).parameters(&changed));
        reader.index.view()
    }

    #[test]
    fn the_registries_cannot_change() {
        let changes: Vec<(&str, Change)> = vec![
            ("node registry", Box::new(|p| p.node_registry = [0x99; 28])),
            (
                "topic registry",
                Box::new(|p| p.topic_registry = [0x99; 28]),
            ),
            (
                "exchanged",
                Box::new(|p| std::mem::swap(&mut p.node_registry, &mut p.topic_registry)),
            ),
            (
                "a registry and the deposit",
                Box::new(|p| {
                    p.topic_registry = [0x99; 28];
                    p.deposit += 1;
                }),
            ),
        ];
        for (what, change) in changes {
            assert_eq!(after(&change), Err(ViewError::RegistriesChanged), "{what}");
        }
    }

    #[test]
    fn the_fixed_parameters_cannot_change() {
        let ledger = BeaconSource::LedgerEpochNonce {
            zero_epoch: 4,
            zero_slot: 345_600,
            epoch_length: 86_400,
            stabilisation_window: 34_560,
        };
        let changes: Vec<(&str, Change)> = vec![
            ("cutoff margin", Box::new(|p| p.cutoff_margin += 1)),
            ("minimum notice", Box::new(|p| p.min_notice += 1)),
            ("a greater deposit", Box::new(|p| p.deposit += 1)),
            ("a smaller deposit", Box::new(|p| p.deposit -= 1)),
            ("withdrawal delay", Box::new(|p| p.withdrawal_delay += 1)),
            (
                "the beacon's seed",
                Box::new(|p| {
                    p.beacon = BeaconSource::Deterministic {
                        seed: b"seee".to_vec(),
                        lead: 10,
                    };
                }),
            ),
            (
                "the beacon's lead",
                Box::new(|p| {
                    p.beacon = BeaconSource::Deterministic {
                        seed: b"seed".to_vec(),
                        lead: 11,
                    };
                }),
            ),
            (
                "the kind of beacon",
                Box::new(move |p| p.beacon = ledger.clone()),
            ),
        ];
        for (what, change) in changes {
            assert_eq!(
                after(&change),
                Err(ViewError::ImmutableFieldChanged),
                "{what}"
            );
        }
    }

    #[test]
    fn the_schedule_and_the_authority_may_change() {
        let changes: Vec<(&str, Change)> = vec![
            ("epoch length", Box::new(|p| p.t_epoch = 700)),
            (
                "anchor",
                Box::new(|p| {
                    p.anchor_epoch = EpochIndex::new(5);
                    p.anchor_slot = Slot(2800);
                }),
            ),
            (
                "pending change",
                Box::new(|p| {
                    p.pending = Some(PendingChange {
                        t_epoch: 900,
                        effective_from: EpochIndex::new(7),
                    });
                }),
            ),
            (
                "no authority",
                Box::new(|p| p.authority = Authority::Immutable),
            ),
            (
                "another authority",
                Box::new(|p| p.authority = Authority::Authorised(Credential::Script([1; 28]))),
            ),
        ];
        for (what, change) in changes {
            let mut expected = parameters();
            change(&mut expected);
            assert_eq!(
                after(&change).map(|view| view.parameters),
                Ok(expected),
                "{what}"
            );
        }
    }

    /// The measure is the first parameter output read, not the one before
    /// the current: a second change does not settle a first, and a return
    /// to the first values does.
    #[test]
    fn the_values_first_read_stay_the_measure() {
        let mut reader = Reader::deployed();
        let mut changed = parameters();
        changed.deposit = DEPOSIT + 1;
        reader.apply(tx(1).spends(0xd0, 0).parameters(&changed));
        assert_eq!(reader.index.view(), Err(ViewError::ImmutableFieldChanged));

        reader.apply(tx(2).spends(1, 0).parameters(&changed));
        assert_eq!(reader.index.view(), Err(ViewError::ImmutableFieldChanged));

        reader.apply(tx(3).spends(2, 0).parameters(&parameters()));
        assert_eq!(reader.view().parameters, parameters());
    }

    /// On a deployment with no token, someone pays the script a second
    /// output that names a registry of their own, and the first output is
    /// then spent. Theirs is the only one left, and it is not read as the
    /// deployment's: the registries stay the ones first read.
    #[test]
    fn a_later_output_that_names_other_registries_does_not_move_them() {
        let mut theirs = parameters();
        theirs.node_registry = [0x99; 28];

        let mut reader = Reader::deployed();
        reader.apply(tx(1).parameters(&theirs));
        reader.apply(tx(2).spends(0xd0, 0));
        assert_eq!(reader.index.view(), Err(ViewError::RegistriesChanged));
        assert_eq!(reader.index.watched(), [PARAMS, NODES, TOPICS]);
    }

    // ---- node entries ----

    #[test]
    fn a_registration_with_proof_signature_and_deposit_is_an_entry() {
        let mut reader = Reader::deployed();
        let entry = registration(1, Credential::Key(ALICE));
        let applied = reader.apply(tx(1).signed_by(BOB).signed_by(ALICE).node(&entry));
        assert_eq!(reader.view().nodes, BTreeMap::from([(key(1), entry)]));
        assert!(reader.view().topics.is_empty());
        assert!(applied.policies.is_empty());
        assert_eq!(reader.index.unread(), 0);
    }

    /// Mallory wants the entry of node 1, whose key she does not hold. She
    /// names herself operator, signs the transaction and locks the deposit.
    /// What she cannot make is the signature by the node's key.
    #[test]
    fn a_registration_without_the_node_key_s_proof_is_not_an_entry() {
        let honest = registration(1, Credential::Key(ALICE));
        let hers = registration(1, Credential::Key(MALLORY));
        let mut one_bit = hers.proof;
        one_bit[63] ^= 0x01;
        let forged: Vec<(&str, [u8; 64])> = vec![
            ("signed with her own node key", proof(2, &MALLORY)),
            ("the proof of the honest registration", honest.proof),
            ("no signature", [0; 64]),
            ("a signature with one bit changed", one_bit),
        ];
        for (what, proof) in forged {
            let mut reader = Reader::deployed();
            let entry = NodeDatum {
                proof,
                ..hers.clone()
            };
            reader.apply(tx(1).signed_by(MALLORY).node(&entry));
            assert_eq!(reader.node(1), None, "{what}");
            assert_eq!(reader.index.unread(), 0, "{what}");
        }

        // The control: with the node key's signature it is an entry.
        let mut reader = Reader::deployed();
        reader.apply(tx(1).signed_by(MALLORY).node(&hers));
        assert_eq!(reader.node(1), Some(hers));
    }

    /// The datum of a registration is public, proof and all. Mallory copies
    /// Alice's into a transaction of her own, which Alice does not sign.
    #[test]
    fn a_registration_the_operator_did_not_sign_is_not_an_entry() {
        let entry = registration(1, Credential::Key(ALICE));
        for signers in [vec![], vec![MALLORY], vec![BOB, MALLORY]] {
            let mut reader = Reader::deployed();
            let mut copy = tx(1).node(&entry);
            copy.signers.clone_from(&signers);
            reader.apply(copy);
            assert_eq!(reader.node(1), None, "{signers:?}");
        }
    }

    /// A script's authorisation cannot be read from a transaction's
    /// required signers, so a script operator makes no entry: not even
    /// when its hash is listed as a signer and the proof is over that hash.
    #[test]
    fn a_script_cannot_be_the_operator() {
        let mut reader = Reader::deployed();
        let entry = registration(1, Credential::Script(ALICE));
        assert!(verify_proof(
            &Ed25519Verifier,
            &entry.node_id,
            &ALICE,
            &entry.proof
        ));
        reader.apply(tx(1).signed_by(ALICE).node(&entry));
        assert_eq!(reader.node(1), None);
    }

    #[test]
    fn a_registration_that_does_not_lock_the_deposit_is_not_an_entry() {
        let cases = [
            (DEPOSIT - 1, DEPOSIT, false),
            (DEPOSIT, DEPOSIT - 1, false),
            (0, DEPOSIT, false),
            (DEPOSIT, 0, false),
            (u64::MAX, DEPOSIT - 1, false),
            (DEPOSIT - 1, u64::MAX, false),
            (DEPOSIT, DEPOSIT, true),
            (DEPOSIT + 1, DEPOSIT, true),
            (DEPOSIT, DEPOSIT + 1, true),
            (u64::MAX, u64::MAX, true),
        ];
        for (held, stated, is_entry) in cases {
            let mut reader = Reader::deployed();
            let entry = NodeDatum {
                deposit: stated,
                ..registration(1, Credential::Key(ALICE))
            };
            reader.apply(
                tx(1)
                    .signed_by(ALICE)
                    .pays(NODES, held, Some(encode_node(&entry))),
            );
            assert_eq!(
                reader.node(1).is_some(),
                is_entry,
                "{held} held, {stated} stated"
            );
        }
    }

    /// The deposit is the one the parameters first stated, also for an
    /// entry created while the parameter output is spent.
    #[test]
    fn the_deposit_is_read_from_the_parameters() {
        let mut richer = parameters();
        richer.deposit = DEPOSIT + 50;
        let mut reader = Reader::new();
        reader.apply(tx(0xd0).parameters(&richer));
        reader.apply(tx(0xd1).spends(0xd0, 0));
        let entry = registration(1, Credential::Key(ALICE));
        reader.apply(tx(1).signed_by(ALICE).node(&entry));
        reader.apply(tx(0xd2).parameters(&richer));
        assert_eq!(reader.node(1), None);
    }

    /// One key, two registrations that each pass every rule: the key's
    /// holder signed a proof for each operator. The earlier is the entry,
    /// whatever happens to either afterwards.
    #[test]
    fn of_two_registrations_of_one_key_the_earlier_is_the_entry() {
        let mut reader = Reader::deployed();
        let first = registration(1, Credential::Key(ALICE));
        let second = registration(1, Credential::Key(BOB));
        // The earlier has the greater transaction identifier: what decides
        // is the place on the chain.
        reader.apply(tx(0x90).signed_by(ALICE).node(&first));
        reader.apply(tx(0x10).signed_by(BOB).node(&second));
        assert_eq!(reader.node(1), Some(first.clone()));

        // The later one is updated.
        let second = NodeDatum {
            topics: BTreeSet::from([[0x72; 32]]),
            ..second
        };
        reader.apply(tx(0x11).spends(0x10, 0).node(&second));
        assert_eq!(reader.node(1), Some(first.clone()));

        // The earlier one is updated, after everything that happened to the
        // later: it keeps the place of its registration.
        let first = NodeDatum {
            topics: BTreeSet::from([[0x73; 32]]),
            ..first
        };
        reader.apply(tx(0x91).spends(0x90, 0).node(&first));
        assert_eq!(reader.node(1), Some(first));

        // The earlier one is spent and not made again: the later is the
        // entry.
        reader.apply(tx(0x92).spends(0x91, 0));
        assert_eq!(reader.node(1), Some(second));

        reader.apply(tx(0x12).spends(0x11, 0));
        assert_eq!(reader.node(1), None);
    }

    /// An output that fails a rule is no entry at all, so it does not stand
    /// in the way of the key's holder: Mallory squats node 1's key twice
    /// before node 1 registers.
    #[test]
    fn an_output_that_is_no_entry_does_not_take_the_key() {
        let mut reader = Reader::deployed();
        let honest = registration(1, Credential::Key(ALICE));
        let unproven = NodeDatum {
            proof: proof(2, &MALLORY),
            ..registration(1, Credential::Key(MALLORY))
        };
        reader.apply(tx(1).signed_by(MALLORY).node(&unproven));
        reader.apply(tx(2).signed_by(MALLORY).node(&honest));
        assert_eq!(reader.node(1), None);

        reader.apply(tx(3).signed_by(ALICE).node(&honest));
        assert_eq!(reader.node(1), Some(honest));
    }

    /// A node output that is no entry is held all the same, since what
    /// continues it can be one. How many node outputs the index holds can
    /// be asked.
    #[test]
    fn node_outputs_that_are_no_entries_are_held_and_counted() {
        let mut reader = Reader::deployed();
        assert_eq!(reader.index.node_outputs(), 0);

        let unproven = NodeDatum {
            proof: [0; 64],
            ..registration(1, Credential::Key(ALICE))
        };
        let other = registration(2, Credential::Key(ALICE));
        reader.apply(
            tx(1)
                .signed_by(ALICE)
                .spends(9, 0)
                .node(&unproven)
                .node(&unproven)
                .pays(NODES, DEPOSIT, None)
                .topic(&topic(derived(r(9, 0)), DatumPolicy::Open)),
        );
        reader.apply(tx(2).signed_by(ALICE).node(&other));
        assert_eq!(reader.view().nodes, BTreeMap::from([(key(2), other)]));
        assert_eq!(reader.index.node_outputs(), 3);

        reader.apply(tx(3).spends(1, 0).spends(2, 0));
        assert_eq!(reader.index.node_outputs(), 1);
    }

    /// An update spends the entry, which runs the registry's script: the
    /// reader takes the operator's authorisation from the entry it
    /// continues and asks for no signature while the operator stays.
    #[test]
    fn an_update_continues_the_entry() {
        let mut reader = Reader::deployed();
        let first = registration(1, Credential::Key(ALICE));
        reader.apply(tx(1).signed_by(ALICE).node(&first));
        let retired = NodeDatum {
            state: NodeEntryState::Withdrawing {
                claimable_from: EpochIndex::new(9),
            },
            ..first
        };
        reader.apply(tx(2).spends(1, 0).node(&retired));
        assert_eq!(reader.node(1), Some(retired));
    }

    #[test]
    fn a_changed_operator_is_checked_again() {
        let first = registration(1, Credential::Key(ALICE));
        let moved = registration(1, Credential::Key(BOB));
        let to_script = registration(1, Credential::Script(ALICE));
        let cases = [
            ("the new operator signs", moved.clone(), vec![BOB], true),
            (
                "only the old operator signs",
                moved.clone(),
                vec![ALICE],
                false,
            ),
            ("nobody signs", moved, vec![], false),
            (
                "the key hash becomes a script hash",
                to_script,
                vec![ALICE],
                false,
            ),
        ];
        for (what, next, signers, is_entry) in cases {
            let mut reader = Reader::deployed();
            reader.apply(tx(1).signed_by(ALICE).node(&first));
            let mut update = tx(2).spends(1, 0).node(&next);
            update.signers = signers;
            reader.apply(update);
            assert_eq!(reader.node(1), is_entry.then_some(next), "{what}");
        }
    }

    /// Mallory makes an output under node 1's key early, with herself as
    /// operator and no proof. When node 1 has registered she spends her
    /// output and puts a copy of the honest datum in its place. The copy
    /// stands as early as her output did and carries a valid proof, but its
    /// operator is new to it and did not sign.
    #[test]
    fn a_copied_registration_gains_nothing_by_continuing_another_output() {
        let mut reader = Reader::deployed();
        let honest = registration(1, Credential::Key(ALICE));
        let squat = NodeDatum {
            proof: [0; 64],
            ..registration(1, Credential::Key(MALLORY))
        };
        reader.apply(tx(1).signed_by(MALLORY).node(&squat));
        reader.apply(tx(2).signed_by(ALICE).node(&honest));
        reader.apply(tx(3).spends(1, 0).signed_by(MALLORY).node(&honest));
        assert_eq!(reader.node(1), Some(honest));

        // Her copy is no entry either once the honest one is gone.
        reader.apply(tx(4).spends(2, 0));
        assert_eq!(reader.node(1), None);
    }

    /// What the creating transaction lacked, a later one does not supply
    /// while the operator stays the same: the entry is as authorised as it
    /// was created.
    #[test]
    fn an_entry_the_operator_did_not_sign_stays_unauthorised_when_continued() {
        let mut reader = Reader::deployed();
        let entry = registration(1, Credential::Key(ALICE));
        reader.apply(tx(1).node(&entry));
        reader.apply(tx(2).spends(1, 0).signed_by(ALICE).node(&entry));
        assert_eq!(reader.node(1), None);
    }

    #[test]
    fn a_continuation_is_held_to_the_proof_and_the_deposit_again() {
        let first = registration(1, Credential::Key(ALICE));
        let unproven = NodeDatum {
            proof: [0; 64],
            ..first.clone()
        };
        let understated = NodeDatum {
            deposit: DEPOSIT - 1,
            ..first.clone()
        };
        let updates = [
            ("no proof", tx(2).spends(1, 0).node(&unproven)),
            ("less stated", tx(2).spends(1, 0).node(&understated)),
            (
                "less held",
                tx(2)
                    .spends(1, 0)
                    .pays(NODES, DEPOSIT - 1, Some(encode_node(&first))),
            ),
        ];
        for (what, update) in updates {
            let mut reader = Reader::deployed();
            reader.apply(tx(1).signed_by(ALICE).node(&first));
            reader.apply(update);
            assert_eq!(reader.node(1), None, "{what}");
        }
    }

    /// An entry that loses its proof and gets it back stands where it was
    /// registered: an entry registered in between counts only meanwhile.
    #[test]
    fn a_continuation_keeps_the_place_of_its_registration() {
        let mut reader = Reader::deployed();
        let first = registration(1, Credential::Key(ALICE));
        let second = registration(1, Credential::Key(BOB));
        let unproven = NodeDatum {
            proof: [0; 64],
            ..first.clone()
        };
        reader.apply(tx(1).signed_by(ALICE).node(&first));
        reader.apply(tx(2).spends(1, 0).node(&unproven));
        reader.apply(tx(3).signed_by(BOB).node(&second));
        assert_eq!(reader.node(1), Some(second));

        reader.apply(tx(4).spends(2, 0).node(&first));
        assert_eq!(reader.node(1), Some(first));
    }

    /// A transaction spends Alice's entry for node 1 and pays the registry
    /// an output under node 2's key, with Alice as operator and node 2's
    /// proof. The output continues nothing: it is a registration of node 2
    /// and needs Alice's signature as one.
    #[test]
    fn spending_an_entry_lends_its_standing_to_no_other_key() {
        let first = registration(1, Credential::Key(ALICE));
        let other = registration(2, Credential::Key(ALICE));
        for (signers, is_entry) in [(vec![], false), (vec![ALICE], true)] {
            let mut reader = Reader::deployed();
            reader.apply(tx(1).signed_by(ALICE).node(&first));
            let mut next = tx(2).spends(1, 0).node(&other);
            next.signers = signers;
            reader.apply(next);
            assert_eq!(reader.node(1), None);
            assert_eq!(reader.node(2), is_entry.then_some(other.clone()));
        }
    }

    /// A key registered again after its entry was spent is registered then,
    /// and stands behind what was registered in between.
    #[test]
    fn a_registration_after_the_entry_was_spent_starts_anew() {
        let mut reader = Reader::deployed();
        let first = registration(1, Credential::Key(ALICE));
        let second = registration(1, Credential::Key(BOB));
        reader.apply(tx(1).signed_by(ALICE).node(&first));
        reader.apply(tx(2).signed_by(BOB).node(&second));
        reader.apply(tx(3).spends(1, 0));
        reader.apply(tx(4).signed_by(ALICE).node(&first));
        assert_eq!(reader.node(1), Some(second));
    }

    #[test]
    fn of_two_outputs_that_continue_one_entry_the_lower_is_the_entry() {
        let mut reader = Reader::deployed();
        let first = registration(1, Credential::Key(ALICE));
        let lower = NodeDatum {
            topics: BTreeSet::from([[0x72; 32]]),
            ..first.clone()
        };
        let upper = NodeDatum {
            topics: BTreeSet::from([[0x73; 32]]),
            ..first.clone()
        };
        reader.apply(tx(1).signed_by(ALICE).node(&first));
        reader.apply(tx(2).spends(1, 0).node(&lower).node(&upper));
        assert_eq!(reader.node(1), Some(lower));
        reader.apply(tx(3).spends(2, 0));
        assert_eq!(reader.node(1), Some(upper));
    }

    /// One transaction registers a key twice, each with all a registration
    /// needs. The lower output is the entry. Spent and made again by a
    /// transaction with a greater identifier, it keeps its place ahead of
    /// the other: an entry's place is the transaction that registered it
    /// and its output there.
    #[test]
    fn a_continued_registration_keeps_its_place_among_the_outputs_of_its_transaction() {
        let mut reader = Reader::deployed();
        let lower = registration(1, Credential::Key(ALICE));
        let upper = registration(1, Credential::Key(BOB));
        reader.apply(
            tx(1)
                .signed_by(ALICE)
                .signed_by(BOB)
                .node(&lower)
                .node(&upper),
        );
        assert_eq!(reader.node(1), Some(lower.clone()));

        let changed = NodeDatum {
            topics: BTreeSet::from([[0x72; 32]]),
            ..lower
        };
        reader.apply(tx(2).spends(1, 0).node(&changed));
        assert_eq!(reader.node(1), Some(changed));

        reader.apply(tx(3).spends(2, 0));
        assert_eq!(reader.node(1), Some(upper));
    }

    /// When a transaction spends two outputs under one key, an output that
    /// continues them continues the earlier registered of those that passed
    /// every rule, in whatever order the transaction lists its inputs. An
    /// output that is no entry, which anyone can pay the registry ahead of
    /// a registration, takes nothing from the entry it is spent with.
    #[test]
    fn a_continuation_of_two_outputs_continues_the_earlier_registered_that_was_valid() {
        let entry = registration(1, Credential::Key(ALICE));
        let rival = registration(1, Credential::Key(BOB));
        let merged = NodeDatum {
            topics: BTreeSet::from([[0x72; 32]]),
            ..entry.clone()
        };
        for inputs in [[r(1, 0), r(3, 0)], [r(3, 0), r(1, 0)]] {
            let merging = || tx(4).spends_ref(inputs[0]).spends_ref(inputs[1]);

            // The earlier is a copy of Alice's registration that she did
            // not sign, the later is her registration. Between the two Bob
            // registered the key.
            let mut reader = Reader::deployed();
            reader.apply(tx(1).node(&entry));
            reader.apply(tx(2).signed_by(BOB).node(&rival));
            reader.apply(tx(3).signed_by(ALICE).node(&entry));
            reader.apply(merging().node(&merged));
            // The output stands where her registration stood, behind
            // Bob's, and not where the copy stood.
            assert_eq!(reader.node(1), Some(rival.clone()), "{inputs:?}");
            // And it is as authorised as her registration was.
            reader.apply(tx(5).spends(2, 0));
            assert_eq!(reader.node(1), Some(merged.clone()), "{inputs:?}");

            // Both were valid: the output stands where the earlier stood,
            // ahead of Bob's.
            let mut reader = Reader::deployed();
            reader.apply(tx(1).signed_by(ALICE).node(&entry));
            reader.apply(tx(2).signed_by(BOB).node(&rival));
            reader.apply(tx(3).signed_by(ALICE).node(&entry));
            reader.apply(merging().node(&merged));
            assert_eq!(reader.node(1), Some(merged.clone()), "{inputs:?}");

            // The earlier was valid, the later a copy she did not sign.
            let mut reader = Reader::deployed();
            reader.apply(tx(1).signed_by(ALICE).node(&entry));
            reader.apply(tx(2).signed_by(BOB).node(&rival));
            reader.apply(tx(3).node(&entry));
            reader.apply(merging().node(&merged));
            assert_eq!(reader.node(1), Some(merged.clone()), "{inputs:?}");
        }
    }

    /// Of two spent outputs under one key neither of which passed every
    /// rule, the earlier registered is continued, with its standing.
    #[test]
    fn a_continuation_of_two_outputs_that_were_no_entries_continues_the_earlier() {
        let entry = registration(1, Credential::Key(ALICE));
        let short = NodeDatum {
            deposit: DEPOSIT - 1,
            ..entry.clone()
        };
        for inputs in [[r(1, 0), r(2, 0)], [r(2, 0), r(1, 0)]] {
            let merging = || tx(3).spends_ref(inputs[0]).spends_ref(inputs[1]);

            // The earlier was not signed. The later was, and stated too
            // small a deposit.
            let mut reader = Reader::deployed();
            reader.apply(tx(1).node(&entry));
            reader.apply(tx(2).signed_by(ALICE).node(&short));
            reader.apply(merging().node(&entry));
            assert_eq!(reader.node(1), None, "{inputs:?}");

            // The earlier was signed and stated too small a deposit. The
            // later was not signed.
            let mut reader = Reader::deployed();
            reader.apply(tx(1).signed_by(ALICE).node(&short));
            reader.apply(tx(2).node(&entry));
            reader.apply(merging().node(&entry));
            assert_eq!(reader.node(1), Some(entry.clone()), "{inputs:?}");
        }
    }

    fn withdrawing(datum: &NodeDatum, claimable_from: u64) -> NodeDatum {
        NodeDatum {
            state: NodeEntryState::Withdrawing {
                claimable_from: EpochIndex::new(claimable_from),
            },
            ..datum.clone()
        }
    }

    #[test]
    fn a_withdrawing_entry_stays_an_entry_until_its_output_is_spent() {
        let mut reader = Reader::deployed();
        let active = registration(1, Credential::Key(ALICE));
        let retired = withdrawing(&active, 9);
        reader.apply(tx(1).signed_by(ALICE).node(&active));
        reader.apply(tx(2).spends(1, 0).node(&retired));
        assert_eq!(reader.node(1), Some(retired.clone()));

        // It is still one when updated as a withdrawing entry.
        reader.apply(tx(3).spends(2, 0).node(&retired));
        assert_eq!(reader.node(1), Some(retired));
        reader.apply(tx(4).spends(3, 0));
        assert_eq!(reader.node(1), None);
    }

    /// No script runs when an output is created, so nothing computes the
    /// epoch from which a registration that says it is withdrawing could
    /// be claimed: Mallory writes one that she can claim at once, with a
    /// key she holds, her signature and the deposit. Its key would count
    /// as a registered identity for a deposit locked for one block. It is
    /// no entry, and nothing that continues it is one.
    #[test]
    fn a_registration_that_says_it_is_withdrawing_is_not_an_entry() {
        let active = registration(1, Credential::Key(MALLORY));
        for claimable_from in [0, 9, u64::MAX] {
            let born = withdrawing(&active, claimable_from);
            let mut reader = Reader::deployed();
            reader.apply(tx(1).signed_by(MALLORY).node(&born));
            assert_eq!(reader.node(1), None, "{claimable_from}");
            assert_eq!(reader.index.unread(), 0, "{claimable_from}");

            // Continued as it is, with her signature again.
            reader.apply(tx(2).spends(1, 0).signed_by(MALLORY).node(&born));
            assert_eq!(reader.node(1), None, "{claimable_from}");
            // Continued as an active entry.
            reader.apply(tx(3).spends(2, 0).signed_by(MALLORY).node(&active));
            assert_eq!(reader.node(1), None, "{claimable_from}");

            // It does not stand in the way of a registration of the key.
            let honest = registration(1, Credential::Key(ALICE));
            reader.apply(tx(4).signed_by(ALICE).node(&honest));
            assert_eq!(reader.node(1), Some(honest), "{claimable_from}");
        }

        // The control: the same registration, active, is an entry.
        let mut reader = Reader::deployed();
        reader.apply(tx(1).signed_by(MALLORY).node(&active));
        assert_eq!(reader.node(1), Some(active));
    }

    /// A change of operator is a continuation, not a registration: the
    /// entry stays as it was registered, and an entry that was registered
    /// withdrawing does not become one with a new operator's signature.
    #[test]
    fn a_changed_operator_does_not_make_an_entry_of_one_registered_withdrawing() {
        let mut reader = Reader::deployed();
        let born = withdrawing(&registration(1, Credential::Key(MALLORY)), 0);
        reader.apply(tx(1).signed_by(MALLORY).node(&born));
        let moved = registration(1, Credential::Key(BOB));
        reader.apply(tx(2).spends(1, 0).signed_by(BOB).node(&moved));
        assert_eq!(reader.node(1), None);

        // The same output, with nothing to continue, is a registration.
        reader.apply(tx(3).signed_by(BOB).node(&moved));
        assert_eq!(reader.node(1), Some(moved));
    }

    // ---- topic entries ----

    /// The CIP's vector for the derivation, through the rules the index is
    /// given.
    #[test]
    fn a_topic_derived_from_its_first_input_is_an_entry() {
        let mut tx_id = [0; 32];
        tx_id[31] = 0x01;
        let seed = OutputRef { tx_id, index: 0 };
        let id: [u8; 32] =
            hex::decode("852f36c8c08fd0013031bbb81b7bd5ac397393cd784556adf54c506cad41d37a")
                .expect("the vector is hexadecimal")
                .try_into()
                .expect("32 bytes");
        assert_eq!(
            CipRules.topic_id(&seed, &crate::chain::TopicAuthority::Key([0; 28])),
            id
        );

        let mut reader = Reader::deployed();
        let entry = topic(id, restricted(&[7]));
        let applied = reader.apply(tx(1).spends_ref(seed).topic(&entry));
        assert_eq!(reader.view().topics, BTreeMap::from([(id, entry)]));
        assert!(reader.view().nodes.is_empty());
        assert_eq!(applied.policies, [(id, Some(restricted(&[7])))]);
    }

    // ---- version 2 identifiers (feature 019) ----

    fn pq_authority() -> TopicAuthority {
        TopicAuthority::PostQuantum {
            signing: [0x5a; 32],
            recovery: Some([0x5b; 32]),
            cosigner: None,
            verifier: [0x5c; 28],
        }
    }

    #[test]
    fn a_post_quantum_topic_needs_the_identifier_that_binds_its_authority() {
        let seed = r(1, 0);
        let v2 = topic_id::derive_v2(&seed, &pq_authority().hash());
        let mut reader = Reader::deployed();
        let mut entry = topic(v2, restricted(&[7]));
        entry.authority = pq_authority();
        reader.apply(tx(1).spends_ref(seed).topic(&entry));
        assert_eq!(reader.topic(v2), Some(entry));

        // The version 1 identifier of the same seed names no post-quantum
        // topic: anyone could have created it in the authority's name.
        let mut reader = Reader::deployed();
        let mut entry = topic(derived(seed), restricted(&[7]));
        entry.authority = pq_authority();
        reader.apply(tx(1).spends_ref(seed).topic(&entry));
        assert!(reader.view().topics.is_empty());

        // Nor does the identifier of another authority.
        let mut other = pq_authority();
        if let TopicAuthority::PostQuantum { signing, .. } = &mut other {
            *signing = [0x5d; 32];
        }
        let mut reader = Reader::deployed();
        let mut entry = topic(topic_id::derive_v2(&seed, &other.hash()), restricted(&[7]));
        entry.authority = pq_authority();
        reader.apply(tx(1).spends_ref(seed).topic(&entry));
        assert!(reader.view().topics.is_empty());
    }

    #[test]
    fn the_first_input_is_the_smallest_in_whatever_order_they_are_listed() {
        let pairs = [
            (r(3, 7), r(4, 0)),
            (r(3, 1), r(3, 2)),
            (r(3, 2), r(3, 0x0100)),
        ];
        for (small, large) in pairs {
            for inputs in [[small, large], [large, small]] {
                let from = |seed: OutputRef| {
                    let mut reader = Reader::deployed();
                    let id = derived(seed);
                    let creation = tx(1).spends_ref(inputs[0]).spends_ref(inputs[1]);
                    reader.apply(creation.topic(&topic(id, DatumPolicy::Open)));
                    reader.topic(id).is_some()
                };
                assert!(from(small), "{inputs:?}");
                assert!(!from(large), "{inputs:?}");
            }
        }
    }

    /// A topic restricted to one publisher. Someone else pays the registry
    /// an output with the same identifier and an open policy: after the
    /// topic exists, and, seeing its creation coming, before. Their
    /// transaction cannot spend the input the identifier derives from.
    #[test]
    fn an_output_with_an_identifier_it_does_not_derive_is_no_topic_entry() {
        let id = derived(r(9, 0));
        let owners = topic(id, restricted(&[7]));
        let theirs = topic(id, DatumPolicy::Open);

        let mut reader = Reader::deployed();
        reader.apply(tx(1).spends(9, 0).topic(&owners));
        let applied = reader.apply(tx(2).spends(9, 1).topic(&theirs));
        assert_eq!(reader.topic(id), Some(owners.clone()));
        // Their output is none of the topic's: the transaction did not
        // touch the topic, and nothing is reported for it.
        assert!(applied.policies.is_empty());
        assert_eq!(reader.index.unread(), 1);

        let mut reader = Reader::deployed();
        let applied = reader.apply(tx(2).spends(9, 1).topic(&theirs));
        assert_eq!(reader.topic(id), None);
        assert!(applied.policies.is_empty());
        assert_eq!(reader.index.unread(), 1);
        reader.apply(tx(1).spends(9, 0).topic(&owners));
        assert_eq!(reader.topic(id), Some(owners));
    }

    /// An output with an identifier its transaction does not derive is
    /// read as nothing and not held, so it is nothing to continue. A
    /// transaction that spends it and pays the registry an output with its
    /// identifier is held to the derivation like any other: an owner whose
    /// creating transaction also spends a copy that someone planted
    /// creates the topic.
    #[test]
    fn an_output_that_derives_nothing_is_nothing_to_continue() {
        let id = derived(r(9, 0));
        let open = topic(id, DatumPolicy::Open);
        let mut reader = Reader::deployed();
        reader.apply(tx(0x20).spends(9, 1).topic(&topic(id, restricted(&[7]))));
        assert_eq!(reader.index.unread(), 1);

        let applied = reader.apply(tx(1).spends(0x20, 0).spends(9, 0).topic(&open));
        assert_eq!(reader.topic(id), Some(open));
        assert_eq!(applied.policies, [(id, Some(DatumPolicy::Open))]);
        assert_eq!(reader.index.unread(), 1);
    }

    /// Someone paid the registry an output with a topic's identifier
    /// before the topic was created. The owner spends it together with an
    /// output of the topic, to take back what it holds, and makes one
    /// output for both. The planted output is not held and stands nowhere:
    /// the new output continues the topic's, where that one stood, and not
    /// ahead of the topic's creation, in whatever order the transaction
    /// lists its inputs.
    #[test]
    fn a_topic_output_spent_with_one_planted_before_the_topic_is_continued() {
        let id = derived(r(9, 0));
        let [lower, upper, changed] =
            [restricted(&[7]), DatumPolicy::Open, restricted(&[8])].map(|policy| topic(id, policy));
        for inputs in [[r(0x20, 0), r(1, 1)], [r(1, 1), r(0x20, 0)]] {
            let mut reader = Reader::deployed();
            reader.apply(tx(0x20).spends(9, 1).topic(&upper));
            reader.apply(tx(1).spends(9, 0).topic(&lower).topic(&upper));

            // The upper of the topic's two outputs is spent with the
            // planted one. What is made for both stands behind the lower,
            // which stays the entry.
            let merging = tx(2).spends_ref(inputs[0]).spends_ref(inputs[1]);
            let applied = reader.apply(merging.topic(&changed));
            assert_eq!(reader.topic(id), Some(lower.clone()), "{inputs:?}");
            assert_eq!(applied.policies, [(id, Some(restricted(&[7])))]);
            assert_eq!(reader.index.unread(), 1);

            // The lower is spent: what continued the upper is an output of
            // the topic, and the entry now.
            let applied = reader.apply(tx(3).spends(1, 0));
            assert_eq!(reader.topic(id), Some(changed.clone()), "{inputs:?}");
            assert_eq!(applied.policies, [(id, Some(restricted(&[8])))]);
        }
    }

    #[test]
    fn a_topic_created_by_a_transaction_without_inputs_is_no_entry() {
        for id in [[0x7a; 32], [0; 32], derived(r(0, 0))] {
            let mut reader = Reader::deployed();
            reader.apply(tx(1).topic(&topic(id, DatumPolicy::Open)));
            assert_eq!(reader.topic(id), None);
            assert_eq!(reader.index.unread(), 1);
        }
    }

    #[test]
    fn of_two_outputs_one_transaction_creates_for_a_topic_the_lower_is_the_entry() {
        let id = derived(r(9, 0));
        let lower = topic(id, DatumPolicy::Open);
        let upper = topic(id, restricted(&[7]));

        let mut reader = Reader::deployed();
        let applied = reader.apply(tx(1).spends(9, 0).topic(&lower).topic(&upper));
        assert_eq!(reader.topic(id), Some(lower));
        assert_eq!(applied.policies, [(id, Some(DatumPolicy::Open))]);

        // The lower one is spent and not made again. The other is the entry
        // now, and its policy is one the chain confirms with this
        // transaction.
        let applied = reader.apply(tx(2).spends(1, 0));
        assert_eq!(reader.topic(id), Some(upper));
        assert_eq!(applied.policies, [(id, Some(restricted(&[7])))]);

        // The last output of the topic is spent: the topic has no entry,
        // and the transaction says so.
        let applied = reader.apply(tx(3).spends(1, 1));
        assert_eq!(reader.topic(id), None);
        assert_eq!(applied.policies, [(id, None)]);
    }

    /// A change of policy spends the entry and makes it again. The
    /// transaction's first input is then not the one the identifier derives
    /// from, and need not be: the entry continues.
    #[test]
    fn a_changed_policy_continues_the_topic() {
        let id = derived(r(9, 0));
        let mut reader = Reader::deployed();
        reader.apply(tx(1).spends(9, 0).topic(&topic(id, restricted(&[7, 8]))));

        let narrowed = topic(id, restricted(&[8]));
        let applied = reader.apply(tx(2).spends(0, 5).spends(1, 0).topic(&narrowed));
        assert_eq!(reader.topic(id), Some(narrowed));
        assert_eq!(applied.policies, [(id, Some(restricted(&[8])))]);

        let ending = TopicDatum {
            state: TopicEntryState::Ending {
                ends_at: EpochIndex::new(12),
            },
            ..topic(id, DatumPolicy::Open)
        };
        let applied = reader.apply(tx(3).spends(2, 0).topic(&ending));
        assert_eq!(reader.topic(id), Some(ending));
        assert_eq!(applied.policies, [(id, Some(DatumPolicy::Open))]);
    }

    /// A topic's creating transaction made two outputs for it. The one that
    /// is the entry is spent and made again: it keeps its place ahead of
    /// the other.
    #[test]
    fn a_continued_topic_keeps_the_place_of_its_creation() {
        let id = derived(r(9, 0));
        let mut reader = Reader::deployed();
        reader.apply(
            tx(1)
                .spends(9, 0)
                .topic(&topic(id, DatumPolicy::Open))
                .topic(&topic(id, restricted(&[7]))),
        );
        let changed = topic(id, restricted(&[8]));
        let applied = reader.apply(tx(2).spends(1, 0).topic(&changed));
        assert_eq!(reader.topic(id), Some(changed));
        assert_eq!(applied.policies, [(id, Some(restricted(&[8])))]);
    }

    /// When a transaction spends two outputs of one topic, an output that
    /// continues them stands where the earlier of the two stood, in
    /// whatever order the transaction lists its inputs.
    #[test]
    fn a_continuation_of_two_topic_outputs_continues_the_earlier() {
        let id = derived(r(9, 0));
        let [first, second, third] =
            [DatumPolicy::Open, restricted(&[7]), restricted(&[8])].map(|policy| topic(id, policy));
        let merged = topic(id, restricted(&[9]));
        for inputs in [[r(1, 0), r(1, 2)], [r(1, 2), r(1, 0)]] {
            let mut reader = Reader::deployed();
            let creation = tx(1).spends(9, 0);
            reader.apply(creation.topic(&first).topic(&second).topic(&third));
            // The first and the third are spent and one output made for
            // both. It stands where the first stood, ahead of the second,
            // and not where the third stood, behind it.
            let merging = tx(3).spends_ref(inputs[0]).spends_ref(inputs[1]);
            reader.apply(merging.topic(&merged));
            assert_eq!(reader.topic(id), Some(merged.clone()), "{inputs:?}");
        }
    }

    /// An output that was no entry does not become one by being spent and
    /// made again.
    #[test]
    fn a_continuation_of_an_output_that_was_no_entry_is_no_entry() {
        let id = derived(r(9, 0));
        let theirs = topic(id, DatumPolicy::Open);
        let owners = topic(id, restricted(&[7]));

        let mut reader = Reader::deployed();
        reader.apply(tx(2).spends(9, 1).topic(&theirs));
        let applied = reader.apply(tx(3).spends(2, 0).topic(&theirs));
        assert_eq!(reader.topic(id), None);
        assert!(applied.policies.is_empty());

        reader.apply(tx(1).spends(9, 0).topic(&owners));
        assert_eq!(reader.topic(id), Some(owners.clone()));
        let applied = reader.apply(tx(4).spends(3, 0).topic(&theirs));
        assert_eq!(reader.topic(id), Some(owners));
        // None of the three was an output of the topic.
        assert!(applied.policies.is_empty());
        assert_eq!(reader.index.unread(), 3);
    }

    /// Whoever owns one topic cannot spend its entry to make an entry of
    /// another: an output with another identifier continues nothing.
    #[test]
    fn spending_a_topic_lends_its_standing_to_no_other_identifier() {
        let mine = derived(r(9, 0));
        let other = derived(r(9, 1));
        let mut reader = Reader::deployed();
        reader.apply(tx(1).spends(9, 0).topic(&topic(mine, DatumPolicy::Open)));
        let applied = reader.apply(tx(2).spends(1, 0).topic(&topic(other, DatumPolicy::Open)));
        assert_eq!(reader.topic(mine), None);
        assert_eq!(reader.topic(other), None);
        assert_eq!(applied.policies, [(mine, None)]);
    }

    /// A topic's entry is spent after an epoch's cutoff and nothing counts
    /// in its place: no output, one with a datum that does not decode, or
    /// one paid elsewhere. The transaction reports the topic with no
    /// policy. Were it silent, a reader would go on accepting every
    /// publisher the epoch's snapshot authorised.
    #[test]
    fn a_transaction_that_leaves_a_topic_without_an_entry_reports_it() {
        let id = derived(r(9, 0));
        let entry = topic(id, restricted(&[7]));
        let endings = [
            ("no output", tx(2).spends(1, 0)),
            (
                "a datum that does not decode",
                tx(2).spends(1, 0).pays(TOPICS, 2, Some(vec![0xff])),
            ),
            (
                "an output elsewhere",
                tx(2)
                    .spends(1, 0)
                    .pays(ELSEWHERE, 2, Some(encode_topic(&entry))),
            ),
        ];
        for (what, ending) in endings {
            let mut reader = Reader::deployed();
            reader.apply(tx(1).spends(9, 0).topic(&entry));
            let applied = reader.apply(ending);
            assert_eq!(reader.topic(id), None, "{what}");
            assert_eq!(applied.policies, [(id, None)], "{what}");

            // A transaction that touches no output of the topic says
            // nothing of it.
            let applied = reader.apply(tx(3).spends(9, 1).pays(TOPICS, 2, None));
            assert!(applied.policies.is_empty(), "{what}");
        }
    }

    #[test]
    fn a_transaction_reports_the_policies_of_the_topics_it_touches_in_order() {
        let (low, high) = {
            let (a, b) = (derived(r(9, 0)), derived(r(8, 0)));
            (a.min(b), a.max(b))
        };
        let seed_of = |id: [u8; 32]| {
            if id == derived(r(9, 0)) {
                r(9, 0)
            } else {
                r(8, 0)
            }
        };
        let mut reader = Reader::deployed();
        reader.apply(
            tx(1)
                .spends_ref(seed_of(high))
                .topic(&topic(high, DatumPolicy::Open)),
        );
        reader.apply(
            tx(2)
                .spends_ref(seed_of(low))
                .topic(&topic(low, DatumPolicy::Open)),
        );
        let entry = registration(1, Credential::Key(ALICE));
        let applied = reader.apply(
            tx(3)
                .spends(1, 0)
                .spends(2, 0)
                .signed_by(ALICE)
                .topic(&topic(high, restricted(&[1])))
                .node(&entry)
                .topic(&topic(low, restricted(&[2]))),
        );
        assert_eq!(
            applied.policies,
            [
                (low, Some(restricted(&[2]))),
                (high, Some(restricted(&[1])))
            ],
        );
        assert_eq!(reader.node(1), Some(entry));

        // One topic is left without an entry and the other is changed:
        // both are reported, in the same order. Transaction 3 made the
        // output of `high` first and that of `low` third.
        let cases = [(low, r(3, 2), high, r(3, 0)), (high, r(3, 0), low, r(3, 2))];
        for (ended, ended_output, kept, kept_output) in cases {
            let mut reader = Reader {
                index: reader.index.clone(),
                height: reader.height,
            };
            let applied = reader.apply(
                tx(4)
                    .spends_ref(ended_output)
                    .spends_ref(kept_output)
                    .topic(&topic(kept, DatumPolicy::Open)),
            );
            let mut expected = [(ended, None), (kept, Some(DatumPolicy::Open))];
            expected.sort_by_key(|(id, _)| *id);
            assert_eq!(applied.policies, expected);
        }
    }

    // ---- entry tokens ----

    /// A reader of a deployment whose parameter output is marked by a
    /// token, and whose registries so mint entry tokens, that has read the
    /// parameter output.
    fn guarded() -> Reader {
        let mut reader = Reader::of(tokened());
        reader.apply(tx(0xd0).with(holding(vec![token(POLICY, NAME, 1)])));
        reader
    }

    /// `output` with `tokens` added.
    fn with_tokens(mut output: TxOutput, tokens: Vec<Token>) -> TxOutput {
        output.tokens.extend(tokens);
        output
    }

    fn node_output(datum: &NodeDatum, tokens: Vec<Token>) -> TxOutput {
        with_tokens(
            TxOutput {
                index: 0,
                payment: NODES,
                lovelace: DEPOSIT,
                tokens: Vec::new(),
                inline_datum: Some(encode_node(datum)),
            },
            tokens,
        )
    }

    fn topic_output(datum: &TopicDatum, tokens: Vec<Token>) -> TxOutput {
        with_tokens(
            TxOutput {
                index: 0,
                payment: TOPICS,
                lovelace: 2,
                tokens: Vec::new(),
                inline_datum: Some(encode_topic(datum)),
            },
            tokens,
        )
    }

    /// Mallory pays the node registry Alice's registration of node 1,
    /// signed by Alice in an earlier transaction of hers, without the token
    /// the registry mints only through its script. Every other rule holds.
    #[test]
    fn with_entry_tokens_a_registration_needs_its_own_token() {
        let entry = registration_v2(1, Credential::Key(ALICE));
        let refused: Vec<(&str, Vec<Token>)> = vec![
            ("no token", vec![]),
            ("the token of another key", vec![token(NODES, &key(2), 1)]),
            ("two of its token", vec![token(NODES, &key(1), 2)]),
            (
                "its token and another of the registry",
                vec![token(NODES, &key(1), 1), token(NODES, &key(2), 1)],
            ),
            (
                "a token of that name under another policy",
                vec![token(TOPICS, &key(1), 1)],
            ),
        ];
        for (what, tokens) in refused {
            let mut reader = guarded();
            reader.apply(tx(1).signed_by(ALICE).with(node_output(&entry, tokens)));
            assert_eq!(reader.node(1), None, "{what}");
            // Held, as any output at the registry is, but no entry.
            assert_eq!(reader.index.node_outputs(), 1, "{what}");
        }

        let accepted: Vec<(&str, Vec<Token>)> = vec![
            ("its token", vec![token(NODES, &key(1), 1)]),
            (
                "its token beside tokens of other policies",
                vec![token(TOPICS, &key(2), 1), token(NODES, &key(1), 1)],
            ),
        ];
        for (what, tokens) in accepted {
            let mut reader = guarded();
            reader.apply(tx(1).signed_by(ALICE).with(node_output(&entry, tokens)));
            assert_eq!(reader.node(1), Some(entry.clone()), "{what}");
        }

        // The token is no substitute for the rules: the operator's
        // signature is still needed.
        let mut reader = guarded();
        reader.apply(tx(1).with(node_output(&entry, vec![token(NODES, &key(1), 1)])));
        assert_eq!(reader.node(1), None);
    }

    #[test]
    fn with_entry_tokens_a_topic_output_needs_its_own_token() {
        let id = derived(r(9, 0));
        let entry = topic(id, DatumPolicy::Open);
        let refused: Vec<(&str, Vec<Token>)> = vec![
            ("no token", vec![]),
            (
                "the token of another topic",
                vec![token(TOPICS, &[0x71; 32], 1)],
            ),
            ("two of its token", vec![token(TOPICS, &id, 2)]),
            ("its token under another policy", vec![token(NODES, &id, 1)]),
        ];
        for (what, tokens) in refused {
            let mut reader = guarded();
            let applied = reader.apply(tx(1).spends(9, 0).with(topic_output(&entry, tokens)));
            assert_eq!(reader.topic(id), None, "{what}");
            assert!(applied.policies.is_empty(), "{what}");
            assert_eq!(reader.index.unread(), 1, "{what}");
        }

        let mut reader = guarded();
        let output = topic_output(&entry, vec![token(TOPICS, &id, 1)]);
        reader.apply(tx(1).spends(9, 0).with(output.clone()));
        assert_eq!(reader.topic(id), Some(entry.clone()));

        // The token is no substitute for the derivation.
        let mut reader = guarded();
        reader.apply(tx(1).spends(9, 1).with(output));
        assert_eq!(reader.topic(id), None);
    }

    /// Someone paid the registry an output that names node 1 and says it is
    /// withdrawing, with no token. Alice spends it, which the registry lets
    /// the operator it names do, and registers node 1 in the same
    /// transaction, minting its token. Her registration continues nothing:
    /// it is judged as one, and is the entry.
    #[test]
    fn with_entry_tokens_an_output_without_a_token_hands_nothing_on() {
        let mut stray = registration_v2(1, Credential::Key(ALICE));
        stray.state = NodeEntryState::Withdrawing {
            claimable_from: EpochIndex::new(9),
        };
        let entry = registration_v2(1, Credential::Key(ALICE));

        let mut reader = guarded();
        reader.apply(tx(1).signed_by(ALICE).with(node_output(&stray, vec![])));
        assert_eq!(reader.node(1), None);
        reader.apply(
            tx(2)
                .spends(1, 0)
                .signed_by(ALICE)
                .with(node_output(&entry, vec![token(NODES, &key(1), 1)])),
        );
        assert_eq!(reader.node(1), Some(entry.clone()));

        // On a devnet, without entry tokens, the same transactions leave
        // the registration withdrawing from the start, and no entry.
        let mut reader = Reader::deployed();
        reader.apply(tx(1).signed_by(ALICE).node(&stray));
        reader.apply(tx(2).spends(1, 0).signed_by(ALICE).node(&entry));
        assert_eq!(reader.node(1), None);
    }

    /// An entry continued with its token stays as early as it was
    /// registered; a later registration of the same key with a token of its
    /// own does not take its place.
    #[test]
    fn with_entry_tokens_a_continuation_keeps_its_place() {
        let first = registration_v2(1, Credential::Key(ALICE));
        let mut second = registration_v2(1, Credential::Key(ALICE));
        second.topics = BTreeSet::from([[0x72; 32]]);
        let mut moved = first.clone();
        moved.topics = BTreeSet::from([[0x73; 32]]);
        let tokened = |datum: &NodeDatum| node_output(datum, vec![token(NODES, &key(1), 1)]);

        let mut reader = guarded();
        reader.apply(tx(1).signed_by(ALICE).with(tokened(&first)));
        reader.apply(tx(2).signed_by(ALICE).with(tokened(&second)));
        assert_eq!(reader.node(1), Some(first));
        reader.apply(tx(3).spends(1, 0).signed_by(ALICE).with(tokened(&moved)));
        assert_eq!(reader.node(1), Some(moved));
    }

    // ---- what is read, and when ----

    /// Until the first parameter output is read the index does not know
    /// the registries, and an output created at one before that is never an
    /// entry. Spent and made again later, it is a registration like any
    /// other and held to the rules as one.
    #[test]
    fn outputs_at_a_registry_before_the_parameter_output_are_not_read() {
        let mut reader = Reader::new();
        let entry = registration(1, Credential::Key(ALICE));
        let id = derived(r(9, 0));
        let open = topic(id, DatumPolicy::Open);
        reader.apply(
            tx(1)
                .spends(9, 0)
                .signed_by(ALICE)
                .node(&entry)
                .topic(&open),
        );
        reader.apply(tx(2).parameters(&parameters()));
        assert!(reader.view().nodes.is_empty());
        assert!(reader.view().topics.is_empty());
        assert_eq!(reader.index.unread(), 0);

        reader.apply(tx(3).spends(1, 0).signed_by(ALICE).node(&entry));
        assert_eq!(reader.node(1), Some(entry));
        // The topic's identifier does not derive from this transaction.
        reader.apply(tx(4).spends(1, 1).topic(&open));
        assert_eq!(reader.topic(id), None);
    }

    #[test]
    fn the_transaction_that_creates_the_parameter_output_can_create_entries() {
        let mut reader = Reader::new();
        let entry = registration(1, Credential::Key(ALICE));
        let id = derived(r(9, 0));
        let open = topic(id, DatumPolicy::Open);
        let applied = reader.apply(
            tx(1)
                .spends(9, 0)
                .signed_by(ALICE)
                .node(&entry)
                .topic(&open)
                .parameters(&parameters()),
        );
        assert_eq!(
            reader.index.view(),
            Ok(RegistryView {
                parameters: parameters(),
                nodes: BTreeMap::from([(key(1), entry)]),
                topics: BTreeMap::from([(id, open)]),
            }),
        );
        assert_eq!(applied.policies, [(id, Some(DatumPolicy::Open))]);
    }

    #[test]
    fn outputs_read_as_nothing_are_counted_and_otherwise_ignored() {
        let mut reader = Reader::deployed();
        let node = encode_node(&registration(1, Credential::Key(ALICE)));
        let topic_datum = encode_topic(&topic(derived(r(9, 0)), DatumPolicy::Open));
        reader.apply(
            tx(1)
                .spends(9, 0)
                .signed_by(ALICE)
                .pays(NODES, DEPOSIT, None)
                .pays(NODES, DEPOSIT, Some(vec![0xff]))
                .pays(NODES, DEPOSIT, Some(topic_datum.clone()))
                .pays(TOPICS, DEPOSIT, Some(node.clone()))
                .pays(TOPICS, DEPOSIT, None)
                .pays(PARAMS, DEPOSIT, Some(node.clone()))
                .pays(ELSEWHERE, DEPOSIT, Some(node))
                .pays(ELSEWHERE, DEPOSIT, Some(topic_datum)),
        );
        assert_eq!(reader.index.unread(), 6);
        assert_eq!(
            reader.index.view(),
            Ok(RegistryView {
                parameters: parameters(),
                nodes: BTreeMap::new(),
                topics: BTreeMap::new(),
            }),
        );
    }

    /// A deployment whose three scripts are one: each output is read as
    /// whichever of the three datums it holds.
    #[test]
    fn one_script_can_be_all_three() {
        let mut one = parameters();
        one.node_registry = PARAMS;
        one.topic_registry = PARAMS;
        let entry = registration(1, Credential::Key(ALICE));
        let id = derived(r(9, 0));
        let open = topic(id, DatumPolicy::Open);

        let mut reader = Reader::new();
        reader.apply(tx(1).pays(PARAMS, 2, Some(encode_parameters(&one))));
        assert_eq!(reader.index.watched(), [PARAMS]);
        reader.apply(
            tx(2)
                .spends(9, 0)
                .signed_by(ALICE)
                .pays(PARAMS, DEPOSIT, Some(encode_node(&entry)))
                .pays(PARAMS, 2, Some(encode_topic(&open)))
                .pays(PARAMS, 2, Some(vec![0xff])),
        );
        assert_eq!(
            reader.index.view(),
            Ok(RegistryView {
                parameters: one,
                nodes: BTreeMap::from([(key(1), entry)]),
                topics: BTreeMap::from([(id, open)]),
            }),
        );
        assert_eq!(reader.index.unread(), 1);
    }

    /// A transaction creates two parameter outputs, and a source lists its
    /// outputs in either order. The first read is the one with the lower
    /// index in both, so the fixed values are the same to every reader.
    #[test]
    fn outputs_are_read_by_index_in_whatever_order_a_source_lists_them() {
        let mut second = parameters();
        second.deposit = DEPOSIT + 1;
        for reversed in [false, true] {
            let mut reader = Reader::new();
            let mut both = tx(1).parameters(&parameters()).parameters(&second);
            if reversed {
                both.outputs.reverse();
            }
            reader.apply(both);
            assert_eq!(reader.index.view(), Err(ViewError::ParameterAmbiguous));

            reader.apply(tx(2).spends(1, 1));
            assert_eq!(
                reader.view().parameters,
                parameters(),
                "reversed: {reversed}"
            );
        }
    }

    #[test]
    fn a_transaction_that_does_not_follow_the_last_is_refused_and_changes_nothing() {
        let mut index = index_of(untokened());
        let deploy = tx(0xd0).parameters(&parameters());
        assert_eq!(index.apply(&deploy.at(5, 2)), Ok(Applied::default()));
        let before = index.view();

        let entry = registration(1, Credential::Key(ALICE));
        let register = tx(1).signed_by(ALICE).node(&entry).pays(NODES, 1, None);
        let last = TxPosition {
            height: 5,
            tx_index: 2,
        };
        for (height, tx_index) in [(5, 2), (5, 1), (4, 9), (0, 0)] {
            let got = TxPosition { height, tx_index };
            assert_eq!(
                index.apply(&register.at(height, tx_index)),
                Err(OutOfOrder { last, got }),
            );
            assert_eq!(index.view(), before);
            assert_eq!(index.unread(), 0);
        }

        // The refusal does not move the position: the next one is measured
        // against the last transaction applied.
        assert!(index.apply(&register.at(5, 3)).is_ok());
        assert_eq!(index.view().map(|view| view.nodes.len()), Ok(1));
        assert_eq!(index.unread(), 1);
        assert!(index.apply(&tx(2).at(6, 0)).is_ok());
        assert!(index.apply(&tx(3).at(5, 9)).is_err());
    }

    /// A source that hands over two transactions with one identifier gives
    /// one output reference twice. The index holds what came last under it
    /// and nothing of what came first.
    #[test]
    fn an_output_reference_given_twice_holds_what_came_last() {
        let mut reader = Reader::deployed();
        let entry = registration(1, Credential::Key(ALICE));
        let id = derived(r(9, 0));
        let open = topic(id, DatumPolicy::Open);
        reader.apply(tx(1).signed_by(ALICE).node(&entry));
        reader.apply(tx(1).spends(9, 0).topic(&open));
        assert_eq!(reader.node(1), None);
        assert_eq!(reader.topic(id), Some(open));

        reader.apply(tx(1).signed_by(ALICE).node(&entry));
        assert_eq!(reader.node(1), Some(entry));
        assert_eq!(reader.topic(id), None);

        reader.apply(tx(2).spends(1, 0));
        assert_eq!(reader.node(1), None);
        assert_eq!(reader.topic(id), None);
    }

    /// The same when what comes last is a parameter output: the entry that
    /// stood under the reference is gone.
    #[test]
    fn a_parameter_output_under_a_reference_given_twice_leaves_no_entry_there() {
        let mut reader = Reader::deployed();
        let entry = registration(1, Credential::Key(ALICE));
        reader.apply(tx(1).signed_by(ALICE).node(&entry));
        assert_eq!(reader.node(1), Some(entry));

        reader.apply(tx(1).parameters(&parameters()));
        assert_eq!(reader.index.view(), Err(ViewError::ParameterAmbiguous));
        reader.apply(tx(2).spends(0xd0, 0));
        assert_eq!(reader.node(1), None);

        reader.apply(tx(3).spends(1, 0));
        assert_eq!(reader.index.view(), Err(ViewError::ParameterAbsent));
    }

    /// And when what comes last is an entry under the reference of a
    /// parameter output: the parameter output is gone, and spending the
    /// reference spends the entry.
    #[test]
    fn an_entry_under_a_reference_given_twice_leaves_no_parameter_output_there() {
        let mut reader = Reader::deployed();
        let entry = registration(1, Credential::Key(ALICE));
        reader.apply(tx(0xd0).signed_by(ALICE).node(&entry));
        assert_eq!(reader.index.view(), Err(ViewError::ParameterAbsent));

        // With a parameter output made again the entry is read, and there
        // is one parameter output, not two.
        reader.apply(tx(1).parameters(&parameters()));
        assert_eq!(reader.node(1), Some(entry));

        reader.apply(tx(2).spends(0xd0, 0));
        assert_eq!(reader.node(1), None);
        assert_eq!(reader.view().parameters, parameters());
    }

    /// The same for two outputs of one transaction that carry one index.
    #[test]
    fn an_output_index_given_twice_holds_one_output() {
        let mut reader = Reader::deployed();
        let first = registration(1, Credential::Key(ALICE));
        let second = registration(2, Credential::Key(ALICE));
        let mut twice = tx(1).signed_by(ALICE).node(&first).node(&second);
        twice.outputs[1].index = 0;
        reader.apply(twice);
        assert_eq!(reader.view().nodes.len(), 1);
        reader.apply(tx(2).spends(1, 0));
        assert!(reader.view().nodes.is_empty());
    }

    // ---- generated histories ----

    /// The proofs of the generated histories: node `n` (1 or 2) for Alice
    /// and for Bob. Signing is the slow part of a registration.
    fn generated_proof(n: u8, operator: &Hash28) -> [u8; 64] {
        static PROOFS: OnceLock<Vec<[u8; 64]>> = OnceLock::new();
        let proofs = PROOFS.get_or_init(|| {
            vec![
                proof(1, &ALICE),
                proof(1, &BOB),
                proof(2, &ALICE),
                proof(2, &BOB),
            ]
        });
        let which = usize::from(n - 1) * 2 + usize::from(*operator == BOB);
        proofs[which]
    }

    fn generated_key(n: u8) -> [u8; 32] {
        static KEYS: OnceLock<[[u8; 32]; 2]> = OnceLock::new();
        KEYS.get_or_init(|| [key(1), key(2)])[usize::from(n - 1)]
    }

    /// One output of a generated transaction.
    #[derive(Clone, Debug)]
    enum Out {
        /// A parameter output: the deployment's, or with a change to the
        /// schedule, to the deposit, or to a registry.
        Parameters(u8),
        /// A node registration. With `continues`, of the key and operator
        /// of a node output the transaction spends, if it spends one.
        Node {
            continues: bool,
            key: u8,
            operator: u8,
            proven: bool,
            held: bool,
            stated: bool,
            withdrawing: bool,
        },
        /// A topic registration: with a fixed identifier, with the one its
        /// first input derives, with the identifier of the last topic output
        /// made before it, or with that of a topic output the transaction
        /// spends.
        Topic {
            identifier: u8,
            policy: u8,
        },
        /// An output at one of the three scripts with a datum that is none.
        Junk(u8),
        Elsewhere,
    }

    /// One generated transaction: which earlier outputs it spends, how many
    /// outputs of nobody's it spends besides, what it creates, who signs.
    #[derive(Clone, Debug)]
    struct Step {
        spends: Vec<usize>,
        fuel: u8,
        outputs: Vec<Out>,
        signers: u8,
    }

    fn any_out() -> impl Strategy<Value = Out> {
        let node = (
            any::<bool>(),
            1_u8..3,
            prop_oneof![4 => Just(0_u8), 4 => Just(1_u8), 1 => Just(2_u8)],
            prop::bool::weighted(0.85),
            prop::bool::weighted(0.9),
            prop::bool::weighted(0.9),
            prop::bool::weighted(0.2),
        )
            .prop_map(
                |(continues, key, operator, proven, held, stated, withdrawing)| Out::Node {
                    continues,
                    key,
                    operator,
                    proven,
                    held,
                    stated,
                    withdrawing,
                },
            );
        let topic =
            (0_u8..6, 0_u8..3).prop_map(|(identifier, policy)| Out::Topic { identifier, policy });
        prop_oneof![
            1 => (0_u8..4).prop_map(Out::Parameters),
            8 => node,
            6 => topic,
            1 => (0_u8..3).prop_map(Out::Junk),
            1 => Just(Out::Elsewhere),
        ]
    }

    fn any_step() -> impl Strategy<Value = Step> {
        (
            proptest::collection::vec(0_usize..64, 0..3),
            0_u8..3,
            proptest::collection::vec(any_out(), 0..4),
            prop_oneof![1 => Just(0_u8), 2 => Just(1_u8), 2 => Just(2_u8), 5 => Just(3_u8)],
        )
            .prop_map(|(spends, fuel, outputs, signers)| Step {
                spends,
                fuel,
                outputs,
                signers,
            })
    }

    /// A history: whether it begins with the deployment's parameter output,
    /// and its transactions.
    fn any_history(max: usize) -> impl Strategy<Value = (bool, Vec<Step>)> {
        (
            prop::bool::weighted(0.9),
            proptest::collection::vec(any_step(), 0..max),
        )
    }

    /// What a generated output is, for a later transaction that spends it.
    #[derive(Clone, Copy)]
    enum Made {
        Node([u8; 32], Credential),
        Topic([u8; 32]),
        Other,
    }

    /// Writes the transactions of a history. Each has an identifier of its
    /// own, derived from its number and from `fork`, so that two histories
    /// that part ways have different transactions from there on.
    struct Writer {
        made: Vec<(OutputRef, Made)>,
        number: u32,
    }

    impl Writer {
        fn new() -> Self {
            Self {
                made: Vec::new(),
                number: 0,
            }
        }

        fn identifier(&mut self, fork: u8) -> [u8; 32] {
            self.number += 1;
            let mut hash = Sha256::new();
            hash.update(self.number.to_be_bytes());
            hash.update([fork]);
            hash.finalize().into()
        }

        /// The transaction that creates the deployment's parameter output.
        /// No generated transaction spends that output: one that did would
        /// leave most histories without parameters.
        fn deployment(&mut self) -> MemoryTx {
            let tx_hash = self.identifier(0);
            MemoryTx {
                tx_hash,
                inputs: Vec::new(),
                outputs: vec![MemoryOutput {
                    payment: PARAMS,
                    lovelace: 2,
                    tokens: Vec::new(),
                    inline_datum: Some(encode_parameters(&parameters())),
                }],
                required_signers: Vec::new(),
            }
        }

        fn write(&mut self, step: &Step, fork: u8) -> MemoryTx {
            let tx_hash = self.identifier(fork);
            let mut spent = Vec::new();
            let mut inputs = Vec::new();
            if !self.made.is_empty() {
                for which in &step.spends {
                    let (reference, made) = self.made[which % self.made.len()];
                    inputs.push(reference);
                    spent.push(made);
                }
            }
            for n in 0..step.fuel {
                let mut tx_id = tx_hash;
                tx_id[0] = n;
                tx_id[1] = 0xf0;
                inputs.push(OutputRef { tx_id, index: 0 });
            }
            let first = inputs.iter().min().copied();
            let known = self.made.iter().rev().find_map(|(_, made)| match made {
                Made::Topic(id) => Some(*id),
                _ => None,
            });

            let mut outputs = Vec::new();
            for (out, index) in step.outputs.iter().zip(0_u32..) {
                let (output, made) = Self::output(out, &spent, first, known);
                self.made.push((
                    OutputRef {
                        tx_id: tx_hash,
                        index,
                    },
                    made,
                ));
                outputs.push(output);
            }
            let required_signers = [ALICE, BOB]
                .into_iter()
                .zip([1_u8, 2])
                .filter(|(_, bit)| step.signers & bit != 0)
                .map(|(signer, _)| signer)
                .collect();
            MemoryTx {
                tx_hash,
                inputs,
                outputs,
                required_signers,
            }
        }

        /// The identifier of a generated topic output: a fixed one, the one
        /// the transaction's first input derives, that of the last topic
        /// output made before, or that of a topic output the transaction
        /// spends.
        fn topic_identifier(
            choice: u8,
            spent: &[Made],
            first: Option<OutputRef>,
            known: Option<[u8; 32]>,
        ) -> [u8; 32] {
            let fixed = [0x7b; 32];
            let derives = first.map_or(fixed, derived);
            let continued = spent.iter().find_map(|made| match made {
                Made::Topic(id) => Some(*id),
                _ => None,
            });
            match choice {
                0 => fixed,
                1 | 2 => derives,
                3 => known.unwrap_or(derives),
                _ => continued.unwrap_or(derives),
            }
        }

        fn output(
            out: &Out,
            spent: &[Made],
            first: Option<OutputRef>,
            known: Option<[u8; 32]>,
        ) -> (MemoryOutput, Made) {
            let pays = |payment: Hash28, lovelace: u64, datum: Vec<u8>| MemoryOutput {
                payment,
                lovelace,
                tokens: Vec::new(),
                inline_datum: Some(datum),
            };
            match *out {
                Out::Parameters(which) => {
                    let mut datum = parameters();
                    match which {
                        1 => datum.t_epoch = 700,
                        2 => datum.deposit = DEPOSIT - 1,
                        3 => datum.node_registry = ELSEWHERE,
                        _ => {}
                    }
                    (pays(PARAMS, 2, encode_parameters(&datum)), Made::Other)
                }
                Out::Node {
                    continues,
                    key,
                    operator,
                    proven,
                    held,
                    stated,
                    withdrawing,
                } => {
                    let own = (
                        generated_key(key),
                        [
                            Credential::Key(ALICE),
                            Credential::Key(BOB),
                            Credential::Script(ALICE),
                        ][usize::from(operator)],
                        key,
                    );
                    let (node_id, operator, key) = spent
                        .iter()
                        .find_map(|made| match made {
                            Made::Node(id, operator) if continues => {
                                let key = if *id == generated_key(1) { 1 } else { 2 };
                                Some((*id, *operator, key))
                            }
                            _ => None,
                        })
                        .unwrap_or(own);
                    let (Credential::Key(hash) | Credential::Script(hash)) = operator;
                    let datum = NodeDatum {
                        node_id,
                        pq_root: None,
                        seq: 0,
                        operator,
                        topics: BTreeSet::from([[0x71; 32]]),
                        endpoints: Vec::new(),
                        deposit: if stated { DEPOSIT } else { DEPOSIT - 1 },
                        registered_epoch: EpochIndex::new(3),
                        state: if withdrawing {
                            NodeEntryState::Withdrawing {
                                claimable_from: EpochIndex::new(9),
                            }
                        } else {
                            NodeEntryState::Active
                        },
                        proof: if proven {
                            generated_proof(key, &hash)
                        } else {
                            [0; 64]
                        },
                    };
                    let lovelace = if held { DEPOSIT } else { DEPOSIT - 1 };
                    (
                        pays(NODES, lovelace, encode_node(&datum)),
                        Made::Node(node_id, operator),
                    )
                }
                Out::Topic { identifier, policy } => {
                    let id = Self::topic_identifier(identifier, spent, first, known);
                    let policy = match policy {
                        0 => DatumPolicy::Open,
                        1 => restricted(&[7]),
                        _ => restricted(&[7, 8]),
                    };
                    (
                        pays(TOPICS, 2, encode_topic(&topic(id, policy))),
                        Made::Topic(id),
                    )
                }
                Out::Junk(at) => {
                    let payment = [PARAMS, NODES, TOPICS][usize::from(at)];
                    (pays(payment, DEPOSIT, vec![0xff]), Made::Other)
                }
                Out::Elsewhere => (pays(ELSEWHERE, 1, vec![0xff]), Made::Other),
            }
        }
    }

    /// The transactions of a history, each written with `fork`.
    fn written(writer: &mut Writer, steps: &[Step], fork: u8) -> Vec<MemoryTx> {
        steps.iter().map(|step| writer.write(step, fork)).collect()
    }

    /// Pushes `txs` onto `chain` in blocks of the sizes `sizes` gives in
    /// turn, the last block taking what is left.
    fn push(chain: &mut MemoryChain, txs: &[MemoryTx], sizes: &[usize]) {
        let mut rest = txs;
        let mut sizes = sizes.iter().copied().cycle();
        while !rest.is_empty() {
            let size = sizes.next().unwrap_or(1).clamp(1, rest.len());
            let (block, later) = rest.split_at(size);
            let slot = chain.tip().expect("a tip").slot.0 + 3;
            chain.push_block(Slot(slot), block.to_vec());
            rest = later;
        }
    }

    fn memory_chain() -> MemoryChain {
        let anchor = ClockAnchor {
            slot: Slot(0),
            unix_ms: 0,
            slot_length_ms: 1000,
        };
        MemoryChain::new(anchor, NetworkKind::Devnet)
    }

    /// Every credential the generated histories pay to: the three scripts,
    /// and the one a generated parameter output can name as a registry.
    const ALL: [Hash28; 4] = [PARAMS, NODES, TOPICS, ELSEWHERE];

    /// Every transaction of `chain` that touches one of those.
    fn all_of(chain: &mut MemoryChain) -> Vec<ChainTx> {
        let tip = chain.tip().expect("a tip").height;
        chain.transactions(&ALL, 0, tip).expect("up to the tip")
    }

    /// Reads the blocks above `after` up to `upto` into `index` as a
    /// reader that follows a chain does: it asks for the credentials the
    /// index says to watch, and when what it was given names the registries
    /// it leaves the index as it was and asks for the same blocks again,
    /// with the registries watched.
    fn ingest(chain: &mut MemoryChain, index: &mut RegistryIndex, after: u64, upto: u64) {
        let mut watched = index.watched();
        loop {
            let mut read = index.clone();
            for tx in chain
                .transactions(&watched, after, upto)
                .expect("up to the tip")
            {
                read.apply(&tx).expect("the chain's order");
            }
            if read.watched() == watched {
                *index = read;
                return;
            }
            watched = read.watched();
        }
    }

    /// An index that has read all of `chain` at once.
    fn read_whole(chain: &mut MemoryChain) -> RegistryIndex {
        let mut index = index_of(untokened());
        let tip = chain.tip().expect("a tip").height;
        ingest(chain, &mut index, 0, tip);
        index
    }

    /// The reader's rules written a second time, over a list that is
    /// searched from end to end at every step: every output held with what
    /// was decided about it when it was created.
    #[derive(Default)]
    struct Model {
        first: Option<ParametersDatum>,
        held: Vec<(OutputRef, Held)>,
    }

    type Place = (TxPosition, u32);

    fn reference_of(tx: &ChainTx, output: &TxOutput) -> OutputRef {
        OutputRef {
            tx_id: tx.tx_hash,
            index: output.index,
        }
    }

    fn datum_of(output: &TxOutput) -> Vec<u8> {
        output.inline_datum.clone().unwrap_or_default()
    }

    #[derive(Clone)]
    enum Held {
        Parameters(ParametersDatum),
        Node {
            datum: NodeDatum,
            registered: Place,
            authorised: bool,
            registered_active: bool,
            valid: bool,
        },
        Topic {
            datum: TopicDatum,
            created: Place,
        },
    }

    impl Model {
        /// Applies `tx` and returns the identifiers of the topics it spent
        /// or created an output of.
        fn apply(&mut self, tx: &ChainTx) -> BTreeSet<[u8; 32]> {
            let (spent, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.held)
                .into_iter()
                .partition(|(reference, _)| tx.inputs.contains(reference));
            self.held = kept;
            let mut touched: BTreeSet<[u8; 32]> = spent
                .iter()
                .filter_map(|(_, held)| match held {
                    Held::Topic { datum, .. } => Some(datum.topic_id),
                    _ => None,
                })
                .collect();

            let mut outputs: Vec<&TxOutput> = tx.outputs.iter().collect();
            outputs.sort_by_key(|output| output.index);
            for output in &outputs {
                if output.payment == PARAMS {
                    if let Ok(parameters) = decode_parameters(&datum_of(output)) {
                        self.first.get_or_insert_with(|| parameters.clone());
                        self.held
                            .push((reference_of(tx, output), Held::Parameters(parameters)));
                    }
                }
            }
            let Some(first) = self.first.clone() else {
                return touched;
            };
            for output in &outputs {
                if output.payment == first.node_registry {
                    if let Ok(node) = decode_node(&datum_of(output)) {
                        let held = Self::node(tx, output, node, &spent, first.deposit);
                        self.held.push((reference_of(tx, output), held));
                    }
                } else if output.payment == first.topic_registry {
                    let topic = decode_topic(&datum_of(output)).ok();
                    if let Some(held) =
                        topic.and_then(|topic| Self::topic(tx, output, topic, &spent))
                    {
                        if let Held::Topic { datum, .. } = &held {
                            touched.insert(datum.topic_id);
                        }
                        self.held.push((reference_of(tx, output), held));
                    }
                }
            }
            touched
        }

        /// What is decided about a node output when it is created.
        fn node(
            tx: &ChainTx,
            output: &TxOutput,
            node: NodeDatum,
            spent: &[(OutputRef, Held)],
            deposit: u64,
        ) -> Held {
            let continued = spent
                .iter()
                .filter_map(|(reference, held)| match held {
                    Held::Node {
                        datum,
                        registered,
                        authorised,
                        registered_active,
                        valid,
                    } if datum.node_id == node.node_id => Some((
                        !*valid,
                        *registered,
                        *reference,
                        datum.operator,
                        *authorised,
                        *registered_active,
                    )),
                    _ => None,
                })
                .min();
            let signed = matches!(
                node.operator,
                Credential::Key(hash) if tx.required_signers.contains(&hash)
            );
            let (registered, authorised, registered_active) = match continued {
                Some((_, registered, _, operator, authorised, registered_active)) => (
                    registered,
                    if operator == node.operator {
                        authorised
                    } else {
                        signed
                    },
                    registered_active,
                ),
                None => (
                    (tx.position, output.index),
                    signed,
                    node.state == NodeEntryState::Active,
                ),
            };
            let (Credential::Key(hash) | Credential::Script(hash)) = node.operator;
            let valid = authorised
                && registered_active
                && verify_proof(&Ed25519Verifier, &node.node_id, &hash, &node.proof)
                && output.lovelace >= deposit
                && node.deposit >= deposit;
            Held::Node {
                datum: node,
                registered,
                authorised,
                registered_active,
                valid,
            }
        }

        /// What is decided about a topic output when it is created, if
        /// it is an output of a topic: it continues one the transaction
        /// spends, or its identifier is the one the transaction derives.
        fn topic(
            tx: &ChainTx,
            output: &TxOutput,
            topic: TopicDatum,
            spent: &[(OutputRef, Held)],
        ) -> Option<Held> {
            let continued = spent
                .iter()
                .filter_map(|(reference, held)| match held {
                    Held::Topic { datum, created } if datum.topic_id == topic.topic_id => {
                        Some((*created, *reference))
                    }
                    _ => None,
                })
                .min();
            let created = if let Some((created, _)) = continued {
                created
            } else {
                let first = tx.inputs.iter().min()?;
                if topic_id::derive(first) != topic.topic_id {
                    return None;
                }
                (tx.position, output.index)
            };
            Some(Held::Topic {
                datum: topic,
                created,
            })
        }

        fn nodes(&self) -> BTreeMap<[u8; 32], NodeDatum> {
            let mut best: BTreeMap<[u8; 32], (Place, OutputRef, &NodeDatum)> = BTreeMap::new();
            for (reference, held) in &self.held {
                if let Held::Node {
                    datum,
                    registered,
                    valid: true,
                    ..
                } = held
                {
                    let this = (*registered, *reference, datum);
                    let kept = best.entry(datum.node_id).or_insert(this);
                    if (this.0, this.1) < (kept.0, kept.1) {
                        *kept = this;
                    }
                }
            }
            best.into_iter()
                .map(|(id, (_, _, datum))| (id, datum.clone()))
                .collect()
        }

        fn topics(&self) -> BTreeMap<[u8; 32], TopicDatum> {
            let mut best: BTreeMap<[u8; 32], (Place, OutputRef, &TopicDatum)> = BTreeMap::new();
            for (reference, held) in &self.held {
                if let Held::Topic { datum, created } = held {
                    let this = (*created, *reference, datum);
                    let kept = best.entry(datum.topic_id).or_insert(this);
                    if (this.0, this.1) < (kept.0, kept.1) {
                        *kept = this;
                    }
                }
            }
            best.into_iter()
                .map(|(id, (_, _, datum))| (id, datum.clone()))
                .collect()
        }

        fn view(&self) -> Result<RegistryView, ViewError> {
            let outputs: Vec<&ParametersDatum> = self
                .held
                .iter()
                .filter_map(|(_, held)| match held {
                    Held::Parameters(datum) => Some(datum),
                    _ => None,
                })
                .collect();
            let parameters = match outputs.as_slice() {
                [] => return Err(ViewError::ParameterAbsent),
                [one] => (*one).clone(),
                _ => return Err(ViewError::ParameterAmbiguous),
            };
            let first = self.first.as_ref().expect("an output was read");
            if (parameters.node_registry, parameters.topic_registry)
                != (first.node_registry, first.topic_registry)
            {
                return Err(ViewError::RegistriesChanged);
            }
            if parameters.deposit != first.deposit {
                return Err(ViewError::ImmutableFieldChanged);
            }
            Ok(RegistryView {
                parameters,
                nodes: self.nodes(),
                topics: self.topics(),
            })
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(192))]

        /// After every transaction of any history the view is what the
        /// rules say, and the policies reported are those of the topics the
        /// transaction touched.
        #[test]
        fn the_view_is_what_the_rules_say(
            (deployed, steps) in any_history(24),
            sizes in proptest::collection::vec(1_usize..4, 1..4),
        ) {
            let mut writer = Writer::new();
            let mut txs = Vec::new();
            if deployed {
                txs.push(writer.deployment());
            }
            txs.extend(written(&mut writer, &steps, 0));
            let mut chain = memory_chain();
            push(&mut chain, &txs, &sizes);

            let mut index = index_of(untokened());
            let mut model = Model::default();
            for tx in all_of(&mut chain) {
                let applied = index.apply(&tx).expect("the chain's order");
                let touched = model.apply(&tx);
                prop_assert_eq!(index.view(), model.view());

                let topics = model.topics();
                let expected: Vec<([u8; 32], Option<DatumPolicy>)> = touched
                    .iter()
                    .map(|id| (*id, topics.get(id).map(|topic| topic.policy.clone())))
                    .collect();
                prop_assert_eq!(applied.policies, expected);
            }
        }

        /// The view does not depend on how the reading of the chain was
        /// divided: read at once with every script watched from the start,
        /// and read in ranges watching what the index says to watch, the
        /// registries are the same.
        #[test]
        fn the_view_does_not_depend_on_how_the_transactions_are_batched(
            (deployed, steps) in any_history(24),
            sizes in proptest::collection::vec(1_usize..4, 1..4),
            cuts in proptest::collection::vec(0_u64..25, 0..5),
        ) {
            let mut writer = Writer::new();
            let mut txs = written(&mut writer, &steps[..steps.len() / 3], 0);
            if deployed {
                txs.push(writer.deployment());
            }
            txs.extend(written(&mut writer, &steps[steps.len() / 3..], 0));
            let mut chain = memory_chain();
            push(&mut chain, &txs, &sizes);
            let tip = chain.tip().expect("a tip").height;

            let mut at_once = index_of(untokened());
            for tx in all_of(&mut chain) {
                at_once.apply(&tx).expect("the chain's order");
            }

            let mut in_ranges = index_of(untokened());
            let mut cuts: Vec<u64> = cuts.into_iter().map(|cut| cut.min(tip)).collect();
            cuts.push(tip);
            cuts.sort_unstable();
            let mut after = 0;
            for upto in cuts {
                ingest(&mut chain, &mut in_ranges, after, upto);
                after = upto;
            }

            prop_assert_eq!(in_ranges.view(), at_once.view());
            prop_assert_eq!(in_ranges.unread(), at_once.unread());
            prop_assert_eq!(in_ranges.watched(), at_once.watched());
        }

        /// A reader has read blocks which the chain then replaces. It goes
        /// back to the index it kept from before them and reads the
        /// replacing blocks into that, or it builds an index again from
        /// the start. Either way it has the index of a reader that never
        /// saw the replaced blocks.
        ///
        /// The index built again holds the source to its rollback: it is
        /// a new index over what the chain returns. The index kept holds
        /// the index: a copy taken at the fork is not changed by what the
        /// index it was taken from read afterwards, and an index that was
        /// given the replaced blocks is not the one to go on with.
        #[test]
        fn an_index_after_a_rollback_is_a_fresh_one(
            (deployed, kept) in any_history(12),
            (_, dropped) in any_history(12),
            (_, then) in any_history(12),
            sizes in proptest::collection::vec(1_usize..4, 1..4),
        ) {
            let mut writer = Writer::new();
            let mut common = Vec::new();
            if deployed {
                common.push(writer.deployment());
            }
            common.extend(written(&mut writer, &kept, 0));
            let (made, number) = (writer.made.clone(), writer.number);
            let replaced = written(&mut writer, &dropped, 1);
            let mut writer = Writer { made, number };
            let replacing = written(&mut writer, &then, 2);

            let mut chain = memory_chain();
            push(&mut chain, &common, &sizes);
            let fork = chain.tip().expect("a tip").height;
            let mut reader = read_whole(&mut chain);
            let mut kept_at_fork = reader.clone();

            // The reader goes on into the blocks that are then replaced.
            push(&mut chain, &replaced, &sizes);
            let tip = chain.tip().expect("a tip").height;
            ingest(&mut chain, &mut reader, fork, tip);
            chain.rollback_to(fork);
            push(&mut chain, &replacing, &sizes);
            let tip = chain.tip().expect("a tip").height;

            ingest(&mut chain, &mut kept_at_fork, fork, tip);
            let rebuilt = read_whole(&mut chain);

            let mut never = memory_chain();
            push(&mut never, &common, &sizes);
            push(&mut never, &replacing, &sizes);
            let fresh = read_whole(&mut never);

            for after_rollback in [&kept_at_fork, &rebuilt] {
                prop_assert_eq!(after_rollback.view(), fresh.view());
                prop_assert_eq!(after_rollback.unread(), fresh.unread());
                prop_assert_eq!(after_rollback.watched(), fresh.watched());
                prop_assert_eq!(after_rollback.node_outputs(), fresh.node_outputs());
            }
        }
    }

    /// The identifiers in `ids` that occur more than once.
    fn repeated(ids: &[[u8; 32]]) -> bool {
        ids.len() > ids.iter().collect::<BTreeSet<_>>().len()
    }

    /// What one generated history reaches of what the properties are
    /// about, by the names the test below gives the cases.
    fn reached(deployed: bool, steps: &[Step]) -> BTreeSet<&'static str> {
        let mut writer = Writer::new();
        let mut txs = Vec::new();
        if deployed {
            txs.push(writer.deployment());
        }
        txs.extend(written(&mut writer, steps, 0));
        let mut chain = memory_chain();
        push(&mut chain, &txs, &[1]);

        let mut reached = BTreeSet::new();
        let mut note = |case: &'static str, holds: bool| {
            if holds {
                reached.insert(case);
            }
        };
        let mut model = Model::default();
        let mut positions = BTreeMap::new();
        for tx in all_of(&mut chain) {
            // The node outputs the transaction spends, by key: whether one
            // of them was valid, and whether one was not.
            let mut spent: BTreeMap<[u8; 32], (bool, bool)> = BTreeMap::new();
            for (reference, held) in &model.held {
                if let (Held::Node { datum, valid, .. }, true) =
                    (held, tx.inputs.contains(reference))
                {
                    let (some_valid, some_not) = spent.entry(datum.node_id).or_default();
                    *some_valid |= *valid;
                    *some_not |= !*valid;
                }
            }
            let touched = model.apply(&tx);
            let topics = model.topics();
            note(
                "a topic left without an entry",
                touched.iter().any(|id| !topics.contains_key(id)),
            );
            note(
                "a valid and an invalid output continued as one",
                model.held.iter().any(|(reference, held)| match held {
                    Held::Node { datum, .. } => {
                        reference.tx_id == tx.tx_hash
                            && spent.get(&datum.node_id) == Some(&(true, true))
                    }
                    _ => false,
                }),
            );
            positions.insert(tx.tx_hash, tx.position);
        }

        let mut valid_nodes = Vec::new();
        let mut topic_outputs = Vec::new();
        for (reference, held) in &model.held {
            let created_by = positions.get(&reference.tx_id);
            match held {
                Held::Node {
                    datum,
                    registered,
                    registered_active,
                    valid,
                    ..
                } => {
                    note("a node output that is no entry", !valid);
                    note("a node output registered withdrawing", !registered_active);
                    // A valid output that stands where an earlier
                    // transaction's output stood.
                    note(
                        "a valid continuation",
                        *valid && created_by != Some(&registered.0),
                    );
                    if *valid {
                        valid_nodes.push(datum.node_id);
                    }
                }
                Held::Topic { datum, created } => {
                    note(
                        "a continued output of a topic",
                        created_by != Some(&created.0),
                    );
                    topic_outputs.push(datum.topic_id);
                }
                Held::Parameters(_) => {}
            }
        }
        note("two valid outputs under one key", repeated(&valid_nodes));
        note("two outputs of one topic", repeated(&topic_outputs));
        match model.view() {
            Ok(view) => {
                note("a view with a node entry", !view.nodes.is_empty());
                note("a view with a topic entry", !view.topics.is_empty());
            }
            Err(ViewError::ParameterAbsent) => note("no parameter output", true),
            Err(ViewError::ParameterAmbiguous) => note("two parameter outputs", true),
            Err(ViewError::RegistriesChanged | ViewError::ImmutableFieldChanged) => {
                note("changed parameters", true);
            }
        }
        reached
    }

    /// The generated histories reach what the properties are about: views
    /// with entries, keys and topics with several outputs, continuations,
    /// registrations that are none, topics left without an entry, and the
    /// states with no view. A valid and an invalid output of one key
    /// continued as one is rare in them; the examples hold that rule.
    #[test]
    fn the_generated_histories_reach_the_cases() {
        use proptest::strategy::ValueTree;
        use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

        let rng = TestRng::deterministic_rng(RngAlgorithm::ChaCha);
        let mut runner = TestRunner::new_with_rng(Config::default(), rng);
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for _ in 0..256 {
            let (deployed, steps) = any_history(24)
                .new_tree(&mut runner)
                .expect("a history")
                .current();
            for case in reached(deployed, &steps) {
                *counts.entry(case).or_default() += 1;
            }
        }
        for (what, least) in [
            ("a view with a node entry", 64),
            ("a view with a topic entry", 64),
            ("two valid outputs under one key", 32),
            ("a valid continuation", 16),
            ("a node output that is no entry", 64),
            ("a node output registered withdrawing", 60),
            ("a valid and an invalid output continued as one", 2),
            ("two outputs of one topic", 24),
            ("a continued output of a topic", 16),
            ("a topic left without an entry", 48),
            ("no parameter output", 8),
            ("two parameter outputs", 8),
            ("changed parameters", 1),
        ] {
            let count = counts.remove(what).unwrap_or(0);
            assert!(
                count >= least,
                "{what}: {count} of 256, at least {least} wanted"
            );
        }
        // Every case `reached` names is asked for above.
        assert_eq!(counts, BTreeMap::new());
    }
}
