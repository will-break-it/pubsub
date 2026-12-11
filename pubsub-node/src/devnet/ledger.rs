//! The registries of a devnet as its unspent outputs hold them.
//!
//! [`DevnetLedger::scan`] folds every transaction at the devnet's three
//! scripts into the outputs that are unspent and whose datum decodes. It
//! applies none of the reader's rules ([`RegistryIndex`]): it is what the
//! builders of [`super::tx`] need to spend an entry, and for a chain that
//! only the builders wrote it is the reader's view.
//!
//! [`RegistryIndex`]: crate::chain::RegistryIndex

use std::collections::BTreeMap;

use crate::chain::{
    decode_node, decode_parameters, decode_topic, ChainSource, Hash28, NodeDatum, OutputRef,
    ParametersDatum, TopicDatum,
};

use super::{DevnetError, Manifest};

/// An unspent output: where it is, the lovelace it holds and its datum.
pub type Unspent<D> = (OutputRef, u64, D);

/// The unspent outputs at a devnet's three scripts.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DevnetLedger {
    parameters: Option<(OutputRef, ParametersDatum)>,
    nodes: BTreeMap<[u8; 32], Unspent<NodeDatum>>,
    topics: BTreeMap<[u8; 32], Unspent<TopicDatum>>,
}

impl DevnetLedger {
    /// Folds the chain `source` gives into the outputs at the scripts the
    /// manifest names. Of two unspent outputs with one identifier, the
    /// earlier is kept.
    pub fn scan(source: &mut dyn ChainSource, manifest: &Manifest) -> Result<Self, DevnetError> {
        let parameter = manifest.parameter_script()?;
        let node_registry = manifest.node_registry()?;
        let topic_registry = manifest.topic_registry()?;
        let tip = source.tip()?;
        let txs =
            source.transactions(&[parameter, node_registry, topic_registry], 0, tip.height)?;
        let mut ledger = Self::default();
        for tx in txs {
            ledger.spend(&tx.inputs);
            for output in &tx.outputs {
                let place = OutputRef {
                    tx_id: tx.tx_hash,
                    index: output.index,
                };
                let Some(datum) = &output.inline_datum else {
                    continue;
                };
                ledger.create(
                    (parameter, node_registry, topic_registry),
                    output.payment,
                    place,
                    output.lovelace,
                    datum,
                );
            }
        }
        Ok(ledger)
    }

    fn spend(&mut self, inputs: &[OutputRef]) {
        if self
            .parameters
            .as_ref()
            .is_some_and(|(place, _)| inputs.contains(place))
        {
            self.parameters = None;
        }
        self.nodes.retain(|_, (place, ..)| !inputs.contains(place));
        self.topics.retain(|_, (place, ..)| !inputs.contains(place));
    }

    fn create(
        &mut self,
        (parameter, node_registry, topic_registry): (Hash28, Hash28, Hash28),
        payment: Hash28,
        place: OutputRef,
        lovelace: u64,
        datum: &[u8],
    ) {
        if payment == parameter {
            if let Ok(datum) = decode_parameters(datum) {
                self.parameters.get_or_insert((place, datum));
            }
        } else if payment == node_registry {
            if let Ok(datum) = decode_node(datum) {
                self.nodes
                    .entry(datum.node_id)
                    .or_insert((place, lovelace, datum));
            }
        } else if payment == topic_registry {
            if let Ok(datum) = decode_topic(datum) {
                self.topics
                    .entry(datum.topic_id)
                    .or_insert((place, lovelace, datum));
            }
        }
    }

    /// The parameter output.
    #[must_use]
    pub fn parameters(&self) -> Option<&(OutputRef, ParametersDatum)> {
        self.parameters.as_ref()
    }

    /// The node entry of `id`.
    #[must_use]
    pub fn node(&self, id: &[u8; 32]) -> Option<&Unspent<NodeDatum>> {
        self.nodes.get(id)
    }

    /// The topic entry of `id`.
    #[must_use]
    pub fn topic(&self, id: &[u8; 32]) -> Option<&Unspent<TopicDatum>> {
        self.topics.get(id)
    }

    /// Every node entry, by identity key.
    #[must_use]
    pub fn nodes(&self) -> &BTreeMap<[u8; 32], Unspent<NodeDatum>> {
        &self.nodes
    }

    /// Every topic entry, by identifier.
    #[must_use]
    pub fn topics(&self) -> &BTreeMap<[u8; 32], Unspent<TopicDatum>> {
        &self.topics
    }
}
