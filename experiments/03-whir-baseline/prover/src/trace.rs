//! A byte challenger that records what a run absorbs and squeezes.
//!
//! It wraps Plonky3's `HashChallenger<u8, Keccak256Hash, 32>` and forwards every call, so a
//! `SerializingChallenger32` built on it behaves exactly like the stock Keccak challenger. The
//! record is what an EVM verifier has to reproduce byte for byte: each run of absorbed bytes and
//! each run of squeezed bytes, in order.

use std::sync::{Arc, Mutex};

use p3_challenger::{ByteGrindingChallenger, CanObserve, CanSample, HashChallenger};
use p3_keccak::Keccak256Hash;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Bytes appended to the sponge's input buffer.
    Observe(Vec<u8>),
    /// Bytes popped from the sponge's output buffer.
    Sample(Vec<u8>),
}

pub type Log = Arc<Mutex<Vec<Event>>>;

#[derive(Debug)]
pub struct TraceInner {
    inner: HashChallenger<u8, Keccak256Hash, 32>,
    /// Only the challenger the protocol actually drives records. A clone (the grinding search
    /// clones the sponge to try candidates) records nothing.
    log: Option<Log>,
}

impl Clone for TraceInner {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            log: None,
        }
    }
}

impl TraceInner {
    pub fn new(log: Option<Log>) -> Self {
        Self {
            inner: HashChallenger::new(vec![], Keccak256Hash),
            log,
        }
    }

    fn push(&self, ev: Event) {
        if let Some(log) = &self.log {
            let mut log = log.lock().unwrap();
            match (log.last_mut(), ev) {
                (Some(Event::Observe(a)), Event::Observe(b)) => a.extend(b),
                (Some(Event::Sample(a)), Event::Sample(b)) => a.extend(b),
                (_, ev) => log.push(ev),
            }
        }
    }
}

impl CanObserve<u8> for TraceInner {
    fn observe(&mut self, value: u8) {
        self.push(Event::Observe(vec![value]));
        self.inner.observe(value);
    }

    fn observe_slice(&mut self, values: &[u8]) {
        if !values.is_empty() {
            self.push(Event::Observe(values.to_vec()));
        }
        self.inner.observe_slice(values);
    }
}

impl CanSample<u8> for TraceInner {
    fn sample(&mut self) -> u8 {
        let b = self.inner.sample();
        self.push(Event::Sample(vec![b]));
        b
    }
}

impl ByteGrindingChallenger for TraceInner {
    fn find_witness<const W: usize, const S: usize>(
        &self,
        num_candidates: u64,
        encode: impl Fn(u64) -> [u8; W] + Sync,
        accepts: impl Fn([u8; S]) -> bool + Sync,
    ) -> Option<u64> {
        // The search reads the sponge state only; the caller replays the winning candidate
        // through `check_witness`, which is recorded.
        self.inner.find_witness(num_candidates, encode, accepts)
    }
}

pub fn to_json(events: &[Event]) -> serde_json::Value {
    serde_json::Value::Array(
        events
            .iter()
            .map(|e| match e {
                Event::Observe(b) => serde_json::json!({"op": "observe", "hex": hex(b)}),
                Event::Sample(b) => serde_json::json!({"op": "sample", "hex": hex(b)}),
            })
            .collect(),
    )
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
