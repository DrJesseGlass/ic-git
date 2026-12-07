//! The float (ic-git docs/EVM_GAS.md, section 5): what the signing account
//! holds on the chain to pay every transaction's gas up front, sized in
//! transactions at the cost per transaction, the mean of the receipts of
//! the transactions it paid for itself. A tenant's send is refused when the
//! account would hold less than every open hold and the margin.

use crate::host::{get_json, set_json};
use crate::Signer;
use candid::CandidType;
use serde::{Deserialize, Serialize};

/// How many receipts the cost per transaction is the mean of.
pub const COSTS_KEEP: usize = 50;
/// The gas of a transaction for the cost per transaction, until a chain
/// has receipts to measure it by: about what a registry write uses.
pub const FALLBACK_TX_GAS: u128 = 100_000;

fn costs_key(chain_id: u64) -> String {
    format!("gas:costs:{chain_id}")
}

fn own_key(chain_id: u64) -> String {
    format!("gas:own_txs:{chain_id}")
}

/// One receipt the cost per transaction is the mean of.
#[derive(Serialize, Deserialize)]
struct CostSample {
    tx: String,
    /// Where it was mined: the block number, then the index in the block.
    mined_at: (u128, u128),
    cost: u128,
}

fn mean(costs: impl Iterator<Item = u128>) -> Option<u128> {
    let (sum, n) = costs.fold((0u128, 0u128), |(s, n), c| (s.saturating_add(c), n + 1));
    (n > 0).then(|| sum / n)
}

/// Section 5's invariant: after a tenant's send is reserved, the EOA still
/// holds every open hold and the margin. `held` includes the new hold.
pub fn float_covers(balance: u128, held: u128, margin: u128) -> Result<(), String> {
    let need = held.saturating_add(margin);
    if balance >= need {
        return Ok(());
    }
    Err(format!(
        "ic-git's EOA holds {balance} wei, under the {need} wei its open gas holds and margin need; \
         the operators refill it, and the send can be retried then"
    ))
}

const FLOAT_KEY: &str = "gas:float";

/// The EOA's balance as last read, for `get_gas_float` to answer without an
/// outcall of its own.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct BalanceRead {
    pub chain_id: u64,
    pub address: String,
    pub wei: u128,
    /// The fee cap read with it, for the cost per transaction before any
    /// receipt has measured it.
    pub max_fee: u128,
    pub at_ns: u64,
}

/// ic-git's float, in wei: what the EOA held when last read, against the
/// target, the floor and the margin, each a count of transactions at the
/// cost per transaction (docs/EVM_GAS.md, section 5).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GasFloat {
    pub balance: Option<BalanceRead>,
    /// The mean of the chain's recent receipts; `None` before it has any,
    /// when the sizes below use `FALLBACK_TX_GAS` at the fee cap.
    pub measured_cost: Option<u128>,
    /// 0, and every size below with it, until a receipt has measured the
    /// cost or a balance read has given a fee cap: `balance` is `None`
    /// then, and `gas_float_refresh` reads both.
    pub unit_cost: u128,
    pub target: u128,
    pub floor: u128,
    pub margin: u128,
    /// The sum of open holds on the gas ledger.
    pub held: u128,
}

impl Signer {
    /// Note a transaction the float pays for itself (no payer: ic-git's own
    /// records, the exempt repos' sends), once it is signed and before it is
    /// broadcast: only such a receipt measures what a transaction costs. The
    /// newest `COSTS_KEEP` not yet read are kept.
    pub fn note_own_send(&self, chain_id: u64, tx_hash: &str) {
        let key = own_key(chain_id);
        let mut list: Vec<String> = get_json(self.host, &key).unwrap_or_default();
        list.push(tx_hash.to_ascii_lowercase());
        if list.len() > COSTS_KEEP {
            let drop = list.len() - COSTS_KEEP;
            list.drain(0..drop);
        }
        set_json(self.host, &key, &list);
    }

    /// Take `tx` off the float's own sends on `chain_id`: was it one?
    fn take_own_send(&self, chain_id: u64, tx: &str) -> bool {
        let key = own_key(chain_id);
        let mut list: Vec<String> = get_json(self.host, &key).unwrap_or_default();
        let Some(i) = list.iter().position(|t| t == tx) else {
            return false;
        };
        list.remove(i);
        set_json(self.host, &key, &list);
        true
    }

    /// Note what one of the EOA's transactions on `chain_id` cost, from its
    /// receipt, once per transaction, if the float paid for it itself
    /// (`note_own_send`). A tenant's does not count: a tenant chooses what its
    /// transactions cost (a deploy of INVALID burns its whole gas limit), and
    /// a run of them would raise the margin until every tenant's send is
    /// refused. The EOA's transactions are mined in nonce order, so a receipt counts
    /// only if it was mined after the newest one counted: one read again after
    /// it has left the window cannot come back into it, and one read out of
    /// order is passed over, which only loses a sample. The hash is checked as
    /// well, for a reorg that mines a counted transaction again later.
    pub fn observe_cost(&self, chain_id: u64, tx_hash: &str, mined_at: (u128, u128), cost: u128) {
        let tx = tx_hash.to_ascii_lowercase();
        if !self.take_own_send(chain_id, &tx) {
            return;
        }
        let key = costs_key(chain_id);
        let mut list: Vec<CostSample> = get_json(self.host, &key).unwrap_or_default();
        if list.last().is_some_and(|s| s.mined_at >= mined_at) || list.iter().any(|s| s.tx == tx) {
            return;
        }
        list.push(CostSample { tx, mined_at, cost });
        if list.len() > COSTS_KEEP {
            let drop = list.len() - COSTS_KEEP;
            list.drain(0..drop);
        }
        set_json(self.host, &key, &list);
    }

    /// The mean cost of the chain's recent transactions, if it has any.
    pub fn measured_cost(&self, chain_id: u64) -> Option<u128> {
        let list: Vec<CostSample> = get_json(self.host, &costs_key(chain_id)).unwrap_or_default();
        mean(list.iter().map(|s| s.cost))
    }

    /// The cost per transaction the float is sized by: the measured mean, or
    /// `FALLBACK_TX_GAS` at `max_fee` before there is one.
    pub fn unit_cost(&self, chain_id: u64, max_fee: u128) -> u128 {
        self.measured_cost(chain_id).unwrap_or_else(|| FALLBACK_TX_GAS.saturating_mul(max_fee))
    }

    pub fn note_balance(&self, read: &BalanceRead) {
        set_json(self.host, FLOAT_KEY, read);
    }

    pub fn last_balance(&self) -> Option<BalanceRead> {
        get_json(self.host, FLOAT_KEY)
    }

    pub fn float_view(&self, chain_id: u64, max_fee: u128) -> Result<GasFloat, String> {
        let unit = self.unit_cost(chain_id, max_fee);
        let p = self.owner.float_txs();
        let times = |n: Option<u32>| unit.saturating_mul(n.unwrap_or(0) as u128);
        Ok(GasFloat {
            balance: self.last_balance().filter(|b| b.chain_id == chain_id),
            measured_cost: self.measured_cost(chain_id),
            unit_cost: unit,
            target: times(p.target),
            floor: times(p.floor),
            margin: times(p.margin),
            held: self.gas.held(&self.gas.ledger_for_chain(chain_id)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::testing::S;

    #[test]
    fn the_cost_per_transaction_is_the_mean_of_recent_receipts() {
        let chain = 990_001;
        assert_eq!(S.measured_cost(chain), None);
        assert_eq!(S.unit_cost(chain, 7), FALLBACK_TX_GAS * 7, "before any receipt");
        // Each one the float's own, signed again for the cases that read
        // one twice, so it is the window that passes those over.
        let seen = |tx: &str, mined_at: (u128, u128), cost: u128| {
            S.note_own_send(chain, tx);
            S.observe_cost(chain, tx, mined_at, cost);
        };
        seen("0xA", (10, 0), 100);
        seen("0xa", (10, 0), 999_999);
        assert_eq!(S.measured_cost(chain), Some(100), "a receipt read twice counts once");
        seen("0xb", (10, 3), 300);
        assert_eq!(S.unit_cost(chain, 7), 200);
        seen("0xc", (10, 1), 5_000);
        assert_eq!(S.measured_cost(chain), Some(200), "one read out of order is passed over");
        seen("0xb", (12, 0), 300);
        assert_eq!(S.measured_cost(chain), Some(200), "nor does a reorg count one twice");
        for i in 0..COSTS_KEEP {
            seen(&format!("0x{i:x}f"), (20 + i as u128, 0), 1_000);
        }
        assert_eq!(S.measured_cost(chain), Some(1_000), "only the last {COSTS_KEEP}");
        seen("0xA", (10, 0), 100);
        assert_eq!(S.measured_cost(chain), Some(1_000), "nor one read again after it left the window");
        assert_eq!(mean(std::iter::empty()), None);
        assert_eq!(mean([u128::MAX, u128::MAX].into_iter()), Some(u128::MAX / 2), "saturates, never wraps");
    }

    /// What one transaction costs is measured on the transactions the
    /// float pays for itself. A tenant chooses what its own cost: a deploy
    /// of INVALID burns its whole gas limit, and a run of them would raise
    /// the margin until every tenant's send is refused.
    #[test]
    fn a_receipt_the_float_did_not_pay_for_does_not_move_the_cost() {
        let chain = 990_002;
        S.observe_cost(chain, "0xd1", (10, 0), 10_000_000 * 50);
        assert_eq!(S.measured_cost(chain), None, "a tenant's deploy that burned its whole gas limit");
        S.note_own_send(chain, "0xD2");
        S.note_own_send(990_003, "0xd3");
        S.observe_cost(chain, "0xd3", (11, 0), 7);
        assert_eq!(S.measured_cost(chain), None, "one signed for another chain");
        S.observe_cost(chain, "0xd2", (12, 0), 100_000 * 50);
        assert_eq!(S.measured_cost(chain), Some(100_000 * 50), "one the float paid for itself");
        S.observe_cost(chain, "0xd1", (13, 0), 10_000_000 * 50);
        assert_eq!(S.measured_cost(chain), Some(100_000 * 50), "the tenant's, read again later");
        for i in 0..=COSTS_KEEP {
            S.note_own_send(chain, &format!("0x{i:x}e"));
        }
        S.observe_cost(chain, "0x0e", (14, 0), 1);
        assert_eq!(S.measured_cost(chain), Some(100_000 * 50), "only the newest {COSTS_KEEP} unread are kept");
        S.observe_cost(chain, "0x32e", (15, 0), 100_000 * 50);
        assert_eq!(S.measured_cost(chain), Some(100_000 * 50));
    }

    #[test]
    fn the_float_must_cover_every_hold_and_the_margin() {
        assert!(float_covers(1_000, 900, 100).is_ok());
        let e = float_covers(999, 900, 100).unwrap_err();
        assert!(e.contains("999 wei") && e.contains("1000 wei"), "{e}");
        assert!(float_covers(u128::MAX, u128::MAX, 1).is_ok(), "saturates, never wraps");
    }

    /// The float's sizes are the owner's counts at the cost per transaction,
    /// and what is held is the payer's, on the chain's ledger.
    #[test]
    fn the_float_is_sized_by_the_owners_counts() {
        let f = S.float_view(990_004, 3).unwrap();
        assert_eq!(f.unit_cost, FALLBACK_TX_GAS * 3);
        assert_eq!((f.target, f.floor, f.margin), (20 * f.unit_cost, 5 * f.unit_cost, 2 * f.unit_cost));
        assert_eq!((f.balance, f.held), (None, 0));
    }
}
