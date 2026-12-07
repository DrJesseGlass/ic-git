//! Gas balances (docs/EVM_GAS.md, section 3): what a tenant holds of the
//! EVM chain's asset on the IC side -- ckETH for Ethereum, ckSepoliaETH
//! for Sepolia -- to pay for the gas of the transactions ic-git sends for
//! them. The balances, the holds on them and what each transaction is
//! charged are ic_custody's book (`ic_custody::gas`, which has the rules:
//! reserve before signing, settle on the receipt, release what never went
//! out); this module keeps the book under the META keys it has always
//! had, prices it, moves the asset in and out, and is the payer the EVM
//! signer charges (`Payer`, evm.rs):
//!
//! - **One ledger at a time.** The asset is the ledger the operators set
//!   (`set_gas_ledger`), or else the ck ledger of the chain the EVM config
//!   names. Balances are kept per ledger, so a change of ledger leaves
//!   what was held on the old one where it is, and never relabels it.
//! - **The markup** in force when a transaction is reserved is the
//!   tenancy pricing's (`gas_markup_bps`), and its settlement uses it.
//! - **A hold whose transaction never landed** (dropped from every
//!   mempool) is the operators' to release (`release_hold`); one whose
//!   transaction landed but whose receipt cannot be read (its logs are
//!   more than a provider's reply may hold) is theirs to settle at what
//!   the chain shows it cost (`settle_hold`).
//! - **A deposit** is the tenant's `icrc2_approve` of this canister for the
//!   amount plus one ledger fee, then `deposit_gas(amount)`, which pulls the
//!   amount with `icrc2_transfer_from` into this canister's own account and
//!   credits it whole: the ledger takes its fee from the tenant on top.
//! - **A withdrawal** debits the amount first and sends it, less one
//!   ledger fee, to the caller's own account with `icrc1_transfer`. The fee
//!   is read from the ledger and named in the transfer, so a fee that has
//!   changed in between is refused by the ledger rather than paid.
//!
//! Every transfer goes through a journal (`ic_custody::journal`, which has
//! the reasons): recorded as pending before anything moves, under an id
//! that is also its `created_at_time`, so the ledger answers a replay
//! within its dedup window with the first transfer's block (`Duplicate`),
//! and an outcome that is unknown is replayed safely by
//! `finish_gas_transfer(id)`. A refusal drops the entry (and, for a
//! withdrawal, gives the amount back), but only while no attempt has had
//! an unknown outcome: after one, the first transfer may have happened,
//! and a refused replay (the ledger unavailable, say) does not show it
//! did not, so the entry stays pending until a replay finds its block;
//! a withdrawal given back after it was paid would pay a tenant twice. An
//! attempt cut off between its call and its reply (an upgrade drops the
//! reply, since the governor does not stop the canister to install) leaves
//! a stable `in_flight` mark, and the next attempt treats that like an
//! unknown outcome. A replay past the window moves it to
//! `failed_gas_transfers` for the operators. One attempt at a time takes
//! a transfer forward (#186).

use candid::{CandidType, Nat, Principal};
use ic_custody::gas::{Book, GasPayer, Keys as BookKeys};
use ic_custody::icrc::{Account, TransferArg, TransferFromArgs};
use ic_custody::journal::{Attempt, Claim, Entry, Id, Journal, Keys, Resolution};
use ic_custody::outcome::{classify_transfer, classify_transfer_from, Moved};
use ic_dev_kit_rs::intercanister;
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

pub use ic_custody::gas::{
    amount_text, default_ledger, markup_of, GasAccount, GasCharge, GasHold, GasTotals, SignedTx, CKETH_LEDGER,
    CKSEPOLIAETH_LEDGER,
};

/// The smallest deposit, in ledger fees: a deposit worth less than a few
/// fees costs the tenant more in fees than it holds.
pub const MIN_DEPOSIT_FEES: u128 = 10;

const LEDGER_KEY: &str = "gas:ledger";
const PENDING_KEY: &str = "gas:pending";
const FAILED_KEY: &str = "gas:failed";
const SETTLED_KEY: &str = "gas:settled";
const LAST_ID_KEY: &str = "gas:last_id";
/// How many settled transfers are remembered, to answer a late finish.
const SETTLED_KEEP: usize = 200;
/// How many settled charges an account keeps, for the console.
const CHARGES_KEEP: usize = 50;

/// The balances, holds and charges, under the META keys they have always
/// had.
const BOOK: Book = Book::new(
    &crate::Meta,
    BookKeys {
        account: "gas:account:",
        charges: "gas:charges:",
        totals: "gas:totals:",
        holds: "gas:holds",
        last_hold: "gas:last_hold",
    },
    CHARGES_KEEP,
);

// --- the ledger ------------------------------------------------------------------

/// The ledger gas is held on: the operators' choice, or the ck ledger of
/// the configured chain.
pub fn ledger() -> Result<Principal, String> {
    if let Some(p) = set_ledger_now() {
        return Ok(p);
    }
    let cfg = crate::evm::get_config().ok_or("no EVM config, so no chain whose gas to hold; call evm_set_config first")?;
    ledger_of(None, cfg.chain_id)
}

fn set_ledger_now() -> Option<Principal> {
    crate::kv::get_json::<String>(LEDGER_KEY).and_then(|t| Principal::from_text(t).ok())
}

/// The ledger that holds the gas of a transaction on `chain_id`: the one
/// the operators set, or the chain's own ck asset. A send reads it with
/// the chain config it signs with, before any await, so a config changed
/// while the send waits cannot charge one chain's gas in another's asset.
pub fn ledger_for_chain(chain_id: u64) -> Result<Principal, String> {
    ledger_of(set_ledger_now(), chain_id)
}

fn ledger_of(set: Option<Principal>, chain_id: u64) -> Result<Principal, String> {
    set.or_else(|| default_ledger(chain_id))
        .ok_or_else(|| format!("chain {chain_id} has no ck asset to hold its gas in; set one with set_gas_ledger"))
}

/// Set the ledger, or with `None` go back to the configured chain's own.
pub fn set_ledger(p: Option<Principal>) {
    crate::kv::set_json(LEDGER_KEY, &p.map(|p| p.to_text()));
}

// --- balances ----------------------------------------------------------------------

/// `who`'s balance on `ledger`; an empty one if they never held any.
pub fn account_on(ledger: &Principal, who: &Principal) -> GasAccount {
    BOOK.account(ledger, who)
}

/// `who`'s balance on the ledger in force, or why there is none.
pub fn account(who: &Principal) -> Result<GasAccount, String> {
    Ok(account_on(&ledger()?, who))
}

pub(crate) fn credit(ledger: &Principal, who: &Principal, amount: u128) -> GasAccount {
    BOOK.credit(ledger, who, amount)
}

/// Does `who`'s balance on `ledger` cover `amount`? The refusal if not.
pub fn covers(ledger: &Principal, who: &Principal, amount: u128) -> Result<(), String> {
    BOOK.covers(ledger, who, amount)
}

/// Take `amount` out for a withdrawal, before anything is sent.
fn debit_for_withdrawal(ledger: &Principal, who: &Principal, amount: u128) -> Result<(), String> {
    BOOK.debit_for_withdrawal(ledger, who, amount)
}

/// Give back a withdrawal the ledger refused: nothing left.
fn undo_withdrawal(ledger: &Principal, who: &Principal, amount: u128) {
    BOOK.undo_withdrawal(ledger, who, amount)
}

// --- reserving and settling transactions -----------------------------------------------

pub(crate) fn save_totals(ledger: &Principal, t: &GasTotals) {
    BOOK.save_totals(ledger, t)
}

pub fn holds() -> Vec<GasHold> {
    BOOK.holds()
}

/// Reserve what a transaction of `gas_limit` gas at `max_fee` wei a unit
/// may cost `who` on `ledger`, with the markup in force on it. The ledger
/// is the caller's, read with the chain config the transaction is signed
/// with (`ledger_for_chain`), not the one in force now. Stored before it
/// returns.
pub fn reserve(who: &Principal, ledger: Principal, gas_limit: u64, max_fee: u128) -> Result<GasHold, String> {
    BOOK.reserve(who, ledger, gas_limit, max_fee, crate::tenancy::gas_markup_bps())
        .map_err(|e| format!("{e}; deposit with deposit_gas"))
}

/// What `reserve` holds for a transaction of `gas_limit` gas at `max_fee`
/// wei a unit: the most it may cost, with the markup in force on it.
pub fn hold_amount(gas_limit: u64, max_fee: u128) -> u128 {
    ic_custody::gas::hold_amount(gas_limit, max_fee, crate::tenancy::gas_markup_bps())
}

/// The holds on `ledger` whose transaction is signed and named, made
/// before `before_ns`: past their receipt polls (evm.rs). `who`'s come
/// first, then the oldest.
pub fn stale_holds(ledger: &Principal, who: &Principal, before_ns: u64) -> Vec<GasHold> {
    BOOK.stale_holds(ledger, who, before_ns)
}

/// Name the signed transaction a hold is for, and what it was signed as,
/// before it is broadcast, so its receipt can find the hold.
pub fn attach(hold_id: u64, tx_hash: &str, signed: SignedTx) {
    BOOK.attach(hold_id, tx_hash, signed)
}

/// A send no provider can hold: its hold goes back whole.
pub fn release(hold_id: u64) {
    BOOK.release(hold_id);
}

/// The operators' release of a hold whose transaction never landed (it
/// was dropped from every mempool), by the hold's id.
pub fn release_hold(hold_id: u64) -> Result<GasHold, String> {
    BOOK.release(hold_id).ok_or_else(|| format!("no gas hold {hold_id}"))
}

/// The operators' settlement of a hold whose transaction landed but whose
/// receipt no read brings back (its logs are more than a provider's reply
/// may hold), by the hold's id, at `gas_used` and `effective_gas_price` as
/// the chain shows them. Charged as its receipt would have charged it,
/// with the markup it was reserved at: releasing it whole would leave
/// the EOA's float paying for a transaction its tenant chose.
pub fn settle_hold(hold_id: u64, gas_used: u128, effective_gas_price: u128) -> Result<GasCharge, String> {
    BOOK.settle_hold(hold_id, gas_used, effective_gas_price)
}

pub fn totals(ledger: &Principal) -> GasTotals {
    BOOK.totals(ledger)
}

/// `who`'s most recent settled charges on the ledger in force, newest last.
pub fn charges(who: &Principal) -> Result<Vec<GasCharge>, String> {
    Ok(charges_on(&ledger()?, who))
}

pub fn charges_on(ledger: &Principal, who: &Principal) -> Vec<GasCharge> {
    BOOK.charges(ledger, who)
}

/// Settle the transaction `tx_hash` on its receipt, if it holds any
/// balance: charge what it cost and the markup, never more than its hold,
/// and give the rest back. Once: a second receipt finds no hold.
pub fn settle_tx(tx_hash: &str, gas_used: u128, effective_gas_price: u128) -> Option<GasCharge> {
    BOOK.settle_tx(tx_hash, gas_used, effective_gas_price)
}

/// The gas balances, as the EVM signer charges them (evm.rs): the book,
/// priced by the tenancy markup, on the ledger of the chain signed for.
pub struct Payer;

impl GasPayer for Payer {
    fn ledger_for_chain(&self, chain_id: u64) -> Result<Principal, String> {
        ledger_for_chain(chain_id)
    }

    fn hold_amount(&self, gas_limit: u64, max_fee: u128) -> u128 {
        hold_amount(gas_limit, max_fee)
    }

    fn available(&self, ledger: &Principal, who: &Principal) -> u128 {
        account_on(ledger, who).available
    }

    fn held(&self, ledger: &Principal) -> u128 {
        held_on(ledger)
    }

    fn reserve(&self, who: &Principal, ledger: Principal, gas_limit: u64, max_fee: u128) -> Result<GasHold, String> {
        reserve(who, ledger, gas_limit, max_fee)
    }

    fn attach(&self, hold_id: u64, tx_hash: &str, signed: SignedTx) {
        attach(hold_id, tx_hash, signed)
    }

    fn release(&self, hold_id: u64) {
        release(hold_id)
    }

    fn holds(&self) -> Vec<GasHold> {
        holds()
    }

    fn stale_holds(&self, ledger: &Principal, who: &Principal, before_ns: u64) -> Vec<GasHold> {
        stale_holds(ledger, who, before_ns)
    }

    fn settle(&self, tx_hash: &str, gas_used: u128, effective_gas_price: u128) -> Option<GasCharge> {
        settle_tx(tx_hash, gas_used, effective_gas_price)
    }
}

// --- what ic-git owes, and the surplus ---------------------------------------------------

/// Every balance held on `ledger`, by principal.
pub fn accounts_on(ledger: &Principal) -> Vec<(Principal, GasAccount)> {
    BOOK.accounts(ledger)
}

/// What of ic-git's balance on `ledger` is the tenants': every balance,
/// available or held; every withdrawal debited and not yet known to be
/// sent; and every deposit that may have been pulled and is not yet
/// credited. It errs high, so that a refill never spends a tenant's.
pub fn owed_on(ledger: &Principal) -> u128 {
    let held = accounts_on(ledger)
        .iter()
        .fold(0u128, |s, (_, a)| s.saturating_add(a.available).saturating_add(a.reserved));
    let pending = pending()
        .iter()
        .filter(|p| p.ledger == *ledger && (p.direction == GasDirection::Withdrawal || p.uncertain || p.in_flight))
        .fold(0u128, |s, p| s.saturating_add(p.amount));
    let failed = failed().iter().filter(|f| f.ledger == *ledger).fold(0u128, |s, f| s.saturating_add(f.amount));
    held.saturating_add(pending).saturating_add(failed)
}

/// Credit the markup's surplus on the ledger in force back to the balances
/// it came from, in proportion to the markup each has paid (section 4).
/// An entry in this canister's books: no ledger transfer, no fee. Returns
/// what was credited.
pub fn credit_surplus() -> Result<u128, String> {
    let ledger = ledger()?;
    // A refill under way has costs not booked yet: the surplus would be
    // counted high, and credited from what those costs will take.
    if let Some(why) = crate::refill::busy(&ledger) {
        return Err(format!("{why}, so what refilling costs is not known yet; credit the surplus once it is"));
    }
    Ok(BOOK.credit_surplus(&ledger))
}

// --- the float ---------------------------------------------------------------------

/// How many receipts the cost per transaction is the mean of.
const COSTS_KEEP: usize = 50;
/// The gas of a transaction for the cost per transaction, until a chain
/// has receipts to measure it by: about what a registry write uses.
pub const FALLBACK_TX_GAS: u128 = 100_000;

fn costs_key(chain_id: u64) -> String {
    format!("gas:costs:{chain_id}")
}

fn own_key(chain_id: u64) -> String {
    format!("gas:own_txs:{chain_id}")
}

/// Note a transaction the float pays for itself (no payer: ic-git's own
/// records, the exempt repos' sends), once it is signed and before it is
/// broadcast: only such a receipt measures what a transaction costs. The
/// newest `COSTS_KEEP` not yet read are kept.
pub fn note_own_send(chain_id: u64, tx_hash: &str) {
    let key = own_key(chain_id);
    let mut list: Vec<String> = crate::kv::get_json(&key).unwrap_or_default();
    list.push(tx_hash.to_ascii_lowercase());
    if list.len() > COSTS_KEEP {
        let drop = list.len() - COSTS_KEEP;
        list.drain(0..drop);
    }
    crate::kv::set_json(&key, &list);
}

/// Take `tx` off the float's own sends on `chain_id`: was it one?
fn take_own_send(chain_id: u64, tx: &str) -> bool {
    let key = own_key(chain_id);
    let mut list: Vec<String> = crate::kv::get_json(&key).unwrap_or_default();
    let Some(i) = list.iter().position(|t| t == tx) else {
        return false;
    };
    list.remove(i);
    crate::kv::set_json(&key, &list);
    true
}

/// One receipt the cost per transaction is the mean of.
#[derive(Serialize, Deserialize)]
struct CostSample {
    tx: String,
    /// Where it was mined: the block number, then the index in the block.
    mined_at: (u128, u128),
    cost: u128,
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
pub fn observe_cost(chain_id: u64, tx_hash: &str, mined_at: (u128, u128), cost: u128) {
    let tx = tx_hash.to_ascii_lowercase();
    if !take_own_send(chain_id, &tx) {
        return;
    }
    let key = costs_key(chain_id);
    let mut list: Vec<CostSample> = crate::kv::get_json(&key).unwrap_or_default();
    if list.last().is_some_and(|s| s.mined_at >= mined_at) || list.iter().any(|s| s.tx == tx) {
        return;
    }
    list.push(CostSample { tx, mined_at, cost });
    if list.len() > COSTS_KEEP {
        let drop = list.len() - COSTS_KEEP;
        list.drain(0..drop);
    }
    crate::kv::set_json(&key, &list);
}

/// The mean cost of the chain's recent transactions, if it has any.
pub fn measured_cost(chain_id: u64) -> Option<u128> {
    let list: Vec<CostSample> = crate::kv::get_json(&costs_key(chain_id)).unwrap_or_default();
    mean(list.iter().map(|s| s.cost))
}

fn mean(costs: impl Iterator<Item = u128>) -> Option<u128> {
    let (sum, n) = costs.fold((0u128, 0u128), |(s, n), c| (s.saturating_add(c), n + 1));
    (n > 0).then(|| sum / n)
}

/// The cost per transaction the float is sized by: the measured mean, or
/// `FALLBACK_TX_GAS` at `max_fee` before there is one.
pub fn unit_cost(chain_id: u64, max_fee: u128) -> u128 {
    measured_cost(chain_id).unwrap_or_else(|| FALLBACK_TX_GAS.saturating_mul(max_fee))
}

/// What all open holds on `ledger` come to.
pub fn held_on(ledger: &Principal) -> u128 {
    BOOK.held(ledger)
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

pub fn note_balance(read: &BalanceRead) {
    crate::kv::set_json(FLOAT_KEY, read);
}

pub fn last_balance() -> Option<BalanceRead> {
    crate::kv::get_json(FLOAT_KEY)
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

pub fn float_view(chain_id: u64, max_fee: u128) -> Result<GasFloat, String> {
    let unit = unit_cost(chain_id, max_fee);
    let p = crate::tenancy::pricing();
    let times = |n: Option<u32>| unit.saturating_mul(n.unwrap_or(0) as u128);
    Ok(GasFloat {
        balance: last_balance().filter(|b| b.chain_id == chain_id),
        measured_cost: measured_cost(chain_id),
        unit_cost: unit,
        target: times(p.float_target_txs),
        floor: times(p.float_floor_txs),
        margin: times(p.float_margin_txs),
        held: held_on(&ledger_for_chain(chain_id)?),
    })
}

// --- transfers in flight -------------------------------------------------------------

#[derive(CandidType, Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub enum GasDirection {
    Deposit,
    Withdrawal,
}

/// A transfer that has not been settled yet.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PendingGasTransfer {
    /// Also the transfer's `created_at_time`, which makes a replay of it
    /// idempotent on the ledger.
    pub id: u64,
    pub direction: GasDirection,
    pub who: Principal,
    /// What the balance gains (a deposit) or loses (a withdrawal).
    pub amount: u128,
    /// The fee a withdrawal names, and takes out of the amount; 0 for a
    /// deposit, whose fee the ledger takes from the tenant on top.
    pub fee: u128,
    /// The ledger it is on: every replay uses this one, not the ledger in
    /// force, since a replay must repeat the first transfer exactly.
    pub ledger: Principal,
    pub at_ns: u64,
    pub last_error: Option<String>,
    /// An attempt's outcome was unknown, so the transfer may have
    /// happened. From then on a refusal is no proof that nothing moved:
    /// a replay refused while the ledger is unavailable, say, does not
    /// show the first attempt did not land. Only a block (the first
    /// transfer's, as `Duplicate`) settles it, or, past the ledger's
    /// dedup window, the operators.
    #[serde(default)]
    pub uncertain: bool,
    /// An attempt has sent the ledger call and not yet handled its reply.
    /// Stable, unlike the claim: an upgrade drops the reply of a call that
    /// is out (the governor installs without stopping the canister), and a
    /// trap after the reply rolls back what handling it wrote. The next
    /// attempt that finds this set knows an earlier one may have moved the
    /// asset, and marks the transfer `uncertain` before it asks again.
    #[serde(default)]
    pub in_flight: bool,
}

/// A transfer no replay can settle, kept for the operators.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FailedGasTransfer {
    pub id: u64,
    pub direction: GasDirection,
    pub who: Principal,
    pub amount: u128,
    pub ledger: Principal,
    pub error: String,
    pub at_ns: u64,
}

/// A settled transfer, remembered to answer a late finish.
#[derive(Serialize, Deserialize, Clone)]
pub struct Settled {
    id: u64,
    who: Principal,
    ledger: Principal,
}

impl Id for PendingGasTransfer {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Id for FailedGasTransfer {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Id for Settled {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Entry for PendingGasTransfer {
    type Settled = Settled;
    type Failed = FailedGasTransfer;

    fn attempt(&mut self) -> Attempt<'_> {
        Attempt { last_error: &mut self.last_error, uncertain: &mut self.uncertain, in_flight: &mut self.in_flight }
    }

    fn settled(&self) -> Settled {
        Settled { id: self.id, who: self.who, ledger: self.ledger }
    }

    fn failed(&self, error: &str, at_ns: u64) -> FailedGasTransfer {
        FailedGasTransfer {
            id: self.id,
            direction: self.direction,
            who: self.who,
            amount: self.amount,
            ledger: self.ledger,
            error: error.to_string(),
            at_ns,
        }
    }
}

/// The transfers in flight, under the META keys they have always had.
const JOURNAL: Journal<PendingGasTransfer> = Journal::new(
    &crate::Meta,
    Keys { pending: PENDING_KEY, failed: FAILED_KEY, settled: SETTLED_KEY, last_id: LAST_ID_KEY },
    SETTLED_KEEP,
);

pub fn pending() -> Vec<PendingGasTransfer> {
    JOURNAL.pending()
}

pub fn failed() -> Vec<FailedGasTransfer> {
    JOURNAL.failed()
}

thread_local! {
    /// What the withdrawals settled on each ledger since this canister
    /// started took, all told, so a reader of ic-git's balance on one can
    /// leave out what those that settled while it waited took (refill.rs).
    /// A settled withdrawal is the one change to the transfers in progress
    /// that takes from what is owed (`owed_on`) an amount the ledger may
    /// still have shown when the balance was read: a deposit is owed from
    /// before its call (`in_flight`), and a refused or lost withdrawal
    /// stays owed. Only a balance can raise it, by what it takes: a call
    /// refused at once changes nothing. On the heap: an upgrade drops the
    /// reply such a reader waits on, so no read spans one.
    static WITHDRAWN: RefCell<BTreeMap<Principal, u128>> = const { RefCell::new(BTreeMap::new()) };
    /// Set while the refill reads ic-git's ledger balance (`Reading`).
    static READING: Cell<bool> = const { Cell::new(false) };
}

/// What withdrawals settled on `ledger` have taken since this canister
/// started (`WITHDRAWN`). It wraps: readers take the difference of two.
pub fn withdrawn(ledger: &Principal) -> u128 {
    WITHDRAWN.with(|w| w.borrow().get(ledger).copied().unwrap_or(0))
}

fn count_withdrawn(ledger: &Principal, amount: u128) {
    WITHDRAWN.with(|w| {
        let mut w = w.borrow_mut();
        let total = w.entry(*ledger).or_insert(0);
        *total = total.wrapping_add(amount);
    });
}

/// Held while the refill reads ic-git's ledger balance: no withdrawal
/// sends its ledger call meanwhile (`not_while_reading`), so the only
/// ones that can settle during the read are those already out when it
/// began. A refused one costs its caller nothing but a retry.
pub struct Reading(());

impl Reading {
    pub fn start() -> Reading {
        READING.with(|r| r.set(true));
        Reading(())
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        READING.with(|r| r.set(false));
    }
}

/// Refuse a withdrawal's ledger call while the refill reads the balance.
/// Asked with no await between it and the call, so a withdrawal is either
/// out before the read begins or refused.
fn not_while_reading() -> Result<(), String> {
    if READING.with(|r| r.get()) {
        return Err("ic-git is reading its gas ledger balance to refill its EOA, which takes a few seconds; withdraw again then".into());
    }
    Ok(())
}

/// Start an attempt on transfer `id`, before its ledger call: one whose
/// earlier attempt never handled its reply is uncertain from here on.
fn begin_attempt(id: u64) -> Result<PendingGasTransfer, String> {
    JOURNAL.begin_attempt(id).ok_or_else(|| format!("no pending gas transfer {id}"))
}

/// Settle failed transfer `id` (operators), once its ledger shows whether
/// it happened: a transfer from or to its principal whose
/// `created_at_time` is `id`. A deposit that happened is credited, and a
/// withdrawal that did not is given back; a deposit that did not, or a
/// withdrawal that did, only leaves the list, its balance already right.
/// Either way it is settled from then on, so `finish_gas_transfer(id)`
/// reports the balance. Returns the account it is for.
pub fn resolve_failed(id: u64, happened: bool) -> Result<GasAccount, String> {
    let f = JOURNAL.take_failed(id).ok_or_else(|| format!("no failed gas transfer {id}"))?;
    match (f.direction, happened) {
        (GasDirection::Deposit, true) => {
            credit(&f.ledger, &f.who, f.amount);
        }
        (GasDirection::Withdrawal, false) => undo_withdrawal(&f.ledger, &f.who, f.amount),
        _ => {}
    }
    JOURNAL.record_settled(Settled { id: f.id, who: f.who, ledger: f.ledger });
    Ok(account_on(&f.ledger, &f.who))
}

// --- outcomes -------------------------------------------------------------------------

/// Settle transfer `id` on its outcome; returns the balance it leaves.
fn settle(id: u64, moved: Moved) -> Result<u128, String> {
    match JOURNAL.resolve(id, moved) {
        Resolution::Happened(p) => Ok(match p.direction {
            GasDirection::Deposit => credit(&p.ledger, &p.who, p.amount).available,
            GasDirection::Withdrawal => {
                count_withdrawn(&p.ledger, p.amount);
                account_on(&p.ledger, &p.who).available
            }
        }),
        Resolution::AlreadySettled(s) => Ok(account_on(&s.ledger, &s.who).available),
        Resolution::Missing => Err(format!("no pending gas transfer {id}")),
        Resolution::RefusedUncertain(e) => Err(format!(
            "{e}; an earlier attempt's outcome is unknown, so this refusal does not show that \
             nothing moved. It stays pending: finish_gas_transfer({id}) again, and past the \
             ledger's dedup window it goes to the operators"
        )),
        Resolution::Refused(p, e) => {
            if let Some(p) = p.filter(|p| p.direction == GasDirection::Withdrawal) {
                undo_withdrawal(&p.ledger, &p.who, p.amount);
            }
            Err(e)
        }
        Resolution::Unknown(e) => Err(format!("{e}; the transfer's outcome is unknown, finish_gas_transfer({id}) replays it safely")),
        Resolution::Failed(e) => Err(format!("{e}; recorded in failed_gas_transfers for the operators")),
    }
}

// --- the calls -------------------------------------------------------------------------

pub(crate) async fn fee_of(ledger: Principal) -> Result<u128, String> {
    let fee: Nat = intercanister::call(ledger, "icrc1_fee", ()).await?;
    u128::try_from(fee.0).map_err(|_| "the gas ledger's fee is out of range".to_string())
}

async fn pull(p: &PendingGasTransfer) -> Moved {
    let reply = intercanister::call(
        p.ledger,
        "icrc2_transfer_from",
        (TransferFromArgs {
            spender_subaccount: None,
            from: Account::of(p.who),
            to: Account::of(ic_cdk::api::canister_self()),
            amount: Nat::from(p.amount),
            fee: None,
            memo: None,
            // Identical on every replay: what makes a replay idempotent.
            created_at_time: Some(p.id),
        },),
    )
    .await;
    classify_transfer_from(reply, "ledger")
}

async fn send(p: &PendingGasTransfer) -> Moved {
    let reply = intercanister::call(
        p.ledger,
        "icrc1_transfer",
        (TransferArg {
            from_subaccount: None,
            to: Account::of(p.who),
            amount: Nat::from(p.amount - p.fee),
            fee: Some(Nat::from(p.fee)),
            memo: None,
            created_at_time: Some(p.id),
        },),
    )
    .await;
    classify_transfer(reply, "ledger")
}

/// Claim transfer `id` for one attempt (`ic_custody::journal`).
fn claim(id: u64) -> Result<Claim, String> {
    JOURNAL
        .claim(id)
        .ok_or_else(|| format!("gas transfer {id} is being finished by an earlier call; ask again when it has answered (finish_gas_transfer({id}))"))
}

async fn advance(id: u64) -> Result<u128, String> {
    let _claim = claim(id)?;
    let p = begin_attempt(id)?;
    let moved = match p.direction {
        GasDirection::Deposit => pull(&p).await,
        GasDirection::Withdrawal => send(&p).await,
    };
    settle(id, moved)
}

fn signed_in(who: &Principal) -> Result<(), String> {
    if *who == Principal::anonymous() {
        return Err("sign in first: the anonymous principal cannot hold a balance".into());
    }
    Ok(())
}

/// Pull `amount` the caller approved on the gas ledger (plus one fee) into
/// their gas balance. Returns the balance available after it.
pub async fn deposit(who: Principal, amount: u128) -> Result<u128, String> {
    signed_in(&who)?;
    let ledger = ledger()?;
    let fee = fee_of(ledger).await?;
    let least = MIN_DEPOSIT_FEES.saturating_mul(fee);
    if amount < least {
        return Err(format!("deposit at least {} ({MIN_DEPOSIT_FEES} ledger fees)", amount_text(&ledger, least)));
    }
    let id = JOURNAL.next_id();
    JOURNAL.add(PendingGasTransfer {
        id,
        direction: GasDirection::Deposit,
        who,
        amount,
        fee: 0,
        ledger,
        at_ns: crate::clock::now_ns(),
        last_error: None,
        uncertain: false,
        in_flight: false,
    });
    advance(id).await
}

/// Send `amount` of the caller's gas balance, less one ledger fee, to their
/// own account on the gas ledger. Returns the balance available after it.
pub async fn withdraw(who: Principal, amount: u128) -> Result<u128, String> {
    signed_in(&who)?;
    let ledger = ledger()?;
    // Asked before the fee, so a call no balance covers costs nothing more.
    covers(&ledger, &who, amount)?;
    let fee = fee_of(ledger).await?;
    if amount <= fee {
        return Err(format!("withdraw more than the ledger's fee of {}", amount_text(&ledger, fee)));
    }
    // After the last await before the ledger call, so the call is out
    // before a balance read begins or not sent during one.
    not_while_reading()?;
    // Debited before anything moves: the balance cannot be spent twice
    // while the transfer is out.
    debit_for_withdrawal(&ledger, &who, amount)?;
    let id = JOURNAL.next_id();
    JOURNAL.add(PendingGasTransfer {
        id,
        direction: GasDirection::Withdrawal,
        who,
        amount,
        fee,
        ledger,
        at_ns: crate::clock::now_ns(),
        last_error: None,
        uncertain: false,
        in_flight: false,
    });
    advance(id).await
}

/// Replay pending transfer `id` whose outcome was unknown. For the one it
/// is for, or an operator. Returns that principal's balance available.
pub async fn finish(caller: Principal, operator: bool, id: u64) -> Result<u128, String> {
    match JOURNAL.get(id) {
        Some(p) if p.who == caller || operator => {
            if p.direction == GasDirection::Withdrawal {
                not_while_reading()?;
            }
            advance(id).await
        }
        Some(_) => Err("only the one this gas transfer is for, or an operator, may finish it".into()),
        None => match JOURNAL.settled(id) {
            Some(s) if s.who == caller || operator => Ok(account_on(&s.ledger, &s.who).available),
            _ => Err(format!("no pending gas transfer {id}")),
        },
    }
}

/// Is transfer `id` one for `who`, pending or settled? What
/// `finish_gas_transfer` asks of a caller who is no operator.
pub fn is_party(id: u64, who: &Principal) -> bool {
    JOURNAL.get(id).is_some_and(|p| p.who == *who) || JOURNAL.settled(id).is_some_and(|s| s.who == *who)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(n: u8) -> Principal {
        Principal::from_slice(&[n; 8])
    }

    fn ck() -> Principal {
        Principal::from_text(CKSEPOLIAETH_LEDGER).unwrap()
    }

    fn signed_as(nonce: u64) -> SignedTx {
        SignedTx { chain_id: 11_155_111, from: "0xE0A".into(), nonce }
    }

    /// A transfer the ledger made (its block is beside the point here).
    fn block() -> Moved {
        Moved::Block(Nat::from(1u64))
    }

    fn pend(id: u64, direction: GasDirection, who: Principal, amount: u128) {
        JOURNAL.add(PendingGasTransfer { id, direction, who, amount, fee: 7, ledger: ck(), at_ns: 0, last_error: None, uncertain: false, in_flight: false });
    }

    /// Pinned by what the ledgers answer on mainnet (icrc1_symbol).
    #[test]
    fn the_known_chains_have_their_ck_ledgers() {
        assert_eq!(default_ledger(1), Principal::from_text("ss2fx-dyaaa-aaaar-qacoq-cai").ok());
        assert_eq!(default_ledger(11_155_111), Principal::from_text("apia6-jaaaa-aaaar-qabma-cai").ok());
        assert_eq!(default_ledger(100), None, "Gnosis has no ck asset");
    }

    #[test]
    fn the_operators_ledger_comes_first_and_can_be_taken_back() {
        set_ledger(Some(p(90)));
        assert_eq!(ledger(), Ok(p(90)));
        set_ledger(None);
        // No EVM config in this test: no chain, so no ledger.
        if crate::evm::get_config().is_none() {
            assert!(ledger().unwrap_err().contains("no EVM config"));
        }
    }

    #[test]
    fn amounts_read_in_eth_on_the_ck_ledgers() {
        let eth = Principal::from_text(CKETH_LEDGER).unwrap();
        assert_eq!(amount_text(&eth, 1_000_000_000_000_000_000), "1 ckETH");
        assert_eq!(amount_text(&eth, 1_500_000_000_000_000), "0.0015 ckETH");
        assert_eq!(amount_text(&ck(), 10_000_000_000), "0.00000001 ckSepoliaETH");
        assert_eq!(amount_text(&p(1), 42), format!("42 units of the gas ledger {}", p(1)));
    }

    /// Balances are kept per ledger, and wider than u64: 18.4 ETH is
    /// u64::MAX wei.
    #[test]
    fn a_balance_is_per_ledger_and_holds_more_than_u64() {
        let who = p(11);
        let big = u64::MAX as u128 * 3;
        credit(&ck(), &who, big);
        assert_eq!(account_on(&ck(), &who).available, big);
        assert_eq!(account_on(&p(91), &who).available, 0);
        assert_eq!(account_on(&p(91), &who).ledger, p(91));
    }

    #[test]
    fn a_deposit_credits_once_and_a_late_finish_sees_it() {
        let who = p(12);
        pend(100, GasDirection::Deposit, who, 5_000);
        assert_eq!(settle(100, block()), Ok(5_000));
        assert_eq!(settle(100, block()), Ok(5_000), "a second settlement credits nothing");
        assert_eq!(account_on(&ck(), &who).deposited, 5_000);
        assert!(is_party(100, &who));
        assert!(!is_party(100, &p(13)));
        assert!(futures::executor::block_on(finish(p(13), false, 100)).is_err());
        assert_eq!(futures::executor::block_on(finish(who, false, 100)), Ok(5_000));
    }

    #[test]
    fn a_refused_withdrawal_gives_the_amount_back_and_a_sent_one_keeps_it_out() {
        let who = p(14);
        credit(&ck(), &who, 1_000);
        debit_for_withdrawal(&ck(), &who, 600).unwrap();
        pend(200, GasDirection::Withdrawal, who, 600);
        assert!(settle(200, Moved::Refused("BadFee".into())).is_err());
        let a = account_on(&ck(), &who);
        assert_eq!((a.available, a.withdrawn), (1_000, 0));
        debit_for_withdrawal(&ck(), &who, 600).unwrap();
        pend(201, GasDirection::Withdrawal, who, 600);
        assert_eq!(settle(201, block()), Ok(400));
        let a = account_on(&ck(), &who);
        assert_eq!((a.available, a.withdrawn), (400, 600));
        assert!(debit_for_withdrawal(&ck(), &who, 401).unwrap_err().contains("less than"));
    }

    #[test]
    fn an_unknown_outcome_stays_pending_and_a_lost_one_goes_to_the_operators() {
        let who = p(15);
        pend(300, GasDirection::Deposit, who, 9);
        assert!(settle(300, Moved::Unknown("timeout".into())).unwrap_err().contains("finish_gas_transfer(300)"));
        assert_eq!(JOURNAL.get(300).unwrap().last_error.as_deref(), Some("timeout"));
        assert!(settle(300, Moved::Lost("too old".into())).unwrap_err().contains("failed_gas_transfers"));
        assert!(JOURNAL.get(300).is_none());
        assert!(failed().iter().any(|f| f.id == 300 && f.who == who));
        assert_eq!(account_on(&ck(), &who).available, 0);
    }

    /// After an unknown outcome, a refused replay gives nothing back: the
    /// first attempt may have paid out. Only a block settles it.
    #[test]
    fn a_refusal_after_an_unknown_outcome_settles_nothing() {
        let who = p(17);
        credit(&ck(), &who, 1_000);
        debit_for_withdrawal(&ck(), &who, 600).unwrap();
        pend(500, GasDirection::Withdrawal, who, 600);
        settle(500, Moved::Unknown("reply lost".into())).unwrap_err();
        let e = settle(500, Moved::Refused("TemporarilyUnavailable".into())).unwrap_err();
        assert!(e.contains("does not show that nothing moved"), "{e}");
        let still = JOURNAL.get(500).unwrap();
        assert!(still.uncertain);
        assert_eq!(still.last_error.as_deref(), Some("TemporarilyUnavailable"));
        assert_eq!(account_on(&ck(), &who).available, 400, "nothing given back");
        // The replay that finds the first transfer settles it.
        assert_eq!(settle(500, block()), Ok(400));
        assert!(JOURNAL.get(500).is_none());
        // A deposit likewise: a refusal after an unknown credits nothing and drops nothing.
        pend(501, GasDirection::Deposit, who, 50);
        settle(501, Moved::Unknown("reply lost".into())).unwrap_err();
        settle(501, Moved::Refused("TemporarilyUnavailable".into())).unwrap_err();
        assert!(JOURNAL.get(501).is_some());
        assert_eq!(settle(501, block()), Ok(450));
    }

    /// Only a settled withdrawal counts toward what the refill leaves out
    /// of a balance read, by what it took and on its own ledger: a call
    /// refused at once, a deposit, or a withdrawal still owed changes
    /// nothing, so no caller can move it without spending a balance.
    #[test]
    fn only_a_settled_withdrawal_counts_by_its_amount_on_its_ledger() {
        let who = p(44);
        credit(&ck(), &who, 1_000);
        let w = withdrawn(&ck());
        // A deposit with no allowance: added, attempted, refused.
        pend(610, GasDirection::Deposit, who, 100);
        begin_attempt(610).unwrap();
        settle(610, Moved::Refused("InsufficientAllowance".into())).unwrap_err();
        assert!(JOURNAL.get(610).is_none());
        // A deposit that lands.
        pend(611, GasDirection::Deposit, who, 100);
        begin_attempt(611).unwrap();
        settle(611, block()).unwrap();
        assert_eq!(withdrawn(&ck()), w, "deposits are owed from before their call");
        // A withdrawal refused, one whose outcome is unknown, one lost.
        for (id, moved) in [
            (612, Moved::Refused("TemporarilyUnavailable".into())),
            (613, Moved::Unknown("reply lost".into())),
            (614, Moved::Lost("too old".into())),
        ] {
            debit_for_withdrawal(&ck(), &who, 100).unwrap();
            pend(id, GasDirection::Withdrawal, who, 100);
            begin_attempt(id).unwrap();
            settle(id, moved).unwrap_err();
        }
        assert_eq!(withdrawn(&ck()), w, "a withdrawal refused, unknown or lost is still owed");
        // The unknown one settles: what it took counts.
        settle(613, block()).unwrap();
        assert_eq!(withdrawn(&ck()), w + 100);
        // A replay that finds it settled already counts nothing more.
        settle(613, block()).unwrap();
        assert_eq!(withdrawn(&ck()), w + 100);
        // One on another ledger counts there, not here.
        let other = p(90);
        credit(&other, &who, 500);
        debit_for_withdrawal(&other, &who, 500).unwrap();
        JOURNAL.add(PendingGasTransfer { id: 615, direction: GasDirection::Withdrawal, who, amount: 500, fee: 7, ledger: other, at_ns: 0, last_error: None, uncertain: false, in_flight: false });
        settle(615, block()).unwrap();
        assert_eq!((withdrawn(&ck()), withdrawn(&other)), (w + 100, 500));
    }

    /// While the refill reads the balance, no withdrawal sends its ledger
    /// call, a replay included; a deposit may, since it errs only low.
    #[test]
    fn no_withdrawal_goes_out_while_the_balance_is_read() {
        let who = p(46);
        credit(&ck(), &who, 1_000);
        debit_for_withdrawal(&ck(), &who, 100).unwrap();
        pend(620, GasDirection::Withdrawal, who, 100);
        let reading = Reading::start();
        let e = futures::executor::block_on(finish(who, false, 620)).unwrap_err();
        assert!(e.contains("reading its gas ledger balance"), "{e}");
        let still = JOURNAL.get(620).unwrap();
        assert!(!still.in_flight && !still.uncertain, "no attempt was made");
        assert!(not_while_reading().is_err());
        drop(reading);
        assert_eq!(not_while_reading(), Ok(()));
    }

    /// An attempt whose reply was never handled (an upgrade dropped it)
    /// leaves the transfer uncertain for the next one, so the next one's
    /// refusal gives nothing back; a first attempt's own refusal still does.
    #[test]
    fn an_attempt_cut_off_before_its_reply_leaves_the_transfer_uncertain() {
        let who = p(18);
        credit(&ck(), &who, 1_000);
        debit_for_withdrawal(&ck(), &who, 600).unwrap();
        pend(600, GasDirection::Withdrawal, who, 600);
        let first = begin_attempt(600).unwrap();
        assert!(first.in_flight && !first.uncertain);
        // The upgrade: the reply is never handled. The next attempt sees it.
        let next = begin_attempt(600).unwrap();
        assert!(next.uncertain, "{next:?}");
        let e = settle(600, Moved::Refused("BadFee".into())).unwrap_err();
        assert!(e.contains("does not show that nothing moved"), "{e}");
        assert_eq!(account_on(&ck(), &who).available, 400, "the withdrawal is not given back");
        assert!(!JOURNAL.get(600).unwrap().in_flight, "its reply was handled");
        // A first attempt refused outright is given back, as before.
        debit_for_withdrawal(&ck(), &who, 100).unwrap();
        pend(601, GasDirection::Withdrawal, who, 100);
        begin_attempt(601).unwrap();
        settle(601, Moved::Refused("BadFee".into())).unwrap_err();
        assert!(JOURNAL.get(601).is_none());
        assert_eq!(account_on(&ck(), &who).available, 400);
    }

    /// The ledger a send holds gas in is the one for the chain it signs
    /// for, whatever chain the config says by the time it reserves; the
    /// operators' choice of ledger wins over both.
    #[test]
    fn a_send_holds_gas_in_its_own_chains_asset() {
        assert_eq!(ledger_of(None, 1).unwrap().to_text(), CKETH_LEDGER);
        assert_eq!(ledger_of(None, 11155111).unwrap().to_text(), CKSEPOLIAETH_LEDGER);
        assert!(ledger_of(None, 31337).unwrap_err().contains("no ck asset"));
        assert_eq!(ledger_of(Some(p(40)), 11155111).unwrap(), p(40));
    }

    #[test]
    fn the_cost_per_transaction_is_the_mean_of_recent_receipts() {
        let chain = 990_001;
        assert_eq!(measured_cost(chain), None);
        assert_eq!(unit_cost(chain, 7), FALLBACK_TX_GAS * 7, "before any receipt");
        // Each one the float's own, signed again for the cases that read
        // one twice, so it is the window that passes those over.
        let seen = |tx: &str, mined_at: (u128, u128), cost: u128| {
            note_own_send(chain, tx);
            observe_cost(chain, tx, mined_at, cost);
        };
        seen("0xA", (10, 0), 100);
        seen("0xa", (10, 0), 999_999);
        assert_eq!(measured_cost(chain), Some(100), "a receipt read twice counts once");
        seen("0xb", (10, 3), 300);
        assert_eq!(unit_cost(chain, 7), 200);
        seen("0xc", (10, 1), 5_000);
        assert_eq!(measured_cost(chain), Some(200), "one read out of order is passed over");
        seen("0xb", (12, 0), 300);
        assert_eq!(measured_cost(chain), Some(200), "nor does a reorg count one twice");
        for i in 0..COSTS_KEEP {
            seen(&format!("0x{i:x}f"), (20 + i as u128, 0), 1_000);
        }
        assert_eq!(measured_cost(chain), Some(1_000), "only the last {COSTS_KEEP}");
        seen("0xA", (10, 0), 100);
        assert_eq!(measured_cost(chain), Some(1_000), "nor one read again after it left the window");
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
        observe_cost(chain, "0xd1", (10, 0), 10_000_000 * 50);
        assert_eq!(measured_cost(chain), None, "a tenant's deploy that burned its whole gas limit");
        note_own_send(chain, "0xD2");
        note_own_send(990_003, "0xd3");
        observe_cost(chain, "0xd3", (11, 0), 7);
        assert_eq!(measured_cost(chain), None, "one signed for another chain");
        observe_cost(chain, "0xd2", (12, 0), 100_000 * 50);
        assert_eq!(measured_cost(chain), Some(100_000 * 50), "one the float paid for itself");
        observe_cost(chain, "0xd1", (13, 0), 10_000_000 * 50);
        assert_eq!(measured_cost(chain), Some(100_000 * 50), "the tenant's, read again later");
        for i in 0..=COSTS_KEEP {
            note_own_send(chain, &format!("0x{i:x}e"));
        }
        observe_cost(chain, "0x0e", (14, 0), 1);
        assert_eq!(measured_cost(chain), Some(100_000 * 50), "only the newest {COSTS_KEEP} unread are kept");
        observe_cost(chain, "0x32e", (15, 0), 100_000 * 50);
        assert_eq!(measured_cost(chain), Some(100_000 * 50));
    }

    #[test]
    fn the_float_must_cover_every_hold_and_the_margin() {
        assert!(float_covers(1_000, 900, 100).is_ok());
        let e = float_covers(999, 900, 100).unwrap_err();
        assert!(e.contains("999 wei") && e.contains("1000 wei"), "{e}");
        assert!(float_covers(u128::MAX, u128::MAX, 1).is_ok(), "saturates, never wraps");
    }

    /// The tenants' share of ic-git's ledger balance: every balance, held
    /// or not, and every transfer that may yet be theirs.
    #[test]
    fn what_is_owed_counts_every_balance_and_every_doubtful_transfer() {
        let l = p(140);
        credit(&l, &p(41), 1_000);
        credit(&l, &p(42), 500);
        let h = reserve(&p(42), l, 100, 1).unwrap();
        assert_eq!(owed_on(&l), 1_500, "a hold is still owed");
        let mk = |id, direction, uncertain| PendingGasTransfer { id, direction, who: p(43), amount: 70, fee: 1, ledger: l, at_ns: 0, last_error: None, uncertain, in_flight: false };
        JOURNAL.add(mk(9_140_001, GasDirection::Withdrawal, false));
        JOURNAL.add(mk(9_140_002, GasDirection::Deposit, false));
        JOURNAL.add(mk(9_140_003, GasDirection::Deposit, true));
        assert_eq!(owed_on(&l), 1_500 + 70 + 70, "a deposit not yet pulled is not");
        for id in [9_140_001, 9_140_002, 9_140_003] {
            JOURNAL.take(id);
        }
        release(h.id);
    }

    #[test]
    fn the_markup_rounds_up() {
        assert_eq!(markup_of(10_000, 100), 100);
        assert_eq!(markup_of(10_001, 100), 101, "a part of a unit is a unit");
        assert_eq!(markup_of(0, 100), 0);
        assert_eq!(markup_of(123, 0), 0);
        assert_eq!(markup_of(u128::MAX, 10_000), u128::MAX / 10_000 + 1, "saturates, never wraps");
    }

    /// A reservation of the whole limit at the max fee, with the markup;
    /// the receipt charges what was used at the price paid, with the
    /// markup, and the rest comes back.
    #[test]
    fn a_transaction_reserves_its_most_and_is_charged_what_it_used() {
        let l = p(130);
        let who = p(30);
        credit(&l, &who, 10_000_000);
        let h = reserve(&who, l, 100_000, 50).unwrap();
        // The rate the hold took, as the pricing table may change under a
        // test running beside this one.
        let bps = h.markup_bps;
        let most = 5_000_000 + markup_of(5_000_000, bps);
        assert_eq!(h.amount, most);
        let a = account_on(&l, &who);
        assert_eq!((a.available, a.reserved), (10_000_000 - most, most));
        attach(h.id, "0xABCD", signed_as(1));
        let c = settle_tx("0xabcd", 60_000, 40).unwrap();
        assert_eq!((c.cost, c.markup), (2_400_000, markup_of(2_400_000, bps)));
        let a = account_on(&l, &who);
        assert_eq!(a.reserved, 0);
        assert_eq!(a.available, 10_000_000 - c.cost - c.markup);
        assert_eq!((a.spent, a.markup), (c.cost, c.markup));
        assert!(settle_tx("0xabcd", 60_000, 40).is_none(), "settled once");
        assert_eq!(charges_on(&l, &who), vec![c.clone()]);
        assert_eq!(totals(&l).spent, c.cost);
    }

    #[test]
    fn a_short_balance_reserves_nothing_and_a_release_gives_it_all_back() {
        let l = p(131);
        let who = p(31);
        credit(&l, &who, 1_000);
        let e = reserve(&who, l, 21_000, 1).unwrap_err();
        assert!(e.contains("deposit with deposit_gas"), "{e}");
        assert_eq!(account_on(&l, &who).reserved, 0);
        assert!(holds().iter().all(|h| h.who != who));
        credit(&l, &who, 100_000);
        let h = reserve(&who, l, 21_000, 1).unwrap();
        release(h.id);
        let a = account_on(&l, &who);
        assert_eq!((a.available, a.reserved), (101_000, 0));
        // The operators' release, for a transaction that never landed.
        let h = reserve(&who, l, 21_000, 1).unwrap();
        attach(h.id, "0x01", signed_as(1));
        assert_eq!(release_hold(h.id).unwrap().id, h.id);
        assert!(release_hold(h.id).is_err());
        assert!(settle_tx("0x01", 1, 1).is_none(), "nothing left to settle");
        assert_eq!(account_on(&l, &who).available, 101_000);
    }

    /// A hold is looked at again past its receipt polls only: one that
    /// names its transaction and was made before the cut, on the ledger
    /// asked about; the payer's own first, then the oldest, at most as
    /// many as asked.
    #[test]
    fn the_stale_holds_are_the_payers_first_then_the_oldest() {
        let l = p(135);
        let (me, other) = (p(35), p(36));
        credit(&l, &me, 1_000_000);
        credit(&l, &other, 1_000_000);
        let held = |who: &Principal, ns: u64, tx: Option<&str>| {
            crate::clock::set_test_now(ns);
            let h = reserve(who, l, 1_000, 1).unwrap();
            if let Some(tx) = tx {
                attach(h.id, tx, signed_as(ns));
            }
            h.id
        };
        let o1 = held(&other, 1_000, Some("0x01"));
        let m1 = held(&me, 2_000, Some("0x02"));
        held(&me, 3_000, None);
        let o2 = held(&other, 3_000, Some("0x03"));
        held(&me, 9_000, Some("0x04"));
        let ids = |v: Vec<GasHold>| v.into_iter().map(|h| h.id).collect::<Vec<_>>();
        assert_eq!(ids(stale_holds(&l, &me, 5_000)), vec![m1, o1, o2], "unsigned and fresh ones left out");
        assert_eq!(ids(stale_holds(&l, &other, 5_000)), vec![o1, o2, m1]);
        assert!(stale_holds(&p(136), &me, 5_000).is_empty(), "another ledger's");
        let h = holds().into_iter().find(|h| h.id == m1).unwrap();
        assert_eq!(h.signed, Some(signed_as(2_000)), "what it was signed as, kept with its hash");
    }

    /// A failed transfer is the operators' to settle once its ledger shows
    /// whether it happened: a deposit that did is credited, a withdrawal
    /// that did not is given back, and the other two only leave the list.
    /// Then it is settled: finish reports it, and it is not settled twice.
    #[test]
    fn the_operators_settle_a_failed_transfer_by_what_the_ledger_shows() {
        let who = p(37);
        credit(&ck(), &who, 1_000);
        let lose = |id: u64, direction: GasDirection, amount: u128| {
            if direction == GasDirection::Withdrawal {
                debit_for_withdrawal(&ck(), &who, amount).unwrap();
            }
            pend(id, direction, who, amount);
            settle(id, Moved::Lost("too old".into())).unwrap_err();
        };
        lose(701, GasDirection::Deposit, 100);
        lose(702, GasDirection::Deposit, 200);
        lose(703, GasDirection::Withdrawal, 300);
        lose(704, GasDirection::Withdrawal, 400);
        assert_eq!(failed().len(), 4);
        assert_eq!(account_on(&ck(), &who).available, 300);
        let owed = owed_on(&ck());
        assert_eq!(resolve_failed(701, true).unwrap().available, 400, "a deposit that happened is credited");
        assert_eq!(resolve_failed(702, false).unwrap().available, 400, "one that did not credits nothing");
        assert_eq!(resolve_failed(703, false).unwrap().available, 700, "a withdrawal that did not is given back");
        assert_eq!(resolve_failed(704, true).unwrap().available, 700, "one that did stays out");
        assert!(failed().is_empty());
        assert_eq!(owed_on(&ck()), owed - 200 - 400, "owed no more: what never came in, and what went out");
        assert!(resolve_failed(701, true).unwrap_err().contains("no failed gas transfer 701"), "once");
        assert_eq!(futures::executor::block_on(finish(who, false, 703)), Ok(700));
    }

    /// A receipt that says more than was reserved (the price above the cap
    /// cannot happen on chain, but the arithmetic must not wrap) charges
    /// the hold and no more.
    #[test]
    fn no_settlement_charges_more_than_its_hold() {
        let l = p(132);
        let who = p(32);
        credit(&l, &who, 1_000_000);
        let h = reserve(&who, l, 21_000, 10).unwrap();
        attach(h.id, "0x02", signed_as(2));
        let c = settle_tx("0x02", 21_000, u128::MAX).unwrap();
        assert_eq!(c.cost + c.markup, h.amount);
        let a = account_on(&l, &who);
        assert_eq!((a.available, a.reserved), (1_000_000 - h.amount, 0));
    }

    /// A transaction that landed but whose receipt cannot be read (its logs
    /// are more than a provider's reply may hold) keeps its hold past every
    /// poll. The operators settle it at what the chain shows it cost:
    /// charged as its receipt would have charged it, never more than the
    /// hold, the rest given back, and once.
    #[test]
    fn the_operators_settle_a_hold_whose_receipt_cannot_be_read() {
        let l = p(133);
        let who = p(33);
        credit(&l, &who, 10_000_000);
        let h = reserve(&who, l, 100_000, 50).unwrap();
        let bps = h.markup_bps;
        let e = settle_hold(h.id, 60_000, 40).unwrap_err();
        assert!(e.contains("names no transaction"), "nothing was sent: {e}");
        attach(h.id, "0xBEEF", signed_as(5));
        let c = settle_hold(h.id, 60_000, 40).unwrap();
        assert_eq!((c.tx_hash.as_str(), c.cost, c.markup), ("0xbeef", 2_400_000, markup_of(2_400_000, bps)));
        let a = account_on(&l, &who);
        assert_eq!((a.available, a.reserved), (10_000_000 - c.cost - c.markup, 0));
        assert_eq!((a.spent, a.markup), (c.cost, c.markup));
        assert!(settle_hold(h.id, 60_000, 40).unwrap_err().contains(&format!("no gas hold {}", h.id)), "once");
        assert!(settle_tx("0xbeef", 60_000, 40).is_none(), "a receipt read later finds nothing to settle");
        assert_eq!(charges_on(&l, &who), vec![c.clone()]);
        assert_eq!(totals(&l).spent, c.cost);
        // Never more than the hold, as for a receipt.
        let h = reserve(&who, l, 21_000, 10).unwrap();
        attach(h.id, "0xBEF0", signed_as(6));
        let c = settle_hold(h.id, 21_000, u128::MAX).unwrap();
        assert_eq!(c.cost + c.markup, h.amount);
    }

    #[test]
    fn one_attempt_at_a_time_takes_a_transfer_forward() {
        let held = claim(400).unwrap();
        assert!(claim(400).unwrap_err().contains("earlier call"));
        assert!(claim(400).is_err(), "a refused claim leaves the one that holds in place");
        drop(held);
        drop(claim(400).unwrap());
    }

    /// Under the META key it has always had, as the JSON it always was.
    #[test]
    fn a_balance_round_trips_through_storage() {
        let a = GasAccount { ledger: ck(), available: u128::MAX, deposited: 1, withdrawn: 2, created_ns: 3, reserved: 4, spent: 5, markup: 6, credited: 7 };
        crate::kv::set_json(&format!("gas:account:{CKSEPOLIAETH_LEDGER}:{}", p(16).to_text()), &a);
        assert_eq!(account_on(&ck(), &p(16)), a);
        let bytes = candid::encode_one(&a).unwrap();
        assert_eq!(candid::decode_one::<GasAccount>(&bytes).unwrap(), a);
    }
}
