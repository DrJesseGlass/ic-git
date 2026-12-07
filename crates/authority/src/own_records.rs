//! ic-git's own registry records, `ic-git#canister` and `ic-git#git`
//! (docs/GOVERNOR.md): the commit a canister was built from and the module
//! it runs, as its governor states right after installing it. The governor
//! asks once. Until 2026-12 that one ask was the only try (audit, a
//! medium): a tenant's send holding the send lock at that moment, or one
//! outcall the replicas did not agree on (governor proposal 5 of
//! 2026-11-12), left the registry naming the module before until the next
//! install. A record whose publish fails is now kept here and tried again
//! until it lands:
//!
//! - A try that finds the send lock held waits for it, and the record
//!   takes the next turn (`evm::Turn::Reserved`): while it waits no other
//!   send starts, and the lock's release tries it. It waits for the send
//!   in flight, never for every tenant's after it.
//! - A try that fails otherwise before any provider could hold the
//!   transaction (an outcall, the signature, a refusal of the float) is
//!   tried again after `RETRY_BASE_SECS`, doubling up to `RETRY_MAX_SECS`,
//!   until `MAX_TRIES` have failed: about a day.
//! - Nothing is kept that no try would change: no chain config or
//!   registry, or a git canister that no longer runs the stated module,
//!   which every try of its record checks first (`provenance::running`),
//!   so a record the git canister's next upgrade left behind is dropped,
//!   never published. Nor a record whose outcome is unknown: a provider may
//!   hold its transaction, and a second try would pay for a second one;
//!   the feed says if it lands.
//!
//! What is kept is heap state: an upgrade of this canister drops it with
//! the module it named, and the governor asks for the new one.
//! `registry_pending_records` lists it.
//!
//! The git canister's record is asked by the git canister itself
//! (`for_git::publish_git_record`), and each send of it is paid by the
//! float and takes the send lock's reserved turn. Until 2026-12 nothing
//! bounded how often (audit 2026-12-05): a git canister not running what
//! it should could ask until the float was spent, and keep a record
//! waiting ahead of every tenant's send. A record names the module the
//! git canister runs, which only its governor's install changes, so its
//! sends are counted per module and held to `GIT_SENDS_PER_MODULE`, each
//! whose broadcast was accepted or may have been (`GitSends`, in META, so
//! an upgrade of this canister keeps it). The record the registry already
//! names, asked again, is answered with the transaction that recorded it
//! and sends nothing, as the governor's trial upgrade of the module the
//! git canister already runs asks. Every try is held to it, a waiting one
//! when its turn comes, and one held back is not kept.

use crate::evm::{SendError, TxOutcome};
use crate::peer::CanisterInfo;
use crate::provenance::{Record, GIT_CANISTER_KEY};
use candid::{CandidType, Principal};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

/// The wait after the first failed try, doubled after each one after it.
pub const RETRY_BASE_SECS: u64 = 60;
/// The longest wait between two tries.
pub const RETRY_MAX_SECS: u64 = 3_600;
/// Failed tries, the governor's ask included, after which a record is
/// tried no more: about a day of them. The next install asks again.
pub const MAX_TRIES: u32 = 30;

/// Sends of the git canister's record that may go out for one module it
/// runs, each whose broadcast was accepted or may have been: the record,
/// and two corrections of the commit stated with it.
pub const GIT_SENDS_PER_MODULE: u32 = 3;

/// META key of `GitSends`.
const GIT_SENDS_KEY: &str = "own_records:git_sends";

/// The sends of the git canister's record for the module it last named.
#[derive(Serialize, Deserialize)]
struct GitSends {
    module_sha256: String,
    sends: u32,
    /// The commit the last send named, and its outcome, when its broadcast
    /// was accepted: the record the registry names, as far as this canister
    /// wrote it. None after a send of unknown outcome.
    landed: Option<(String, TxOutcome)>,
}

/// What the bound says of a try of the git canister's record.
enum Bound {
    Open,
    /// The registry names it already, written by this transaction.
    Recorded(TxOutcome),
    Spent(String),
}

fn git_bound(record: &Record) -> Bound {
    let module = hex::encode(record.bundle);
    let Some(s) = crate::kv::get_json::<GitSends>(GIT_SENDS_KEY).filter(|s| s.module_sha256 == module) else {
        return Bound::Open;
    };
    match &s.landed {
        Some((commit, out)) if *commit == hex::encode(record.commit) => Bound::Recorded(out.clone()),
        _ if s.sends >= GIT_SENDS_PER_MODULE => Bound::Spent(format!(
            "the git canister's record has gone out {} times for module {module}, the most one module may send: \
             nothing sent. The registry names {}; the git canister's next install records it again",
            s.sends,
            s.landed.as_ref().map_or("what the last of them wrote, if it landed".to_string(), |(c, o)| format!("commit {c} (tx {})", o.tx_hash)),
        )),
        _ => Bound::Open,
    }
}

/// Count a send of the git canister's record that went out or may have:
/// `landed` is its outcome when its broadcast was accepted.
fn note_git_send(record: &Record, landed: Option<&TxOutcome>) {
    let module = hex::encode(record.bundle);
    let mut s = crate::kv::get_json::<GitSends>(GIT_SENDS_KEY)
        .filter(|s| s.module_sha256 == module)
        .unwrap_or(GitSends { module_sha256: module, sends: 0, landed: None });
    s.sends = s.sends.saturating_add(1);
    s.landed = landed.map(|o| (hex::encode(record.commit), o.clone()));
    crate::kv::set_json(GIT_SENDS_KEY, &s);
}

/// Where an answer points for what is kept.
const LISTED: &str = "registry_pending_records";

/// A record that has not landed, as `registry_pending_records` lists it.
#[derive(CandidType, Clone, Debug, PartialEq)]
pub struct PendingRecord {
    pub key: String,
    pub commit: String,
    pub module_sha256: String,
    /// Tries that failed, the governor's ask included.
    pub failed_tries: u32,
    pub last_error: String,
    /// It waits for the send in flight, and goes before any other.
    pub waiting_for_lock: bool,
    /// `MAX_TRIES` failed, and it is tried no more.
    pub given_up: bool,
}

struct Pending {
    record: Record,
    /// Which ask it is: a try of an earlier ask under the same key leaves
    /// it be.
    ask: u64,
    failed: u32,
    last_error: String,
    waiting: bool,
    /// A try of it is under way, so a timer that fires meanwhile does not
    /// start a second.
    trying: bool,
}

thread_local! {
    static PENDING: RefCell<BTreeMap<String, Pending>> = const { RefCell::new(BTreeMap::new()) };
    static ASKS: Cell<u64> = const { Cell::new(0) };
}

/// What became of a try.
#[derive(Debug, PartialEq)]
enum Tried {
    Published(TxOutcome),
    /// It waits for the send in flight.
    Waiting,
    /// It failed, and is tried again in this many seconds, or no more.
    Kept { error: String, retry_in: Option<u64> },
    /// It is not kept: no try would change it, it was replaced, or a try
    /// of it is under way.
    Dropped(String),
}

/// The governor's ask, through the target's `registry_publish_canister`
/// (the git canister's through `publish_git_record`): publish `record`
/// now, or keep it and say when it is tried again. It replaces whatever
/// was kept under its key. `info` reads the git canister's module for the
/// git canister's record.
pub async fn ask(
    record: Record,
    info: impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
) -> Result<TxOutcome, String> {
    ask_with(record, &publish, &info).await
}

async fn publish(record: Record) -> Result<TxOutcome, SendError> {
    crate::provenance::publish_own(&record).await
}

async fn ask_with(
    record: Record,
    publish: &impl AsyncFn(Record) -> Result<TxOutcome, SendError>,
    info: &impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
) -> Result<TxOutcome, String> {
    let key = record.key.clone();
    let ask = ASKS.with(|a| {
        a.set(a.get() + 1);
        a.get()
    });
    let kept = Pending {
        record,
        ask,
        failed: 0,
        last_error: String::new(),
        waiting: false,
        trying: false,
    };
    PENDING.with(|p| p.borrow_mut().insert(key.clone(), kept));
    match attempt(&key, ask, publish, info).await {
        Tried::Published(out) => Ok(out),
        Tried::Waiting => Err(format!(
            "another EVM transaction is in flight; this record goes out when it ends, before any other ({LISTED})"
        )),
        Tried::Kept { error, retry_in: Some(secs) } => Err(format!("{error}; tried again in {secs} s until it lands ({LISTED})")),
        Tried::Kept { error, retry_in: None } | Tried::Dropped(error) => Err(error),
    }
}

/// One try of ask `ask` under `key`.
async fn attempt(
    key: &str,
    ask: u64,
    publish: &impl AsyncFn(Record) -> Result<TxOutcome, SendError>,
    info: &impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
) -> Tried {
    let Some(record) = start(key, ask) else {
        return Tried::Dropped("replaced, landed, or being tried".into());
    };
    if key == GIT_CANISTER_KEY {
        let Some(git) = crate::peer::GIT.get() else {
            return dropped(key, ask, "no git canister is named".into());
        };
        match info(git).await {
            Err(e) => return failed(key, ask, e),
            Ok(i) => {
                if let Err(e) = crate::provenance::running(&record, i.module_hash.as_deref()) {
                    return dropped(key, ask, e);
                }
            }
        }
        if !current(key, ask) {
            return Tried::Dropped("replaced while the git canister's module was read".into());
        }
        match git_bound(&record) {
            Bound::Open => {}
            Bound::Recorded(out) => {
                PENDING.with(|p| p.borrow_mut().remove(key));
                return Tried::Published(out);
            }
            Bound::Spent(e) => return dropped(key, ask, e),
        }
    }
    if let Err(e) = crate::evm::require_publish_target() {
        return dropped(key, ask, e);
    }
    // From here to the lock in send_tx nothing awaits, so no other send
    // can start between the check and the take.
    if crate::evm::send_in_flight() {
        with(key, ask, |p| {
            p.waiting = true;
            p.trying = false;
        });
        return Tried::Waiting;
    }
    with(key, ask, |p| p.waiting = false);
    let git = key == GIT_CANISTER_KEY;
    match publish(record.clone()).await {
        Ok(out) => {
            if git {
                note_git_send(&record, Some(&out));
            }
            if current(key, ask) {
                PENDING.with(|p| p.borrow_mut().remove(key));
            }
            Tried::Published(out)
        }
        Err(e) if e.maybe_sent => {
            if git {
                note_git_send(&record, None);
            }
            dropped(key, ask, e.message)
        }
        Err(e) => failed(key, ask, e.message),
    }
}

/// Take ask `ask` under `key` for a try: its record, unless it was
/// replaced, landed, was given up, or is being tried.
fn start(key: &str, ask: u64) -> Option<Record> {
    PENDING.with(|p| {
        let mut p = p.borrow_mut();
        let r = p.get_mut(key).filter(|r| r.ask == ask && !r.trying && r.failed < MAX_TRIES)?;
        r.trying = true;
        Some(r.record.clone())
    })
}

fn current(key: &str, ask: u64) -> bool {
    PENDING.with(|p| p.borrow().get(key).is_some_and(|r| r.ask == ask))
}

fn with(key: &str, ask: u64, f: impl FnOnce(&mut Pending)) {
    PENDING.with(|p| {
        if let Some(r) = p.borrow_mut().get_mut(key).filter(|r| r.ask == ask) {
            f(r);
        }
    });
}

fn dropped(key: &str, ask: u64, error: String) -> Tried {
    if current(key, ask) {
        PENDING.with(|p| p.borrow_mut().remove(key));
    }
    Tried::Dropped(error)
}

/// A try failed before any provider could hold the transaction: keep the
/// record, and try again after the wait, unless `MAX_TRIES` have failed.
fn failed(key: &str, ask: u64, error: String) -> Tried {
    if !current(key, ask) {
        return Tried::Dropped(error);
    }
    let mut tries = 0;
    with(key, ask, |p| {
        p.failed += 1;
        p.last_error = error.clone();
        p.waiting = false;
        p.trying = false;
        tries = p.failed;
    });
    if tries >= MAX_TRIES {
        return Tried::Kept { error: format!("{error}; {tries} tries failed, and it is tried no more"), retry_in: None };
    }
    let secs = (RETRY_BASE_SECS << (tries - 1).min(16)).min(RETRY_MAX_SECS);
    arm(key, ask, secs);
    Tried::Kept { error, retry_in: Some(secs) }
}

/// Does a record wait for the send lock? `evm::SendLock` turns any other
/// send away while one does.
pub fn waiting() -> bool {
    PENDING.with(|p| p.borrow().values().any(|r| r.waiting))
}

/// The send lock was released: the first record that waits for it is
/// tried now. Its send's own release tries the next.
pub fn lock_released() {
    let next = PENDING.with(|p| p.borrow().iter().find(|(_, r)| r.waiting).map(|(k, r)| (k.clone(), r.ask)));
    if let Some((key, ask)) = next {
        arm(&key, ask, 0);
    }
}

/// What is kept, for `registry_pending_records`.
pub fn pending() -> Vec<PendingRecord> {
    PENDING.with(|p| {
        p.borrow()
            .iter()
            .map(|(key, r)| PendingRecord {
                key: key.clone(),
                commit: hex::encode(r.record.commit),
                module_sha256: hex::encode(r.record.bundle),
                failed_tries: r.failed,
                last_error: r.last_error.clone(),
                waiting_for_lock: r.waiting,
                given_up: r.failed >= MAX_TRIES,
            })
            .collect()
    })
}

#[cfg(not(any(test, feature = "testing")))]
fn arm(key: &str, ask: u64, secs: u64) {
    let key = key.to_string();
    ic_cdk_timers::set_timer(std::time::Duration::from_secs(secs), async move {
        attempt(&key, ask, &publish, &crate::peer::canister_info).await;
    });
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    /// The tries armed, as (key, ask, seconds): a timer cannot fire
    /// outside a canister, so tests run the tries themselves.
    static ARMED: RefCell<Vec<(String, u64, u64)>> = const { RefCell::new(Vec::new()) };
}

#[cfg(any(test, feature = "testing"))]
fn arm(key: &str, ask: u64, secs: u64) {
    ARMED.with(|a| a.borrow_mut().push((key.to_string(), ask, secs)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evm::{Turn, SIGNER};
    use crate::provenance::{canister_record, git_record, CANISTER_KEY};
    use futures::executor::block_on;

    const COMMIT: &str = "a23ee3157b7837eaa205cdc9f7f5dbadd243b1ce";
    const HASH: &str = "30e76748ddb1487e41ca2718c30aa469c2ffa35f21f4c1936e67509771066d6a";

    fn configured() {
        crate::evm::set_config("aaaaa-aa".into(), "key".into(), 11155111, Vec::new()).unwrap();
        crate::evm::set_registry("0x00000000000000000000000000000000000000aa".into()).unwrap();
    }

    fn armed() -> Vec<(String, u64, u64)> {
        ARMED.with(|a| std::mem::take(&mut *a.borrow_mut()))
    }

    fn tx() -> TxOutcome {
        TxOutcome { tx_hash: "0x01".into(), nonce: 7, from: "0x02".into(), contract_address: None }
    }

    fn refused(message: &str) -> SendError {
        SendError::before(message.into())
    }

    /// The canister's record needs no module read.
    async fn no_info(_: Principal) -> Result<CanisterInfo, String> {
        panic!("only the git canister's record reads a module")
    }

    fn ask_of() -> u64 {
        ASKS.with(|a| a.get())
    }

    /// A try that fails before any provider holds the transaction keeps
    /// the record and tries it again, the waits doubling, until one lands;
    /// the answer to the governor says so, and the list shows it.
    #[test]
    fn a_failed_publish_is_kept_and_tried_again() {
        configured();
        let fail = async |_: Record| -> Result<TxOutcome, SendError> { Err(refused("eth_feeHistory: no consensus")) };
        let e = block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &fail, &no_info)).unwrap_err();
        assert!(e.contains("eth_feeHistory: no consensus; tried again in 60 s until it lands (registry_pending_records)"), "{e}");
        let ask = ask_of();
        assert_eq!(armed(), vec![(CANISTER_KEY.to_string(), ask, 60)]);
        let listed = pending();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0],
            PendingRecord {
                key: CANISTER_KEY.into(),
                commit: COMMIT.into(),
                module_sha256: HASH.into(),
                failed_tries: 1,
                last_error: "eth_feeHistory: no consensus".into(),
                waiting_for_lock: false,
                given_up: false,
            }
        );

        assert_eq!(
            block_on(attempt(CANISTER_KEY, ask, &fail, &no_info)),
            Tried::Kept { error: "eth_feeHistory: no consensus".into(), retry_in: Some(120) }
        );
        assert_eq!(armed(), vec![(CANISTER_KEY.to_string(), ask, 120)]);

        let sent = std::cell::RefCell::new(Vec::new());
        let land = async |r: Record| -> Result<TxOutcome, SendError> {
            sent.borrow_mut().push(r);
            Ok(tx())
        };
        assert_eq!(block_on(attempt(CANISTER_KEY, ask, &land, &no_info)), Tried::Published(tx()));
        assert_eq!(sent.borrow().clone(), vec![canister_record(COMMIT, HASH).unwrap()]);
        assert_eq!(pending(), vec![], "landed, so no longer kept");
        assert!(armed().is_empty());
        assert!(matches!(block_on(attempt(CANISTER_KEY, ask, &land, &no_info)), Tried::Dropped(_)), "a late timer finds nothing");
        assert_eq!(sent.borrow().len(), 1);
    }

    /// The tries stop after `MAX_TRIES`, about a day: the waits double to
    /// an hour. What gave up stays listed, and holds no turn.
    #[test]
    fn the_tries_stop_after_a_day() {
        configured();
        let fail = async |_: Record| -> Result<TxOutcome, SendError> { Err(refused("down")) };
        block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &fail, &no_info)).unwrap_err();
        let ask = ask_of();
        let mut waits = vec![armed()[0].2];
        for _ in 1..MAX_TRIES {
            block_on(attempt(CANISTER_KEY, ask, &fail, &no_info));
            if let Some((_, _, secs)) = armed().pop() {
                waits.push(secs);
            }
        }
        assert_eq!(waits.len() as u32, MAX_TRIES - 1, "no wait after the last");
        assert_eq!(&waits[..7], &[60, 120, 240, 480, 960, 1920, 3600]);
        assert!(waits[7..].iter().all(|&s| s == RETRY_MAX_SECS));
        let total: u64 = waits.iter().sum();
        assert!((86_400..90_000).contains(&total), "{total} s");
        let listed = pending();
        assert!(listed[0].given_up && listed[0].failed_tries == MAX_TRIES, "{listed:?}");
        assert!(listed[0].last_error.contains("down"));
        assert!(matches!(block_on(attempt(CANISTER_KEY, ask, &fail, &no_info)), Tried::Dropped(_)));
        assert!(!waiting());
    }

    /// A try that finds a send in flight waits for it, and the record goes
    /// next: no other send takes the lock while it waits, the lock's
    /// release tries it, and its own send takes the reserved turn.
    #[test]
    fn a_record_waits_for_the_send_in_flight_and_goes_first() {
        configured();
        let tenant = SIGNER.lock(Turn::Next).expect("a tenant's send");
        let land = async |_: Record| -> Result<TxOutcome, SendError> {
            let _own = SIGNER.lock(Turn::Reserved).map_err(SendError::before)?;
            Ok(tx())
        };
        let e = block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &land, &no_info)).unwrap_err();
        assert!(e.contains("another EVM transaction is in flight; this record goes out when it ends"), "{e}");
        let ask = ask_of();
        assert!(waiting() && pending()[0].waiting_for_lock);
        assert_eq!(pending()[0].failed_tries, 0, "a wait is not a failed try");
        assert!(armed().is_empty(), "the release tries it, no timer");

        drop(tenant);
        assert_eq!(armed(), vec![(CANISTER_KEY.to_string(), ask, 0)], "tried as soon as the lock is free");
        let e = SIGNER.lock(Turn::Next).err().expect("another tenant's send must wait");
        assert!(e.contains("ic-git's own registry record goes out first"), "{e}");

        assert_eq!(block_on(attempt(CANISTER_KEY, ask, &land, &no_info)), Tried::Published(tx()));
        assert!(!waiting() && pending().is_empty());
        assert!(armed().is_empty(), "nothing else waited");
        drop(SIGNER.lock(Turn::Next).expect("tenants' sends go on"));
    }

    /// Two records waiting go one after the other: the first one's send
    /// releases the lock to the second.
    #[test]
    fn two_waiting_records_go_one_after_the_other() {
        configured();
        let git = Principal::from_slice(&[6; 8]);
        crate::peer::GIT.set(git);
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(hex::decode(HASH).unwrap()) })
        };
        let land = async |_: Record| -> Result<TxOutcome, SendError> {
            let _own = SIGNER.lock(Turn::Reserved).map_err(SendError::before)?;
            Ok(tx())
        };
        let tenant = SIGNER.lock(Turn::Next).unwrap();
        block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &land, &runs)).unwrap_err();
        block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &land, &runs)).unwrap_err();
        assert!(pending().iter().all(|p| p.waiting_for_lock));
        drop(tenant);
        let first = armed();
        assert_eq!(first.len(), 1);
        let (key, ask, _) = first[0].clone();
        assert_eq!(block_on(attempt(&key, ask, &land, &runs)), Tried::Published(tx()));
        let second = armed();
        assert_eq!(second.len(), 1, "the first one's release tries the second");
        assert_ne!(second[0].0, key);
        assert!(waiting(), "and tenants still wait for it");
        let (key, ask, _) = second[0].clone();
        assert_eq!(block_on(attempt(&key, ask, &land, &runs)), Tried::Published(tx()));
        assert!(pending().is_empty() && !waiting());
    }

    /// An outcome that is unknown is not tried again: a provider may hold
    /// the transaction, and a second would pay for a second. Nor is
    /// anything kept that no try would change.
    #[test]
    fn nothing_is_kept_that_a_try_could_not_change_or_would_pay_twice_for() {
        let land = async |_: Record| -> Result<TxOutcome, SendError> { Ok(tx()) };
        let e = block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &land, &no_info)).unwrap_err();
        assert!(e.contains("evm_set_config") || e.contains("EVM config"), "{e}");
        assert!(pending().is_empty() && armed().is_empty());

        configured();
        let unknown = async |_: Record| -> Result<TxOutcome, SendError> {
            Err(SendError { message: "outcome unknown: tx 0x03 may be live".into(), maybe_sent: true, spent: 0, tx: None })
        };
        let e = block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &unknown, &no_info)).unwrap_err();
        assert!(e.contains("outcome unknown") && !e.contains("tried again"), "{e}");
        assert!(pending().is_empty() && armed().is_empty());
    }

    /// The git canister's record names the module the IC holds for it at
    /// every try: once its next upgrade has replaced that module, the
    /// record is dropped, never published. A failed read of it is a failed
    /// try like any other.
    #[test]
    fn the_git_record_is_dropped_once_the_git_canister_runs_another_module() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let module: RefCell<Result<Option<Vec<u8>>, String>> = RefCell::new(Ok(Some(hex::decode(HASH).unwrap())));
        let info = async |_: Principal| -> Result<CanisterInfo, String> {
            module.borrow().clone().map(|module_hash| CanisterInfo { controllers: vec![], module_hash })
        };
        let sent = Cell::new(0);
        let fail = async |_: Record| -> Result<TxOutcome, SendError> {
            sent.set(sent.get() + 1);
            Err(refused("eth_getTransactionCount: no consensus"))
        };
        let e = block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &fail, &info)).unwrap_err();
        assert!(e.contains("tried again in 60 s"), "{e}");
        let ask = ask_of();

        *module.borrow_mut() = Err("canister_info: a transient error".into());
        assert!(matches!(block_on(attempt(GIT_CANISTER_KEY, ask, &fail, &info)), Tried::Kept { retry_in: Some(120), .. }));
        assert_eq!(sent.get(), 1, "nothing sent without the module read");

        *module.borrow_mut() = Ok(Some(vec![0xcd; 32]));
        let Tried::Dropped(e) = block_on(attempt(GIT_CANISTER_KEY, ask, &fail, &info)) else {
            panic!("a record of a module the git canister no longer runs is not kept");
        };
        assert!(e.contains("runs module cdcd"), "{e}");
        assert_eq!(sent.get(), 1);
        assert!(pending().is_empty());
    }

    /// A git canister that asks for its record again and again pays for
    /// each from the float and takes the send lock's reserved turn each
    /// time (audit 2026-12-05: publish_git_record unbounded). It names the
    /// module it runs, which only its governor's install changes, so its
    /// record is held to `GIT_SENDS_PER_MODULE` sends per module: the
    /// record and two corrections of the commit. The same record asked
    /// again is answered with the transaction that recorded it, and sends
    /// nothing; the next module starts again.
    #[test]
    fn the_git_record_goes_out_a_bounded_number_of_times_per_module() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let module = RefCell::new(hex::decode(HASH).unwrap());
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(module.borrow().clone()) })
        };
        let sent = RefCell::new(Vec::new());
        let land = async |r: Record| -> Result<TxOutcome, SendError> {
            sent.borrow_mut().push(hex::encode(r.commit));
            Ok(TxOutcome { tx_hash: format!("0x{}", sent.borrow().len()), nonce: 7, from: "0x02".into(), contract_address: None })
        };
        let ask = |commit: &str| {
            let hash = hex::encode(&*module.borrow());
            block_on(ask_with(git_record(commit, &hash).unwrap(), &land, &runs))
        };
        assert_eq!(ask(COMMIT).unwrap().tx_hash, "0x1");
        assert_eq!(ask(COMMIT).unwrap().tx_hash, "0x1", "answered with the transaction that recorded it");
        assert_eq!(sent.borrow().len(), 1, "and nothing sent");

        let other = "b".repeat(40);
        assert_eq!(ask(&other).unwrap().tx_hash, "0x2", "a correction of the commit");
        assert_eq!(ask(COMMIT).unwrap().tx_hash, "0x3", "and another");
        let e = ask(&other).unwrap_err();
        assert!(e.contains("3 times") && e.contains(HASH), "{e}");
        assert_eq!(sent.borrow().len(), GIT_SENDS_PER_MODULE as usize);
        assert!(pending().is_empty() && !waiting(), "a refused ask is not kept, and holds no turn");
        assert_eq!(ask(COMMIT).unwrap().tx_hash, "0x3", "what the registry names is still answered");

        *module.borrow_mut() = vec![0xab; 32];
        assert_eq!(ask(&other).unwrap().tx_hash, "0x4", "the next install records again");
        assert_eq!(sent.borrow().len(), 4);
    }

    /// A send of unknown outcome counts toward the bound: a provider may
    /// hold it, and the float pays for it if it lands. Nor is it answered
    /// as the record: it may never land.
    #[test]
    fn a_git_record_of_unknown_outcome_counts_toward_the_bound() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(hex::decode(HASH).unwrap()) })
        };
        let sent = Cell::new(0);
        let unknown = async |_: Record| -> Result<TxOutcome, SendError> {
            sent.set(sent.get() + 1);
            Err(SendError { message: "outcome unknown: tx 0x03 may be live".into(), maybe_sent: true, spent: 0, tx: None })
        };
        for _ in 0..GIT_SENDS_PER_MODULE {
            let e = block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &unknown, &runs)).unwrap_err();
            assert!(e.contains("outcome unknown"), "{e}");
        }
        let e = block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &unknown, &runs)).unwrap_err();
        assert!(e.contains("3 times"), "{e}");
        assert_eq!(sent.get(), GIT_SENDS_PER_MODULE);
    }

    /// The bound is the git canister's: this canister's own record is
    /// asked only by its controller, its governor.
    #[test]
    fn the_canisters_own_record_is_not_held_to_the_git_records_bound() {
        configured();
        let sent = Cell::new(0);
        let land = async |_: Record| -> Result<TxOutcome, SendError> {
            sent.set(sent.get() + 1);
            Ok(tx())
        };
        for _ in 0..4 {
            block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &land, &no_info)).unwrap();
        }
        assert_eq!(sent.get(), 4);
    }

    /// An ask replaces what was kept under its key, and a try of the
    /// earlier ask, from a timer armed before, leaves it be.
    #[test]
    fn a_newer_ask_replaces_the_record_kept() {
        configured();
        let fail = async |_: Record| -> Result<TxOutcome, SendError> { Err(refused("down")) };
        block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &fail, &no_info)).unwrap_err();
        let earlier = ask_of();
        let newer_hash = "ab".repeat(32);
        block_on(ask_with(canister_record(COMMIT, &newer_hash).unwrap(), &fail, &no_info)).unwrap_err();
        let listed = pending();
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].module_sha256.as_str(), listed[0].failed_tries), (newer_hash.as_str(), 1));
        let land = async |_: Record| -> Result<TxOutcome, SendError> { Ok(tx()) };
        assert!(matches!(block_on(attempt(CANISTER_KEY, earlier, &land, &no_info)), Tried::Dropped(_)));
        assert_eq!(pending()[0].module_sha256, newer_hash, "the newer record is kept");
    }
}
