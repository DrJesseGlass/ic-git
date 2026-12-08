//! The ingress filter (`canister_inspect_message`), which decides which
//! signed messages a canister takes in at all, as ic-git runs it: the
//! kit's (ic_dev_kit_rs::ingress), with ic-git's bounds and its names for
//! the rules its sides list.
//!
//! A canister pays for every ingress message it accepts, by its bytes,
//! whether or not the call then does anything: a call its guard refuses,
//! or one whose argument does not decode, costs it the same as one that
//! runs. Without a filter anyone can send any method a 2 MiB argument, as
//! often as the subnet lets them, and the canister pays for each. The
//! filter runs before that charge, on one replica, and costs the canister
//! nothing; what it refuses is never charged.
//!
//! It refuses only what the call would refuse anyway, or could do nothing
//! with: a method only another canister calls, an operator's method from
//! anyone else, the anonymous principal where a call needs a caller, and
//! an argument larger than any real one. One bound is the filter's own:
//! the size of a tenant's argument (`MAX_ARG`), which no call here comes
//! near.
//!
//! A tenant's call is taken only from a caller it could be for: each side
//! asks its own state (its `signed_in`, and the authority's `member`, the
//! kit's `Filter` answers) whether the caller has a part in
//! the repo the call names, an account that covers the repo it would
//! create, a deposit to finish. A stranger is left the calls that are
//! anyone's, and those are small: a first deposit (a number), a query
//! sent as an update (`MAX_READ_ARG`), a consent message
//! (`MAX_CONSENT_ARG`).
//!
//! It is not an access check. A call from another canister never passes
//! through it, and a replica that skips it is not caught: every guard and
//! every check a method makes stays where it is. What is left after it is
//! the price of a message that is taken, which no filter removes: its
//! fixed part, and its bytes up to those bounds.
//!
//! Each side lists its methods' rules (its `ingress.rs`); a method with no
//! rule is refused, and each canister's tests hold its list to its `.did`.
//! Each canister runs the filter as the kit's `Filter`, with its own
//! operators and, for a push, its own reading (`Inspect`).

pub use ic_dev_kit_rs::ingress::*;

/// The most an argument may weigh from a caller who is not an operator,
/// in bytes. The largest a tenant sends is a list of eight domain names
/// or an SSH public key, a few kilobytes.
pub const MAX_ARG: usize = 16 << 10;

/// The most a query's argument may weigh when it is sent as an update:
/// a repo's name, a principal, a commit, a small request.
pub const MAX_READ_ARG: usize = 1 << 10;

/// The same for the consent message, which anyone may ask for and whose
/// argument carries another call's inside it: the largest one described
/// is a list of eight domain names, under three kilobytes.
pub const MAX_CONSENT_ARG: usize = 8 << 10;

/// The same for a deposit from a ledger, whose argument is one number
/// and which a caller with no account yet must be able to send.
pub const MAX_DEPOSIT_ARG: usize = 64;

/// A tenant's call, which the side then answers for by the method (its
/// `signed_in`).
pub const TENANT: Rule = Rule::SignedIn(MAX_ARG);

/// A tenant's call on the repo its first argument names, taken from its
/// owner, a member, or the one it is offered to (the authority's
/// `member`).
pub const MEMBER: Rule = Rule::Member(MAX_ARG);

/// A query, which anyone may send as an update for a certified answer.
pub const READ: Rule = Rule::Query(MAX_READ_ARG);

/// What a wallet asks before it signs (ICRC-21), from anyone.
pub const CONSENT: Rule = Rule::Open(MAX_CONSENT_ARG);

/// `http_request_update`, from anyone and of any size as far as the list
/// goes: the canister reads the request itself, and takes it only with a
/// push token, for a push its payer covers (`http_request_less_body`).
pub const PUSH: Rule = Rule::Inspect;
