//! Track A: EVM contract deployment (see ../../../ROADMAP.md, phases E0/E1).
//!
//! The canister derives its own Ethereum EOA from a threshold-ECDSA public
//! key, builds and signs EIP-1559 transactions (value transfers for E0, CREATE
//! deployments for E1), and broadcasts them through the EVM RPC canister's
//! `eth_sendRawTransaction`. Nothing here trusts an off-chain signer: the
//! private key exists only as shares across the subnet, so a transaction from
//! this EOA *is* an attestation that this canister produced it.
//!
//! Deliberately hand-rolled rather than pulling in ic-alloy: that fork pins
//! ic-cdk 0.17 against our 0.20 and last released Nov 2024. The slice we need
//! -- a minimal RLP encoder, keccak256, pubkey->EOA, and trial recovery for
//! the v bit -- is small, and mirroring the EVM RPC candid by hand matches how
//! deploy.rs already mirrors the management canister.
//!
//! Every deploy attempt appends an [`EvmDeployRecord`] binding
//! (repo, commit, chain id, contract address, tx hash, bytecode hash) in
//! stable memory: the provenance substrate any future source-verification
//! story (metadata-hash checks, on-chain solc) sits on. A record attests
//! broadcast acceptance; mined-and-succeeded is confirmed separately via
//! its tx_hash (evm_receipt).

use crate::kv;
use crate::rpc_common::{
    all_but_one, HttpHeader, HttpOutcallError, JsonRpcError, RejectionCode, RpcConfig, SIGN_CYCLES,
};
use candid::{CandidType, Principal};
use ic_custody::gas::{GasPayer, SignedTx};
use ic_dev_kit_rs::intercanister;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

/// Who pays a tenant's transaction its gas: the gas balances
/// (`ic_custody::gas::GasPayer`). Every hold the signer takes, names,
/// releases or settles goes through this seam; the float (the EOA's own
/// balance, and what a transaction costs) is the signer's.
const GAS: &dyn GasPayer = &crate::gas::Payer;

// --- keccak / hex helpers ----------------------------------------------------

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    let mut h = sha3::Keccak256::new();
    h.update(data);
    h.finalize().into()
}

/// EIP-55 checksummed hex form of a 20-byte address.
pub fn checksum_address(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let digest = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = (digest[i / 2] >> (4 * (1 - i % 2))) & 0xf;
        if c.is_ascii_alphabetic() && nibble >= 8 {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_address(s: &str) -> Result<[u8; 20], String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(s).map_err(|e| format!("bad address hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "address must be 20 bytes".into())
}

// --- RLP encoding ------------------------------------------------------------
// The whole of what an EIP-1559 transaction needs: byte strings, unsigned
// integers (minimal big-endian, zero = empty string), and lists.

mod rlp {
    /// Append the RLP encoding of a byte string to `out`.
    pub fn bytes(out: &mut Vec<u8>, b: &[u8]) {
        if b.len() == 1 && b[0] < 0x80 {
            out.push(b[0]);
        } else {
            length_prefix(out, b.len(), 0x80);
            out.extend_from_slice(b);
        }
    }

    /// Append the RLP encoding of an unsigned integer (minimal big-endian).
    pub fn uint(out: &mut Vec<u8>, v: u128) {
        let be = v.to_be_bytes();
        let start = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        bytes(out, &be[start..]);
    }

    /// Wrap an already-encoded payload as an RLP list.
    pub fn list(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 9);
        length_prefix(&mut out, payload.len(), 0xc0);
        out.extend_from_slice(payload);
        out
    }

    fn length_prefix(out: &mut Vec<u8>, len: usize, base: u8) {
        if len <= 55 {
            out.push(base + len as u8);
        } else {
            let be = (len as u64).to_be_bytes();
            let start = be.iter().position(|&b| b != 0).unwrap_or(7);
            out.push(base + 55 + (8 - start) as u8);
            out.extend_from_slice(&be[start..]);
        }
    }
}

// --- EIP-1559 transaction ----------------------------------------------------

/// An unsigned EIP-1559 (type 2) transaction. `to = None` is a CREATE.
pub struct Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
}

impl Tx {
    /// RLP of the nine unsigned fields (access list always empty).
    fn payload(&self) -> Vec<u8> {
        let mut p = Vec::new();
        rlp::uint(&mut p, self.chain_id as u128);
        rlp::uint(&mut p, self.nonce as u128);
        rlp::uint(&mut p, self.max_priority_fee_per_gas);
        rlp::uint(&mut p, self.max_fee_per_gas);
        rlp::uint(&mut p, self.gas_limit as u128);
        match &self.to {
            Some(addr) => rlp::bytes(&mut p, addr),
            None => rlp::bytes(&mut p, &[]),
        }
        rlp::uint(&mut p, self.value);
        rlp::bytes(&mut p, &self.data);
        p.extend_from_slice(&rlp::list(&[])); // empty access list
        p
    }

    /// keccak256(0x02 || rlp(unsigned fields)) -- what threshold ECDSA signs.
    pub fn signature_hash(&self) -> [u8; 32] {
        let mut pre = vec![0x02];
        pre.extend_from_slice(&rlp::list(&self.payload()));
        keccak256(&pre)
    }

    /// The signed raw transaction: 0x02 || rlp(fields || y_parity, r, s).
    pub fn raw_signed(&self, y_parity: u8, r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
        let strip = |b: &[u8; 32]| {
            let start = b.iter().position(|&x| x != 0).unwrap_or(32);
            b[start..].to_vec()
        };
        let mut p = self.payload();
        rlp::uint(&mut p, y_parity as u128);
        rlp::bytes(&mut p, &strip(r));
        rlp::bytes(&mut p, &strip(s));
        let mut raw = vec![0x02];
        raw.extend_from_slice(&rlp::list(&p));
        raw
    }
}

/// The address a CREATE from `sender` at `nonce` deploys to:
/// keccak256(rlp([sender, nonce]))[12..]. Deterministic, so we can report the
/// contract address without waiting for the receipt.
pub fn create_address(sender: &[u8; 20], nonce: u64) -> [u8; 20] {
    let mut p = Vec::new();
    rlp::bytes(&mut p, sender);
    rlp::uint(&mut p, nonce as u128);
    keccak256(&rlp::list(&p))[12..].try_into().unwrap()
}

// --- threshold ECDSA (management canister, hand-mirrored like deploy.rs) -----

#[derive(CandidType, Deserialize, Clone)]
enum EcdsaCurve {
    #[serde(rename = "secp256k1")]
    Secp256k1,
}

#[derive(CandidType, Deserialize, Clone)]
struct EcdsaKeyId {
    curve: EcdsaCurve,
    name: String,
}

#[derive(CandidType)]
struct EcdsaPublicKeyArgs {
    canister_id: Option<Principal>,
    derivation_path: Vec<Vec<u8>>,
    key_id: EcdsaKeyId,
}

#[derive(CandidType, Deserialize)]
struct EcdsaPublicKeyReply {
    public_key: Vec<u8>,
    #[allow(dead_code)]
    chain_code: Vec<u8>,
}

#[derive(CandidType)]
struct SignWithEcdsaArgs {
    message_hash: Vec<u8>,
    derivation_path: Vec<Vec<u8>>,
    key_id: EcdsaKeyId,
}

#[derive(CandidType, Deserialize)]
struct SignWithEcdsaReply {
    signature: Vec<u8>,
}

fn key_id(cfg: &EvmConfig) -> EcdsaKeyId {
    EcdsaKeyId {
        curve: EcdsaCurve::Secp256k1,
        name: cfg.key_name.clone(),
    }
}

/// The canister's secp256k1 public key (SEC1 compressed, 33 bytes), cached in
/// META after the first management-canister round trip: the key is stable for
/// the canister's lifetime, and deriving the EOA must not cost a call each time.
const PUBKEY_CACHE_KEY: &str = "evm:pubkey";

/// The EOA's address, if its key is cached for `cfg`'s key name: no call.
/// Every send has asked for the key, so a receipt of ic-git's finds it.
fn cached_eoa(cfg: &EvmConfig) -> Option<String> {
    let (name, pk) = kv::get_json::<(String, Vec<u8>)>(PUBKEY_CACHE_KEY)?;
    if name != cfg.key_name {
        return None;
    }
    eoa_of_pubkey(&pk).ok().map(|a| checksum_address(&a))
}

async fn public_key(cfg: &EvmConfig) -> Result<Vec<u8>, String> {
    const CACHE_KEY: &str = PUBKEY_CACHE_KEY;
    // The cache is per key name: switching key_name (test key -> production
    // key) must not serve the stale key.
    if let Some((name, pk)) = kv::get_json::<(String, Vec<u8>)>(CACHE_KEY) {
        if name == cfg.key_name {
            return Ok(pk);
        }
    }
    let reply: EcdsaPublicKeyReply = intercanister::call(
        Principal::management_canister(),
        "ecdsa_public_key",
        (EcdsaPublicKeyArgs {
            canister_id: None,
            derivation_path: vec![],
            key_id: key_id(cfg),
        },),
    )
    .await?;
    kv::set_json(CACHE_KEY, &(cfg.key_name.clone(), reply.public_key.clone()));
    Ok(reply.public_key)
}

/// Sign a 32-byte hash. Returns the fixed 64-byte r||s signature.
async fn sign_hash(cfg: &EvmConfig, hash: [u8; 32], meter: &Meter) -> Result<[u8; 64], String> {
    meter.add(SIGN_CYCLES);
    let reply: SignWithEcdsaReply = intercanister::call_with_payment(
        Principal::management_canister(),
        "sign_with_ecdsa",
        (SignWithEcdsaArgs {
            message_hash: hash.to_vec(),
            derivation_path: vec![],
            key_id: key_id(cfg),
        },),
        SIGN_CYCLES,
    )
    .await?;
    reply
        .signature
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 64-byte signature, got {}", v.len()))
}

/// EOA of a SEC1 (compressed or uncompressed) secp256k1 public key:
/// keccak256(uncompressed[1..65])[12..].
pub fn eoa_of_pubkey(sec1: &[u8]) -> Result<[u8; 20], String> {
    let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
        .map_err(|e| format!("bad public key: {e}"))?;
    let point = vk.to_encoded_point(false);
    Ok(keccak256(&point.as_bytes()[1..])[12..].try_into().unwrap())
}

/// Find the y-parity bit by trial recovery: the parity under which the
/// signature recovers to our own public key. Also normalizes s to the low
/// half-order form Ethereum requires (EIP-2).
fn recover_parity(
    sec1_pubkey: &[u8],
    sighash: &[u8; 32],
    sig64: &[u8; 64],
) -> Result<(u8, [u8; 32], [u8; 32]), String> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    let ours =
        VerifyingKey::from_sec1_bytes(sec1_pubkey).map_err(|e| format!("bad public key: {e}"))?;
    let mut sig = Signature::from_slice(sig64).map_err(|e| format!("bad signature: {e}"))?;
    if let Some(low) = sig.normalize_s() {
        sig = low;
    }
    for v in 0u8..2 {
        let rid = RecoveryId::try_from(v).unwrap();
        if let Ok(recovered) = VerifyingKey::recover_from_prehash(sighash, &sig, rid) {
            if recovered == ours {
                let r: [u8; 32] = sig.r().to_bytes().into();
                let s: [u8; 32] = sig.s().to_bytes().into();
                return Ok((v, r, s));
            }
        }
    }
    Err("signature does not recover to the canister's public key".into())
}

// --- EVM RPC canister (hand-mirrored candid subset) --------------------------
// Only the four methods and the types they reach. Argument variants may be
// subtypes of the canister's fuller types; reply variants must cover every arm
// the canister can actually return, so the error tree is mirrored completely.

#[derive(CandidType, Deserialize, Debug, Clone)]
struct RpcApi {
    url: String,
    headers: Option<Vec<HttpHeader>>,
}

#[derive(CandidType, Deserialize, Debug, Clone)]
enum EthSepoliaService {
    Alchemy,
    Ankr,
    BlockPi,
    PublicNode,
    Sepolia,
}

#[derive(CandidType, Deserialize, Debug, Clone)]
enum EthMainnetService {
    Alchemy,
    Ankr,
    BlockPi,
    Cloudflare,
    PublicNode,
    Llama,
}

#[derive(CandidType, Deserialize, Debug, Clone)]
enum L2MainnetService {
    Alchemy,
    Ankr,
    BlockPi,
    PublicNode,
    Llama,
}

#[derive(CandidType, Deserialize, Debug, Clone)]
enum RpcServices {
    Custom {
        #[serde(rename = "chainId")]
        chain_id: u64,
        services: Vec<RpcApi>,
    },
    EthSepolia(Option<Vec<EthSepoliaService>>),
    EthMainnet(Option<Vec<EthMainnetService>>),
    ArbitrumOne(Option<Vec<L2MainnetService>>),
    BaseMainnet(Option<Vec<L2MainnetService>>),
    OptimismMainnet(Option<Vec<L2MainnetService>>),
}

/// One provider, as it appears in `Inconsistent` replies.
#[derive(CandidType, Deserialize, Debug, Clone)]
enum RpcService {
    Custom(RpcApi),
    EthSepolia(EthSepoliaService),
    EthMainnet(EthMainnetService),
    ArbitrumOne(L2MainnetService),
    BaseMainnet(L2MainnetService),
    OptimismMainnet(L2MainnetService),
    Chain(u64),
    Provider(u64),
}

#[derive(CandidType, Deserialize, Debug, Clone)]
enum ProviderError {
    TooFewCycles {
        expected: u128,
        received: u128,
    },
    MissingRequiredProvider,
    ProviderNotFound,
    NoPermission,
    InvalidRpcConfig(String),
}

#[derive(CandidType, Deserialize, Debug, Clone)]
enum ValidationError {
    Custom(String),
    InvalidHex(String),
}

/// Mirrors the RPC canister's Candid interface: Candid matches variants by
/// name, so these names are wire format and cannot lose their suffix.
#[allow(clippy::enum_variant_names)]
#[derive(CandidType, Deserialize, Debug, Clone)]
enum RpcError {
    JsonRpcError(JsonRpcError),
    ProviderError(ProviderError),
    ValidationError(ValidationError),
    HttpOutcallError(HttpOutcallError),
}

impl RpcError {
    fn render(&self) -> String {
        format!("{self:?}")
    }

    /// For a failed eth_sendRawTransaction: whether a provider may still have
    /// taken the transaction. A JSON-RPC error is the provider refusing it,
    /// and provider or validation errors stop the request before it is sent;
    /// a 429 is a refusal too. Any other outcall failure (lost consensus on
    /// the replies, a 5xx, an unparseable body) leaves it unknown.
    fn may_have_sent(&self) -> bool {
        match self {
            Self::HttpOutcallError(HttpOutcallError::InvalidHttpJsonRpcResponse {
                status, ..
            }) => *status != 429,
            Self::HttpOutcallError(_) => true,
            Self::JsonRpcError(_) | Self::ProviderError(_) | Self::ValidationError(_) => false,
        }
    }
}

#[derive(CandidType, Deserialize, Debug, Clone)]
enum BlockTag {
    Earliest,
    Safe,
    Finalized,
    Latest,
    Number(u128),
    Pending,
}

/// `eth_call`'s argument: the RPC canister's `CallArgs`, with only the
/// fields a read needs (the rest are optional and go as null).
#[derive(CandidType, Deserialize, Debug, Clone)]
struct CallArgs {
    transaction: CallRequest,
    block: Option<BlockTag>,
}

#[derive(CandidType, Deserialize, Debug, Clone)]
struct CallRequest {
    to: Option<String>,
    input: Option<String>,
}

#[derive(CandidType, Deserialize, Debug, Clone)]
struct GetTransactionCountArgs {
    address: String,
    block: BlockTag,
}

#[derive(CandidType, Deserialize, Debug, Clone)]
struct FeeHistoryArgs {
    #[serde(rename = "blockCount")]
    block_count: u128,
    #[serde(rename = "newestBlock")]
    newest_block: BlockTag,
    #[serde(rename = "rewardPercentiles")]
    reward_percentiles: Option<Vec<u8>>,
}

#[derive(CandidType, Deserialize, Debug)]
struct FeeHistory {
    reward: Vec<Vec<u128>>,
    #[serde(rename = "gasUsedRatio")]
    gas_used_ratio: Vec<f64>,
    #[serde(rename = "oldestBlock")]
    oldest_block: u128,
    #[serde(rename = "baseFeePerGas")]
    base_fee_per_gas: Vec<u128>,
}

#[derive(CandidType, Deserialize, Debug, Clone)]
struct LogEntry {
    #[serde(rename = "transactionHash")]
    transaction_hash: Option<String>,
    #[serde(rename = "blockNumber")]
    block_number: Option<u128>,
    data: String,
    #[serde(rename = "blockHash")]
    block_hash: Option<String>,
    #[serde(rename = "transactionIndex")]
    transaction_index: Option<u128>,
    topics: Vec<String>,
    address: String,
    #[serde(rename = "logIndex")]
    log_index: Option<u128>,
    removed: bool,
}

#[derive(CandidType, Deserialize, Debug)]
struct TransactionReceipt {
    to: Option<String>,
    status: Option<u128>,
    root: Option<String>,
    #[serde(rename = "transactionHash")]
    transaction_hash: String,
    #[serde(rename = "blockNumber")]
    block_number: u128,
    from: String,
    #[allow(dead_code)]
    logs: Vec<LogEntry>,
    #[serde(rename = "blockHash")]
    block_hash: String,
    #[serde(rename = "type")]
    tx_type: String,
    #[serde(rename = "transactionIndex")]
    transaction_index: u128,
    #[serde(rename = "effectiveGasPrice")]
    effective_gas_price: u128,
    #[serde(rename = "logsBloom")]
    logs_bloom: String,
    #[serde(rename = "contractAddress")]
    contract_address: Option<String>,
    #[serde(rename = "gasUsed")]
    gas_used: u128,
    #[serde(rename = "cumulativeGasUsed")]
    cumulative_gas_used: u128,
}

#[derive(CandidType, Deserialize, Debug, Clone, PartialEq)]
enum SendRawTransactionStatus {
    Ok(Option<String>),
    NonceTooLow,
    NonceTooHigh,
    InsufficientFunds,
}

/// variant { Ok : T; Err : RpcError } -- candid's Result shape on the wire.
#[derive(CandidType, Deserialize, Debug)]
enum RpcResult<T> {
    Ok(T),
    Err(RpcError),
}

#[derive(CandidType, Deserialize, Debug)]
enum MultiResult<T> {
    Consistent(RpcResult<T>),
    Inconsistent(Vec<(RpcService, RpcResult<T>)>),
}

impl<T> MultiResult<T> {
    /// Worth one retry: an outcall that failed consensus or hit a transient
    /// IC error, a provider that rate-limited (429) or failed (5xx), or
    /// providers that disagreed (a read racing a new block).
    fn is_transient(&self) -> bool {
        match self {
            Self::Consistent(RpcResult::Err(RpcError::HttpOutcallError(e))) => match e {
                HttpOutcallError::IcError { code, .. } => {
                    matches!(code, RejectionCode::SysTransient)
                }
                HttpOutcallError::InvalidHttpJsonRpcResponse { status, .. } => {
                    *status == 429 || (500..600).contains(status)
                }
            },
            Self::Consistent(_) => false,
            Self::Inconsistent(_) => true,
        }
    }

    /// Collapse to a plain Result. `Inconsistent` is treated as failure: we
    /// asked for consensus across providers and did not get it.
    fn into_result(self, what: &str) -> Result<T, String> {
        match self {
            Self::Consistent(RpcResult::Ok(v)) => Ok(v),
            Self::Consistent(RpcResult::Err(e)) => Err(format!("{what}: {}", e.render())),
            Self::Inconsistent(results) => Err(format!(
                "{what}: providers disagree: {:?}",
                results
                    .iter()
                    .map(|(svc, r)| format!(
                        "{svc:?} -> {}",
                        match r {
                            RpcResult::Ok(_) => "ok".to_string(),
                            RpcResult::Err(e) => e.render(),
                        }
                    ))
                    .collect::<Vec<_>>()
            )),
        }
    }
}

// --- config ------------------------------------------------------------------

/// Global EVM signing/broadcast configuration (META key `evm:config`).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct EvmConfig {
    /// Principal (text) of the EVM RPC canister. Mainnet: 7hfb6-caaaa-aaaar-qadga-cai.
    pub evm_rpc: String,
    /// Threshold ECDSA key name: dfx_test_key locally, test_key_1 / key_1 on ICP.
    pub key_name: String,
    /// EIP-155 chain id of the target chain (11155111 = Sepolia).
    pub chain_id: u64,
    /// Custom JSON-RPC URLs. Empty selects the EVM RPC canister's default
    /// provider set for `chain_id` (Sepolia and Eth mainnet only); non-empty
    /// uses exactly these endpoints, which is how a local anvil or a chain
    /// without presets is reached.
    #[serde(default)]
    pub rpc_urls: Vec<String>,
    /// What a send caps its fees at when the fee-history read fails
    /// (`fees`): none means the send fails as the read did. Set by the
    /// operator (`evm_set_fee_fallback`) for a chain whose fees they know;
    /// kept across `set_config`.
    #[serde(default)]
    pub fee_fallback: Option<FeeFallback>,
}

/// Cycles attached to each EVM RPC call; surplus refunded.
const RPC_CYCLES: u128 = 3_000_000_000;

/// The fee cap and tip a send uses when the chain cannot be asked: the
/// fee-history read fails outcall consensus whenever the RPC cluster's
/// nodes disagree on the head, at the latest and at the safe head alike
/// (2026-11-16, three publishes out of five). The cap bounds what the
/// transaction may pay; it pays the base fee at inclusion plus the tip.
#[derive(CandidType, Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct FeeFallback {
    pub max_fee_gwei: u64,
    pub tip_gwei: u64,
}

const GWEI: u128 = 1_000_000_000;

/// The fallback in wei: (max_fee_per_gas, max_priority_fee_per_gas).
fn fallback_fees(f: &FeeFallback) -> (u128, u128) {
    (u128::from(f.max_fee_gwei) * GWEI, u128::from(f.tip_gwei) * GWEI)
}

/// Set, or clear, what a send falls back to. The tip may not exceed the
/// cap, and neither may be zero: a zero tip is never mined, a zero cap
/// never accepted.
pub fn set_fee_fallback(fallback: Option<FeeFallback>) -> Result<(), String> {
    let mut cfg = require_config()?;
    if let Some(f) = &fallback {
        if f.max_fee_gwei == 0 || f.tip_gwei == 0 {
            return Err("the fallback's max fee and tip must both be above zero".into());
        }
        if f.tip_gwei > f.max_fee_gwei {
            return Err("the fallback's tip may not exceed its max fee".into());
        }
    }
    cfg.fee_fallback = fallback;
    kv::set_json(CONFIG_KEY, &cfg);
    Ok(())
}

const CONFIG_KEY: &str = "evm:config";
const LOG_KEY: &str = "evm:deploy_log";

pub fn set_config(
    evm_rpc: String,
    key_name: String,
    chain_id: u64,
    rpc_urls: Vec<String>,
) -> Result<(), String> {
    Principal::from_text(&evm_rpc).map_err(|e| format!("bad evm_rpc principal: {e}"))?;
    if rpc_urls.is_empty() && !matches!(chain_id, 1 | 11155111) {
        return Err(format!(
            "no EVM RPC preset for chain id {chain_id}; provide rpc_urls"
        ));
    }
    let cfg = EvmConfig {
        evm_rpc,
        key_name,
        chain_id,
        rpc_urls,
        // Set on its own, kept across a change of RPC or chain.
        fee_fallback: get_config().and_then(|c| c.fee_fallback),
    };
    kv::set_json(CONFIG_KEY, &cfg);
    Ok(())
}

pub fn get_config() -> Option<EvmConfig> {
    kv::get_json(CONFIG_KEY)
}

fn require_config() -> Result<EvmConfig, String> {
    get_config().ok_or_else(|| "no EVM config; call evm_set_config first".into())
}

fn services(cfg: &EvmConfig) -> RpcServices {
    if !cfg.rpc_urls.is_empty() {
        return RpcServices::Custom {
            chain_id: cfg.chain_id,
            services: cfg
                .rpc_urls
                .iter()
                .map(|url| RpcApi {
                    url: url.clone(),
                    headers: None,
                })
                .collect(),
        };
    }
    match cfg.chain_id {
        1 => RpcServices::EthMainnet(None),
        _ => RpcServices::EthSepolia(None),
    }
}

fn rpc_principal(cfg: &EvmConfig) -> Result<Principal, String> {
    Principal::from_text(&cfg.evm_rpc).map_err(|e| format!("bad evm_rpc principal: {e}"))
}

/// Cycles attached to the outcalls one send has made. An upper bound on what
/// the send cost this canister (each callee refunds its surplus), and what a
/// failed send is charged in place of the full action price.
#[derive(Default)]
struct Meter(std::cell::Cell<u64>);

impl Meter {
    fn add(&self, cycles: u128) {
        let c = u64::try_from(cycles).unwrap_or(u64::MAX);
        self.0.set(self.0.get().saturating_add(c));
    }

    fn get(&self) -> u64 {
        self.0.get()
    }
}

/// One EVM RPC canister call, returning the raw multi-provider result,
/// under all-but-one consensus (`all_but_one`).
async fn rpc_multi<A, T>(
    cfg: &EvmConfig,
    method: &str,
    arg: A,
    meter: &Meter,
) -> Result<MultiResult<T>, String>
where
    A: CandidType,
    T: serde::de::DeserializeOwned + CandidType,
{
    rpc_multi_with(cfg, method, all_but_one(&cfg.rpc_urls), arg, meter).await
}

/// `rpc_multi` under `consensus`; `None` is the RPC canister's own rule,
/// that every provider agree.
async fn rpc_multi_with<A, T>(
    cfg: &EvmConfig,
    method: &str,
    consensus: Option<RpcConfig>,
    arg: A,
    meter: &Meter,
) -> Result<MultiResult<T>, String>
where
    A: CandidType,
    T: serde::de::DeserializeOwned + CandidType,
{
    let rpc = rpc_principal(cfg)?;
    meter.add(RPC_CYCLES);
    intercanister::call_with_payment(rpc, method, (services(cfg), consensus, arg), RPC_CYCLES).await
}

async fn rpc_call<A, T>(
    cfg: &EvmConfig,
    method: &str,
    arg: A,
    what: &str,
    meter: &Meter,
) -> Result<T, String>
where
    A: CandidType,
    T: serde::de::DeserializeOwned + CandidType,
{
    rpc_multi(cfg, method, arg, meter).await?.into_result(what)
}

/// `rpc_call` for reads, retried once on a transient failure. A read has no
/// side effects, so the retry is safe; a second call usually lands after the
/// block or the mempool the replicas split on has settled. Never used for
/// eth_sendRawTransaction, whose outcome is ambiguous on a transport error.
async fn rpc_read<A, T>(
    cfg: &EvmConfig,
    method: &str,
    arg: A,
    what: &str,
    meter: &Meter,
) -> Result<T, String>
where
    A: CandidType + Clone,
    T: serde::de::DeserializeOwned + CandidType,
{
    let first: MultiResult<T> = rpc_multi(cfg, method, arg.clone(), meter).await?;
    if !first.is_transient() {
        return first.into_result(what);
    }
    rpc_call(cfg, method, arg, what, meter).await
}

// --- chain reads -------------------------------------------------------------

/// Multicall3, at this address on Ethereum, Sepolia and most EVM chains.
/// The RPC canister has no typed eth_getBalance, and its raw requests
/// compare providers' JSON text, which they format differently; its typed
/// eth_call compares the returned hex alone, so the balance is read
/// through Multicall3's `getEthBalance(address)`.
const MULTICALL3: &str = "0xcA11bde05977b3631167028862bE2a173976CA11";
/// keccak256("getEthBalance(address)")[..4].
const GET_ETH_BALANCE: [u8; 4] = [0x4d, 0x23, 0x01, 0xcc];

fn get_eth_balance_call(address: &[u8; 20]) -> String {
    let mut data = GET_ETH_BALANCE.to_vec();
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(address);
    format!("0x{}", hex::encode(data))
}

/// A uint256 return as u128, refusing one that does not fit.
fn uint_return(hex_text: &str) -> Result<u128, String> {
    let b = hex::decode(hex_text.trim_start_matches("0x")).map_err(|e| format!("eth_call returned bad hex: {e}"))?;
    if b.len() != 32 {
        return Err(format!("eth_call returned {} bytes, not a uint256", b.len()));
    }
    if b[..16].iter().any(|&x| x != 0) {
        return Err("a balance past u128".into());
    }
    Ok(u128::from_be_bytes(b[16..].try_into().expect("16 bytes")))
}

/// The EOA's balance in wei at the finalized block, which every replica's
/// outcall agrees on (the reason `fees` reads there too). It lags the
/// head by some minutes, so the float's margin (section 5) is what covers
/// transactions sent since.
async fn eoa_balance(cfg: &EvmConfig, address: &[u8; 20], meter: &Meter) -> Result<u128, String> {
    let arg = CallArgs {
        transaction: CallRequest { to: Some(MULTICALL3.into()), input: Some(get_eth_balance_call(address)) },
        block: Some(BlockTag::Finalized),
    };
    let out: String = rpc_read(cfg, "eth_call", arg, "eth_call getEthBalance", meter).await?;
    uint_return(&out)
}

/// How many transactions `address` has had mined, as of `block`. A send
/// reads it at Latest (`sign_tx`); the recheck of a stale hold at
/// Finalized (`recheck_stale_holds`).
async fn nonce_of(cfg: &EvmConfig, address: &str, block: BlockTag, meter: &Meter) -> Result<u64, String> {
    let count: u128 = rpc_read(
        cfg,
        "eth_getTransactionCount",
        GetTransactionCountArgs {
            address: address.to_string(),
            block,
        },
        "eth_getTransactionCount",
        meter,
    )
    .await?;
    u64::try_from(count).map_err(|_| "nonce overflows u64".into())
}

/// (max_fee_per_gas, max_priority_fee_per_gas) from the five blocks ending at
/// the finalized head, or the configured fallback when the chain cannot be
/// asked. Finalized, not Latest: the replicas' outcalls land on different
/// nodes of the RPC cluster, and those nodes disagree on the latest block
/// for a moment after every one, so a read at Latest fails consensus
/// whenever the head moves while the outcalls are out (2026-11-16: two
/// publishes in a row, three answers among the replicas each time); they
/// disagreed on the safe head too (one publish of two at it). The finalized
/// head moves once an epoch and only after the chain has settled on it, so
/// every replica reads the same window nearly always. Its base fee is up
/// to two epochs old; `fee_pair` says how the cap allows for that. When the
/// read still fails and the operator has set a fallback, the send goes on
/// with it rather than failing a publish that nothing else can retry (a
/// governor publishes a record only at an install).
async fn fees(cfg: &EvmConfig, meter: &Meter) -> Result<(u128, u128), String> {
    let read: Result<FeeHistory, String> = rpc_read(
        cfg,
        "eth_feeHistory",
        FeeHistoryArgs {
            block_count: 5,
            newest_block: BlockTag::Finalized,
            reward_percentiles: Some(vec![50]),
        },
        "eth_feeHistory",
        meter,
    )
    .await;
    match (read, &cfg.fee_fallback) {
        (Ok(hist), _) => fee_pair(&hist),
        (Err(_), Some(f)) => Ok(fallback_fees(f)),
        (Err(e), None) => Err(format!("{e} (no fee fallback set: evm_set_fee_fallback)")),
    }
}

/// The cap allows for the next few blocks beyond the window (the three ones
/// to the head, with the cap tripling the base fee it survives nine
/// consecutive full blocks, which the former 2 * base survived six of):
/// max fee = 3 * the base fee after the window's newest block + tip, tip =
/// median of the window's 50th-percentile rewards, floor 1 gwei. The cap is
/// a bound, not a price: the transaction pays the base fee at inclusion plus
/// the tip, and the cap only sets what the EOA must hold at the send
/// (REGISTRY_SET_GAS).
fn fee_pair(hist: &FeeHistory) -> Result<(u128, u128), String> {
    let base = *hist
        .base_fee_per_gas
        .last()
        .ok_or("eth_feeHistory: empty baseFeePerGas")?;
    let mut tips: Vec<u128> = hist.reward.iter().filter_map(|r| r.first().copied()).collect();
    tips.sort_unstable();
    let tip = tips.get(tips.len() / 2).copied().unwrap_or(0).max(1_000_000_000);
    Ok((3 * base + tip, tip))
}

// --- sign and broadcast ------------------------------------------------------

/// The canister's EOA in EIP-55 form. First call derives and caches the pubkey.
pub async fn address() -> Result<String, String> {
    let cfg = require_config()?;
    let pk = public_key(&cfg).await?;
    Ok(checksum_address(&eoa_of_pubkey(&pk)?))
}

/// Outcome of a broadcast transaction.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TxOutcome {
    pub tx_hash: String,
    pub nonce: u64,
    pub from: String,
    /// Deterministic CREATE address; None for a plain transfer.
    pub contract_address: Option<String>,
}

thread_local! {
    /// True while a send_tx is between its nonce read and its broadcast.
    /// Update methods interleave at every await, so without this two
    /// concurrent sends would sign the same nonce and one would lose with
    /// NonceTooLow. Heap state: an upgrade clears it, along with the
    /// in-flight call it was guarding.
    static SEND_IN_FLIGHT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// --- stored next nonce --------------------------------------------------------

const NEXT_NONCE_KEY: &str = "evm:next_nonce";

/// The nonce after the last broadcast a provider accepted, for one chain and
/// EOA. The chain read counts confirmed transactions only, so this is what
/// keeps a second send inside one block window from reusing the nonce of a
/// still-pending one. Stable, not heap: an upgrade between two sends would
/// otherwise lose it (ROADMAP E4, "do not trust eth_getTransactionCount
/// mid-flight"). Only moves up; `reset_next_nonce` is the one way down.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct NextNonce {
    chain_id: u64,
    from: String,
    next: u64,
}

/// Strict read: an undecodable entry is an error, not "no store", since
/// treating it as absent would fall back to the confirmed count and sign
/// over a pending transaction.
fn stored_next_nonce() -> Result<Option<NextNonce>, String> {
    kv::try_get_json::<Option<NextNonce>>(NEXT_NONCE_KEY)
        .map(Option::flatten)
        .map_err(|e| format!("stored next nonce unreadable ({e}); see evm_reset_nonce"))
}

fn store_next_nonce(chain_id: u64, from: &str, next: u64) {
    kv::set_json(
        NEXT_NONCE_KEY,
        &Some(NextNonce {
            chain_id,
            from: from.to_string(),
            next,
        }),
    );
}

/// The nonce to sign with: the confirmed count, or the stored next nonce if
/// that is higher and belongs to this chain and EOA.
fn choose_nonce(stored: Option<&NextNonce>, chain_id: u64, from: &str, confirmed: u64) -> u64 {
    match stored {
        Some(n) if n.chain_id == chain_id && n.from == from => confirmed.max(n.next),
        _ => confirmed,
    }
}

/// The stored next nonce, for an operator diagnosing a stuck send.
pub fn next_nonce() -> Option<u64> {
    stored_next_nonce().ok().flatten().map(|n| n.next)
}

/// Operator escape hatch: forget the stored next nonce, so the next send uses
/// the confirmed count. For a transaction that was accepted but then dropped
/// from every mempool, whose nonce every later send is queued behind. Not
/// automatic: a transaction that is merely slow would be replaced by the next
/// send at the same nonce, and its accepted broadcast would never land.
pub fn reset_next_nonce() {
    kv::set_json::<Option<NextNonce>>(NEXT_NONCE_KEY, &None);
}

/// Why a send failed, what it cost, and whether a provider may hold the
/// transaction. `spent` is the cycles attached to the outcalls made (see
/// `Meter`); a caller that charged an action price keeps that much and gives
/// the rest back, unless `maybe_sent`, when the gas may be spent too.
#[derive(Debug)]
pub struct SendError {
    pub message: String,
    pub maybe_sent: bool,
    pub spent: u64,
    /// With `maybe_sent`: the signed transaction a provider may hold, so a
    /// caller can log its hash and poll for its receipt.
    pub tx: Option<TxOutcome>,
}

impl SendError {
    /// A failure before any outcall: nothing spent, nothing sent.
    pub fn before(message: String) -> Self {
        SendError {
            message,
            maybe_sent: false,
            spent: 0,
            tx: None,
        }
    }

    /// How much of an action charged at `price` to give back.
    pub fn refundable(&self, price: u64) -> u64 {
        if self.maybe_sent {
            0
        } else {
            price.saturating_sub(self.spent)
        }
    }
}

impl From<SendError> for String {
    fn from(e: SendError) -> String {
        e.message
    }
}

/// Whose turn a send takes of the send lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// Any send: the lock is taken if it is free and no record of ic-git's
    /// own waits for it.
    Next,
    /// A record of ic-git's own (own_records), which a send in flight made
    /// wait: it goes before any other send, so a run of tenants' sends
    /// cannot keep it out.
    Reserved,
}

/// Is a send between its nonce read and its broadcast?
pub fn send_in_flight() -> bool {
    SEND_IN_FLIGHT.with(|f| f.get())
}

/// Releases the send lock on every exit path from send_tx, and hands the
/// turn to a record of ic-git's own that waits for it.
pub(crate) struct SendLock;
impl SendLock {
    pub(crate) fn acquire(turn: Turn) -> Result<SendLock, String> {
        if send_in_flight() {
            return Err("another EVM transaction is in flight; retry shortly".into());
        }
        if turn == Turn::Next && crate::own_records::waiting() {
            return Err("ic-git's own registry record goes out first; retry shortly".into());
        }
        SEND_IN_FLIGHT.with(|f| f.set(true));
        Ok(SendLock)
    }
}
impl Drop for SendLock {
    fn drop(&mut self) {
        SEND_IN_FLIGHT.with(|f| f.set(false));
        crate::own_records::lock_released();
    }
}

/// Build, sign, and broadcast one EIP-1559 transaction from the canister EOA.
/// `to = None` deploys `data` as init bytecode (CREATE). One at a time: a
/// concurrent call fails fast rather than racing on the nonce, and so does
/// any but ic-git's own record while that record waits (`Turn`).
///
/// `payer` is whose gas balance pays the gas (docs/EVM_GAS.md, section 4):
/// the most it may cost is reserved from it before the signature, kept
/// while a provider may hold the transaction, settled by its receipt, and
/// given back whole when no provider can. `None` is ic-git's own
/// transaction, paid by the EOA's float alone.
async fn send_tx(
    cfg: &EvmConfig,
    to: Option<[u8; 20]>,
    value: u128,
    data: Vec<u8>,
    gas_limit: u64,
    payer: Option<Principal>,
    turn: Turn,
) -> Result<TxOutcome, SendError> {
    let _lock = SendLock::acquire(turn).map_err(SendError::before)?;
    // The asset the payer's gas is held in, read with `cfg` and before any
    // await: an operator changing the chain while this send waits must not
    // move its charge to another chain's asset. No such asset is a refusal
    // before any outcall.
    let payer = match payer {
        Some(who) => Some((who, GAS.ledger_for_chain(cfg.chain_id).map_err(SendError::before)?)),
        None => None,
    };
    let meter = Meter::default();
    // The hold sign_tx takes, once it has: a definite failure gives it back.
    let hold: std::cell::Cell<Option<u64>> = std::cell::Cell::new(None);
    // A definite failure: no provider holds the transaction.
    let fail = |message: String| {
        if let Some(id) = hold.take() {
            GAS.release(id);
        }
        SendError {
            message,
            maybe_sent: false,
            spent: meter.get(),
            tx: None,
        }
    };
    let (tx_hash, raw, nonce, from) = sign_tx(cfg, to, value, data, gas_limit, payer, &hold, &meter)
        .await
        .map_err(fail)?;
    let from_hex = checksum_address(&from);
    let outcome = TxOutcome {
        tx_hash,
        nonce,
        contract_address: to
            .is_none()
            .then(|| checksum_address(&create_address(&from, nonce))),
        from: from_hex.clone(),
    };
    // Its nonce is taken once any provider has the transaction. Move the store
    // past it, or the next send, reading the confirmed count, would sign over
    // it.
    let reserve = || store_next_nonce(cfg.chain_id, &from_hex, nonce + 1);
    // An unknown outcome: a provider may hold the transaction. Reserve its
    // nonce; if it never lands, that leaves a gap only an operator can clear.
    let unknown = |message: String| {
        reserve();
        SendError {
            message: format!(
                "{message}; outcome unknown: tx {} may be live, and its nonce {nonce} \
                 stays reserved. Check evm_receipt; if the tx never appears, \
                 evm_reset_nonce frees the nonce",
                outcome.tx_hash
            ),
            maybe_sent: true,
            spent: meter.get(),
            tx: Some(outcome.clone()),
        }
    };

    let what = "eth_sendRawTransaction";
    // Every provider must agree, not all but one: under a threshold, two
    // providers that refused would outvote a third that took it, and a
    // live transaction would read as refused, its hold given back and its
    // gas paid by the float alone. Any disagreement comes back
    // `Inconsistent`, with each provider's answer, and one acceptance
    // there is enough (below).
    let reply: Result<MultiResult<SendRawTransactionStatus>, String> =
        rpc_multi_with(cfg, what, None, format!("0x{}", hex::encode(&raw)), &meter).await;
    let status = match reply {
        Ok(MultiResult::Consistent(RpcResult::Ok(status))) => status,
        Ok(MultiResult::Consistent(RpcResult::Err(e))) => {
            let message = format!("{what}: {}", e.render());
            return Err(if e.may_have_sent() {
                unknown(message)
            } else {
                fail(message)
            });
        }
        Ok(MultiResult::Inconsistent(results)) => {
            // One provider accepting is enough for the transaction to spread:
            // it is live, and is reported (and logged, and receipt-polled)
            // as an accepted broadcast.
            let accepted = results
                .iter()
                .any(|(_, r)| matches!(r, RpcResult::Ok(SendRawTransactionStatus::Ok(_))));
            if accepted {
                reserve();
                return Ok(outcome);
            }
            // A refusal all but one provider gave is taken as the threshold
            // read took it: it is the chain's own state (the nonce used, the
            // balance short), which the odd provider shares, so that one
            // timing out leaves it definite, and NonceTooLow still steps the
            // nonce past (below).
            if let Some(status) = agreed_refusal(&results) {
                status
            } else {
                let maybe_sent = results
                    .iter()
                    .any(|(_, r)| matches!(r, RpcResult::Err(e) if e.may_have_sent()));
                let message = MultiResult::Inconsistent(results)
                    .into_result(what)
                    .err()
                    .unwrap_or_default();
                return Err(if maybe_sent {
                    unknown(message)
                } else {
                    fail(message)
                });
            }
        }
        // The call to the RPC canister itself failed: whether it reached a
        // provider is unknown.
        Err(e) => return Err(unknown(format!("{what}: {e}"))),
    };
    match status {
        // Some providers return the tx hash, some don't; ours is exact either way.
        SendRawTransactionStatus::Ok(_) => {
            reserve();
            Ok(outcome)
        }
        // Definite refusals: no provider holds the transaction, so no gas is
        // spent and only the outcalls are charged.
        other => {
            // NonceTooLow: a transaction already holds this nonce, which the
            // confirmed count cannot see (the store was empty or reset while
            // one was pending). Step past it so the caller's retry succeeds;
            // moving up never replaces anything. Every other refusal keeps
            // the store: dropping it would fall back to the confirmed count
            // and sign over a pending transaction.
            if matches!(other, SendRawTransactionStatus::NonceTooLow) {
                reserve();
            }
            Err(fail(format!("{what}: {other:?}")))
        }
    }
}

/// The refusal at least all but one provider gave, when none took the
/// transaction (the caller has checked): the one refusal to reach that
/// many, or none. With three providers, two; with two, one, as the
/// threshold read had it.
fn agreed_refusal(results: &[(RpcService, RpcResult<SendRawTransactionStatus>)]) -> Option<SendRawTransactionStatus> {
    let bar = results.len().saturating_sub(1).max(1);
    let gave = |s: &SendRawTransactionStatus| results.iter().filter(|(_, r)| matches!(r, RpcResult::Ok(x) if x == s)).count();
    let mut reached = [
        SendRawTransactionStatus::NonceTooLow,
        SendRawTransactionStatus::NonceTooHigh,
        SendRawTransactionStatus::InsufficientFunds,
    ]
    .into_iter()
    .filter(|s| gave(s) >= bar);
    let first = reached.next()?;
    reached.next().is_none().then_some(first)
}

/// Holds past their receipt polls, looked at again only when they decide
/// a send: when the payer's balance, or the float with every open hold,
/// would refuse it with them counted. Only the payer's own when their
/// balance alone is short (`others` false): no other hold's release
/// would let them pay. Only those signed on this chain from this
/// address, at most `STALE_RECHECKS`, their receipts read together.
/// A found receipt settles its hold (`receipt_with`). One with no receipt
/// goes back whole when a finalized transaction has used its nonce: its
/// own can then never be mined. At the finalized block, not the latest,
/// so a transaction mined a moment ago, whose receipt a provider may not
/// answer yet, is not taken for one dropped. Its nonce is the hold's own
/// (`SignedTx`): the nonce store lags what was signed after
/// `evm_reset_nonce`, or an upgrade that dropped a broadcast's reply.
async fn recheck_stale_holds(
    cfg: &EvmConfig,
    from: &str,
    who: &Principal,
    ledger: &Principal,
    others: bool,
    meter: &Meter,
) {
    let before = crate::clock::now_ns().saturating_sub(STALE_HOLD_NS);
    let stale: Vec<(String, u64, u64)> = GAS.stale_holds(ledger, who, before)
        .into_iter()
        .filter(|h| others || h.who == *who)
        .filter_map(|h| {
            let s = h.signed?;
            (s.chain_id == cfg.chain_id && s.from == from).then_some((h.tx_hash?, s.nonce, h.id))
        })
        .take(STALE_RECHECKS)
        .collect();
    if stale.is_empty() {
        return;
    }
    let (used, receipts) = futures::future::join(
        nonce_of(cfg, from, BlockTag::Finalized, meter),
        futures::future::join_all(stale.iter().map(|(tx, _, _)| receipt_with(cfg, tx.clone(), meter))),
    )
    .await;
    let Ok(used) = used else { return };
    for ((_, nonce, id), found) in stale.into_iter().zip(receipts) {
        if matches!(found, Ok(None)) && used > nonce {
            GAS.release(id);
        }
    }
}

/// Everything before the broadcast: nonce, fees, the payer's reservation,
/// signature. Returns (tx hash, raw signed tx, nonce, EOA). Its one side
/// effect is the reservation, whose id it leaves in `hold` for the caller
/// to give back on any failure; an error here means nothing was sent.
/// `meter` counts what the outcalls cost.
#[allow(clippy::too_many_arguments)]
async fn sign_tx(
    cfg: &EvmConfig,
    to: Option<[u8; 20]>,
    value: u128,
    data: Vec<u8>,
    gas_limit: u64,
    payer: Option<(Principal, Principal)>,
    hold: &std::cell::Cell<Option<u64>>,
    meter: &Meter,
) -> Result<(String, Vec<u8>, u64, [u8; 20]), String> {
    let pk = public_key(cfg).await?;
    let from = eoa_of_pubkey(&pk)?;
    let from_hex = checksum_address(&from);
    // Independent chain reads, joined to pay one outcall round trip: the
    // EOA's balance only for a tenant's send, which the float must cover.
    let balance_read = async {
        match payer {
            Some(_) => eoa_balance(cfg, &from, meter).await.map(Some),
            None => Ok(None),
        }
    };
    // The nonce at Latest, not Pending: the pending count depends on which
    // node a replica's outcall reaches and what sits in that node's
    // mempool, so replicas disagree and the outcall fails consensus. The
    // confirmed count agrees everywhere; transactions sent but not yet
    // mined are covered by the stored next nonce (see `next_nonce`), which
    // is why that store must be durable.
    let (confirmed, fee_pair, balance) =
        futures::future::join3(nonce_of(cfg, &from_hex, BlockTag::Latest, meter), fees(cfg, meter), balance_read).await;
    let stored = stored_next_nonce()?;
    let nonce = choose_nonce(stored.as_ref(), cfg.chain_id, &from_hex, confirmed?);
    let (max_fee, tip) = fee_pair?;
    // Before the signature: a payer who cannot cover the most this may
    // cost, or a float that cannot cover it with every other hold, is
    // refused for the price of the reads alone.
    if let Some((who, ledger)) = payer {
        let balance = balance?.unwrap_or_default();
        crate::gas::note_balance(&crate::gas::BalanceRead {
            chain_id: cfg.chain_id,
            address: from_hex.clone(),
            wei: balance,
            max_fee,
            at_ns: crate::clock::now_ns(),
        });
        let margin = crate::gas::unit_cost(cfg.chain_id, max_fee)
            .saturating_mul(crate::tenancy::pricing().float_margin_txs.unwrap_or(0) as u128);
        let need = GAS.hold_amount(gas_limit, max_fee);
        let payer_short = GAS.available(&ledger, &who) < need;
        let float_short = crate::gas::float_covers(balance, GAS.held(&ledger).saturating_add(need), margin).is_err();
        if payer_short || float_short {
            recheck_stale_holds(cfg, &from_hex, &who, &ledger, float_short, meter).await;
        }
        hold.set(Some(GAS.reserve(&who, ledger, gas_limit, max_fee)?.id));
        crate::gas::float_covers(balance, GAS.held(&ledger), margin)?;
    }
    let tx = Tx {
        chain_id: cfg.chain_id,
        nonce,
        max_priority_fee_per_gas: tip,
        max_fee_per_gas: max_fee,
        gas_limit,
        to,
        value,
        data,
    };
    let sighash = tx.signature_hash();
    let sig = sign_hash(cfg, sighash, meter).await?;
    let (parity, r, s) = recover_parity(&pk, &sighash, &sig)?;
    let raw = tx.raw_signed(parity, &r, &s);
    let tx_hash = format!("0x{}", hex::encode(keccak256(&raw)));
    // Named before the broadcast, so a receipt finds the hold even if the
    // reply to the broadcast is never handled. One the float pays for
    // itself is noted as such: only its receipt measures what a
    // transaction costs.
    if let Some(id) = hold.get() {
        GAS.attach(id, &tx_hash, SignedTx { chain_id: cfg.chain_id, from: from_hex.clone(), nonce });
    }
    if payer.is_none() {
        crate::gas::note_own_send(cfg.chain_id, &tx_hash);
    }
    Ok((tx_hash, raw, nonce, from))
}

/// E0: plain value transfer, the signing-spine proof. `value_wei` is decimal.
pub async fn send_value(to: String, value_wei: String) -> Result<TxOutcome, String> {
    let cfg = require_config()?;
    let to = parse_address(&to)?;
    let value: u128 = value_wei
        .parse()
        .map_err(|e| format!("bad value_wei: {e}"))?;
    Ok(send_tx(&cfg, Some(to), value, vec![], 21_000, None, Turn::Next).await?)
}

// --- E1: contract deployment with provenance ---------------------------------

/// One deploy attempt's provenance: the binding of what was deployed (repo,
/// commit, bytecode hash) to where it went (chain, address, tx). Append-only,
/// in stable memory; failed attempts are recorded too (ok/message), mirroring
/// deploy.rs's DeployRecord. An ok record attests that the broadcast was
/// accepted into a mempool, not that the tx was mined or its constructor
/// succeeded -- confirmation is a receipt poll away via tx_hash (evm_receipt).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct EvmDeployRecord {
    /// Repo whose push produced this deploy; empty for direct-hex deploys.
    /// Defaults cover records written before this field existed.
    #[serde(default)]
    pub repo: String,
    /// Commit the bytecode came from (hex oid); empty for direct-hex deploys.
    pub commit: String,
    pub chain_id: u64,
    pub contract_address: String,
    pub tx_hash: String,
    pub nonce: u64,
    pub bytecode_sha256: String,
    pub bytecode_len: u64,
    /// Whether the broadcast was accepted. Records predating this field were
    /// only written on success, hence the true default.
    #[serde(default = "default_record_ok")]
    pub ok: bool,
    #[serde(default)]
    pub message: String,
    /// Mined outcome, folded in by the post-broadcast receipt poll (or any
    /// evm_receipt call): "" until a receipt is seen, then "success",
    /// "reverted", or "unknown".
    #[serde(default)]
    pub receipt_status: String,
    /// IC time (nanoseconds) when the deploy was recorded.
    pub at_ns: u64,
}

fn default_record_ok() -> bool {
    true
}

/// The most records a repo's log keeps: its newest.
const MAX_LOG: usize = 200;
/// The most records `history(None)` answers with, across every repo.
const MAX_HISTORY: usize = 200;

// The log is one value for each repo, under `evm:deploy_log:<repo>` (the
// repo is empty for a direct-hex deploy). Until 2026-11 it was one value
// for the whole canister, `evm:deploy_log`: every deploy of any repo read
// and wrote every repo's records, up to 200 for each; the same-commit
// check a push makes read them all; the public query answered with them
// all, past what a reply carries at some hundreds of repos; and one
// undecodable value stopped every repo's deploys.
//
// The old value is not rewritten in an upgrade. A repo with no value of
// its own is read from it, and its first write moves its records out to a
// value of its own, so the old one empties as repos deploy.

/// The key of a repo's log.
fn log_key(repo: &str) -> String {
    format!("{LOG_KEY}:{repo}")
}

/// The key that says which repo's log holds the record of a transaction,
/// for a receipt, which names only the hash.
fn tx_key(tx_hash: &str) -> String {
    format!("evm:deploy_tx:{}", tx_hash.to_ascii_lowercase())
}

fn read_legacy() -> Result<Vec<EvmDeployRecord>, String> {
    kv::try_get_json::<Vec<EvmDeployRecord>>(LOG_KEY).map(Option::unwrap_or_default)
}

/// A repo's deploy records, oldest first.
pub fn history_of(repo: &str) -> Vec<EvmDeployRecord> {
    read_log(repo).unwrap_or_default()
}

/// What `evm_deploy_history` answers: a repo's records, or with no repo
/// named the newest `MAX_HISTORY` across all of them, oldest first.
pub fn history(repo: Option<&str>) -> Vec<EvmDeployRecord> {
    if let Some(repo) = repo {
        return history_of(repo);
    }
    let prefix = format!("{LOG_KEY}:");
    let mut all = read_legacy().unwrap_or_default();
    for key in kv::keys_with_prefix(&prefix) {
        all.extend(kv::get_json::<Vec<EvmDeployRecord>>(&key).unwrap_or_default());
    }
    all.sort_by_key(|r| r.at_ns);
    let drop = all.len().saturating_sub(MAX_HISTORY);
    all.drain(..drop);
    all
}

/// ReceiptSummary.status / EvmDeployRecord.receipt_status values. Defined
/// once: latest_deploy's dedupe guard tests these strings, so a drifting
/// literal would silently disable it.
pub const RECEIPT_SUCCESS: &str = "success";
pub const RECEIPT_REVERTED: &str = "reverted";
pub const RECEIPT_UNKNOWN: &str = "unknown";

/// The most recent accepted, not-known-reverted deploy of (repo, commit).
/// The push path skips a commit that already has one; deploy_now does not.
///
/// A failed record with a tx hash counts too: its broadcast outcome was
/// unknown, so the contract may be live (the receipt poll settles it, and a
/// found receipt shows as receipt_status). Definite failures log no hash.
pub fn latest_deploy(repo: &str, commit: &str) -> Option<EvmDeployRecord> {
    history_of(repo).into_iter().rev().find(|r| {
        r.commit == commit
            && (r.ok || !r.tx_hash.is_empty())
            && r.receipt_status != RECEIPT_REVERTED
    })
}

/// Fold a mined receipt's outcome into every deploy record with this tx
/// hash: in the repo the hash is filed under, or for a record from before
/// the logs were split, in whichever repos of the old log carry it.
fn mark_receipt(tx_hash: &str, status: &str) {
    let mut repos: Vec<String> = kv::get_json::<String>(&tx_key(tx_hash)).into_iter().collect();
    if repos.is_empty() {
        repos = read_legacy().unwrap_or_default().into_iter().filter(|r| r.tx_hash.eq_ignore_ascii_case(tx_hash)).map(|r| r.repo).collect();
        repos.dedup();
    }
    for repo in repos {
        let Ok(mut log) = read_log(&repo) else { continue };
        let mut changed = false;
        for r in log.iter_mut().filter(|r| r.tx_hash.eq_ignore_ascii_case(tx_hash)) {
            if r.receipt_status != status {
                r.receipt_status = status.to_string();
                changed = true;
            }
        }
        if changed {
            write_log(&repo, &log);
        }
    }
}

/// First receipt poll after ~1-2 block times, doubling to a cap: a promptly
/// mined tx reconciles on an early cheap poll, and a tx that never mines
/// stops costing RPC cycles quickly. Coverage ~28 min across all attempts;
/// a tx unresolved by then keeps receipt_status "" and any later
/// evm_receipt call reconciles.
const RECEIPT_POLL_BASE_SECS: u64 = 15;
const RECEIPT_POLL_MAX_SECS: u64 = 240;
const RECEIPT_POLL_ATTEMPTS: u32 = 10;

/// How long a transaction's receipt polls run, from its broadcast.
const fn receipt_poll_secs() -> u64 {
    let mut total = 0;
    let mut attempt = 0;
    while attempt < RECEIPT_POLL_ATTEMPTS {
        let secs = RECEIPT_POLL_BASE_SECS << attempt;
        total += if secs < RECEIPT_POLL_MAX_SECS { secs } else { RECEIPT_POLL_MAX_SECS };
        attempt += 1;
    }
    total
}

/// A hold this old has had its receipt polls (with a minute to spare):
/// past them it is looked at again only when it decides a send
/// (`recheck_stale_holds`).
const STALE_HOLD_NS: u64 = (receipt_poll_secs() + 60) * 1_000_000_000;

/// The most stale holds one send looks at again: each is a receipt read
/// that send pays for.
const STALE_RECHECKS: usize = 5;

/// Arm the timer chain that closes the gap between broadcast-accepted (what
/// a deploy record attests at write time) and mined: each poll asks for the
/// receipt, and receipt() folds a found one into the record.
fn schedule_receipt_poll(tx_hash: String, attempt: u32) {
    let secs = (RECEIPT_POLL_BASE_SECS << attempt).min(RECEIPT_POLL_MAX_SECS);
    ic_cdk_timers::set_timer(
        std::time::Duration::from_secs(secs),
        poll_receipt(tx_hash, attempt),
    );
}

async fn poll_receipt(tx_hash: String, attempt: u32) {
    match receipt(tx_hash.clone()).await {
        Ok(Some(_)) => {}
        Ok(None) | Err(_) if attempt + 1 < RECEIPT_POLL_ATTEMPTS => {
            schedule_receipt_poll(tx_hash, attempt + 1);
        }
        _ => {}
    }
}

/// Read a repo's deploy log, refusing to substitute a default for an
/// undecodable one. Callers must treat `Err` as "this log cannot be safely
/// written". A repo with no value of its own is read from the old log.
fn read_log(repo: &str) -> Result<Vec<EvmDeployRecord>, String> {
    match kv::try_get_json::<Vec<EvmDeployRecord>>(&log_key(repo))? {
        Some(log) => Ok(log),
        None => Ok(read_legacy()?.into_iter().filter(|r| r.repo == repo).collect()),
    }
}

/// Save a repo's log under its own key. Its first save takes the repo's
/// records out of the old log, which `read_log` has just read them from,
/// and files each of their transactions under the repo, so a receipt that
/// comes later still finds the record (`mark_receipt` looks in the old log
/// only for a hash filed nowhere).
fn write_log(repo: &str, log: &[EvmDeployRecord]) {
    let key = log_key(repo);
    if kv::get_bytes(&key).is_none() {
        for r in log.iter().filter(|r| !r.tx_hash.is_empty()) {
            kv::set_json(&tx_key(&r.tx_hash), &repo.to_string());
        }
        if let Ok(mut legacy) = read_legacy() {
            let before = legacy.len();
            legacy.retain(|r| r.repo != repo);
            if legacy.is_empty() {
                kv::remove(LOG_KEY);
            } else if legacy.len() != before {
                kv::set_json(LOG_KEY, &legacy);
            }
        }
    }
    kv::set_json(&key, &log);
}

/// Refuse to start a deploy whose result could not be recorded.
///
/// This must be checked BEFORE broadcasting. `record` failing after `send_tx`
/// would leave a paid, live CREATE with no log entry -- and because
/// `latest_deploy` reads the same unreadable log, the same-commit dedupe in
/// `run_evm` would not see it either, so every retry or re-push would broadcast
/// another paid deployment of a contract that is already on chain. Failing
/// closed here costs nothing; failing open costs gas on every attempt.
fn preflight_log(repo: &str) -> Result<(), String> {
    read_log(repo).map(|_| ()).map_err(|e| {
        format!("{e}; refusing to deploy because the outcome could not be recorded (inspect or clear the {} entry first)", log_key(repo))
    })
}

fn record(rec: EvmDeployRecord) -> Result<(), String> {
    let repo = rec.repo.clone();
    // Read-modify-write on the provenance log, so a decode failure must NOT
    // fall back to an empty Vec: that would replace every prior deploy's tx
    // hash and bytecode hash with this single entry, and take the
    // same-commit dedupe in run_evm down with it. Refuse to write instead --
    // the stored bytes stay intact and recoverable. `preflight_log` should have
    // caught this before any gas was spent; reaching here means the log became
    // unreadable mid-flight, so the failure is propagated rather than logged.
    let mut log = read_log(&repo)?;
    if !rec.tx_hash.is_empty() {
        kv::set_json(&tx_key(&rec.tx_hash), &repo);
    }
    log.push(rec);
    // The oldest go, and what filed their transactions under this repo.
    let drop = log.len().saturating_sub(MAX_LOG);
    let dropped: Vec<EvmDeployRecord> = log.drain(..drop).collect();
    for old in dropped {
        if !old.tx_hash.is_empty() && !log.iter().any(|r| r.tx_hash.eq_ignore_ascii_case(&old.tx_hash)) {
            kv::remove(&tx_key(&old.tx_hash));
        }
    }
    write_log(&repo, &log);
    Ok(())
}

/// The most gas a deploy may be given. The EOA that pays it is shared and
/// the limit is the tenant's to set, so without a ceiling one deploy could
/// ask the EOA to hold, and a contract written to burn it could spend, a
/// whole block's worth. A contract of the largest size the chain takes
/// (24,576 bytes, from 49,152 of init code) costs under 6M to create with
/// a constructor that does nothing else: 53k, up to 16 per byte of init
/// code, and 200 per byte kept. The rest is the constructor's. It is also
/// under the 2^24 a single transaction may use since EIP-7825.
pub const MAX_DEPLOY_GAS: u64 = 10_000_000;

/// The most init code a CREATE may carry: 49,152 bytes (EIP-3860), twice
/// the largest contract Ethereum keeps. A transaction with more is invalid
/// there since Shanghai, and on the chains that follow its rules, which
/// are the ones this canister is configured for; so one is refused here,
/// before anything is read, signed or sent. A chain that takes more would
/// need this raised with its config.
///
/// Until 2026-11 nothing looked at the size. An artifact is whatever file
/// the repo's config names, up to the 32 MiB a job may be, and a large
/// one was read a nonce, signed, and handed to the RPC canister in a
/// call too large to be delivered. A call that fails is a broadcast of
/// unknown outcome, so its nonce was reserved for a transaction no
/// provider ever saw: every later send from the canister's EOA, any
/// tenant's, queued behind a gap that only `evm_reset_nonce` clears,
/// while the owner kept the charge and the commit was logged as one that
/// may be live.
pub const MAX_INITCODE: usize = 49_152;

/// Is this init code a CREATE could carry?
fn check_initcode(bytecode: &[u8]) -> Result<(), String> {
    if bytecode.is_empty() {
        return Err("empty bytecode".into());
    }
    if bytecode.len() > MAX_INITCODE {
        return Err(format!(
            "the bytecode is {} bytes, and a contract's init code is at most {MAX_INITCODE} (EIP-3860): the chain would refuse it, so nothing was signed or sent",
            bytecode.len()
        ));
    }
    Ok(())
}

/// The canister-level preconditions for a CREATE deploy: a chain config, and a
/// gas limit that could pay for one (21k intrinsic + 32k for the CREATE) and
/// is not above `MAX_DEPLOY_GAS`. Until 2026-11 there was a floor and no
/// ceiling.
///
/// One definition, used from three places on purpose -- `deploy_bytecode`
/// needs the config, while `require_deploy_target` lets `configs::set_evm`
/// reject an unpayable config at configure time and lets `deploy::attempt_evm`
/// fail *before* it walks the repo tree and decodes the artifact. Same shape as
/// `publish_target` / `require_publish_target` below.
fn deploy_target(gas_limit: u64) -> Result<EvmConfig, String> {
    let cfg = require_config()?;
    if gas_limit < 53_000 {
        return Err("gas_limit below the 53k floor of any CREATE".into());
    }
    if gas_limit > MAX_DEPLOY_GAS {
        return Err(format!("gas_limit above the {MAX_DEPLOY_GAS} a deploy may be given"));
    }
    Ok(cfg)
}

/// Assert the canister is configured to deploy at this gas limit, without
/// doing any work. See `deploy_target`.
pub fn require_deploy_target(gas_limit: u64) -> Result<(), String> {
    deploy_target(gas_limit).map(|_| ())
}

/// Deploy init bytecode as a CREATE transaction and record the provenance
/// binding, success or failure.
///
/// Takes decoded bytes rather than hex text: hex is an artifact-format concern
/// of the git side (`ic_git_types::deploy::decode_bytecode_hex`), and bytes-plus-scalars is
/// exactly the signer-side message docs/CANISTER_SPLIT.md section 4 specifies.
/// `repo` and `commit` are empty for direct deploys outside the E2 git path.
pub async fn deploy_bytecode(
    repo: String,
    bytecode: Vec<u8>,
    gas_limit: u64,
    commit: String,
    payer: Option<Principal>,
) -> Result<TxOutcome, SendError> {
    let cfg = deploy_target(gas_limit).map_err(SendError::before)?;
    check_initcode(&bytecode).map_err(SendError::before)?;
    // Hashed here rather than taken from the caller: the log has to record what
    // this canister actually broadcast, a property that must survive the caller
    // becoming a separate canister.
    let sha256 = hex::encode(sha2::Sha256::digest(&bytecode));
    let len = bytecode.len() as u64;
    // Before spending gas: if the outcome cannot be recorded, do not broadcast.
    preflight_log(&repo).map_err(SendError::before)?;
    let out = send_tx(&cfg, None, 0, bytecode, gas_limit, payer, Turn::Next).await;
    // The transaction that is, or may be, live: an accepted one, or one whose
    // broadcast outcome is unknown. Either is logged with its hash and polled
    // for a receipt, so the same-commit dedupe (latest_deploy) sees it.
    let live: Option<TxOutcome> = match &out {
        Ok(o) => Some(o.clone()),
        Err(e) => e.tx.clone(),
    };
    let recorded = record(EvmDeployRecord {
        repo,
        commit,
        chain_id: cfg.chain_id,
        contract_address: live
            .as_ref()
            .and_then(|o| o.contract_address.clone())
            .unwrap_or_default(),
        tx_hash: live.as_ref().map(|o| o.tx_hash.clone()).unwrap_or_default(),
        nonce: live.as_ref().map(|o| o.nonce).unwrap_or_default(),
        bytecode_sha256: sha256,
        bytecode_len: len,
        ok: out.is_ok(),
        message: match &out {
            Ok(_) => "broadcast accepted; confirm via evm_receipt".into(),
            Err(e) => e.message.clone(),
        },
        receipt_status: String::new(),
        at_ns: ic_cdk::api::time(),
    });
    // A broadcast we could not record must never be reported as a clean
    // success: the transaction is live and paid for, but nothing in the log
    // will dedupe it, so a caller that retries on error would deploy it again.
    // Surface the tx hash and say so explicitly -- this needs a human, not a
    // retry. (preflight_log makes this near-unreachable; it is the backstop.)
    if let (Some(o), Err(e)) = (&live, &recorded) {
        return Err(SendError {
            message: format!(
                "DEPLOY BROADCAST BUT NOT RECORDED: tx {} is (or may be) live on chain {} \
                 and paid for, but the deploy log could not be updated ({e}). Do NOT \
                 retry -- resolve the log first, or the contract will be deployed twice.",
                o.tx_hash, cfg.chain_id
            ),
            maybe_sent: true,
            spent: 0,
            tx: Some(o.clone()),
        });
    }
    if let Some(o) = &live {
        schedule_receipt_poll(o.tx_hash.clone(), 0);
    }
    out
}

// --- provenance registry (repo -> commit, bundleHash) -------------------------
// The registry is a canister-owned contract: ProvenanceRegistry.sol in the
// `registry` repo on this canister (commit f3cd339; compile.js there pins
// solc 0.8.28, optimizer 200 runs), deployed through the E2 push path to
// Sepolia 0xa1362DAda583c56a395D305a8C7A458E0B62A209. Its runtime code is
// that build with `owner` (msg.sender at deploy) filled in. Publishing binds a repo name to its deploy-branch
// tip commit and artifact hash, on the chain wallets already watch. Writable
// only by the canister's EOA, so an entry is the canister's own attestation.

const REGISTRY_KEY: &str = "evm:registry";

/// Gas limit of a registry `set`. The cost depends on whether the key exists:
/// an overwrite rewrites two slots, a first publish creates everything the
/// contract keeps per key, which costs far more than the classic 22.1k per
/// fresh slot suggests -- measured with eth_estimateGas against the live
/// Sepolia contract (2026-10-08), the same calldata costs 57k to overwrite
/// `ic-git#site` and 354k to create `ic-vote#app`. The old limit of 150k
/// burned itself out on the first governed deploy's record (tx
/// 0xd68214fa..., nonce 20). Unused gas is refunded on chain, so the limit
/// only sets what the EOA must hold at the time of the send: gas_limit times
/// the max fee, which `fees` sets to three times the base fee plus the tip
/// (at a 20 gwei base that is about 0.06 ETH per write, where 150k held
/// 0.009).
/// The margin over the measured creation cost is for longer keys and the
/// next repricing.
pub const REGISTRY_SET_GAS: u64 = 1_000_000;

pub fn set_registry(address: String) -> Result<(), String> {
    parse_address(&address)?;
    kv::set_json(REGISTRY_KEY, &address);
    Ok(())
}

pub fn get_registry() -> Option<String> {
    kv::get_json(REGISTRY_KEY)
}

/// ABI-encode set(string recordKey, bytes20 commit, bytes32 bundleHash):
/// selector, then three head words (string offset, bytes20 right-padded,
/// bytes32), then the string tail (length word, data padded to a word).
fn abi_encode_set(record_key: &str, commit: &[u8; 20], bundle: &[u8; 32]) -> Vec<u8> {
    let mut out = keccak256(b"set(string,bytes20,bytes32)")[..4].to_vec();
    let mut word = [0u8; 32];
    word[31] = 0x60; // string data starts after the 3-word head
    out.extend_from_slice(&word);
    word = [0u8; 32];
    word[..20].copy_from_slice(commit); // bytesN is left-aligned
    out.extend_from_slice(&word);
    out.extend_from_slice(bundle);
    word = [0u8; 32];
    word[24..].copy_from_slice(&(record_key.len() as u64).to_be_bytes());
    out.extend_from_slice(&word);
    out.extend_from_slice(record_key.as_bytes());
    out.extend(std::iter::repeat_n(0u8, (32 - record_key.len() % 32) % 32));
    out
}

/// Publish an already-resolved provenance record to the registry. The whole
/// registry-write surface; `crate::provenance` does the resolving. Signature
/// is the planned inter-canister message (docs/CANISTER_SPLIT.md section 4).
///
/// `record_key` is namespaced by the caller (`<repo>` for a deploy artifact,
/// `<repo>#site` for a served site); `commit` is the first 20 bytes of the git
/// oid; `bundle` is whatever sha256 the record type calls for.
pub async fn registry_publish_record(
    record_key: &str,
    commit: &[u8; 20],
    bundle: &[u8; 32],
    payer: Option<Principal>,
    turn: Turn,
) -> Result<TxOutcome, SendError> {
    let (cfg, to) = publish_target().map_err(SendError::before)?;
    let data = abi_encode_set(record_key, commit, bundle);
    let out = send_tx(&cfg, Some(to), 0, data, REGISTRY_SET_GAS, payer, turn).await;
    // A tenant's write holds their gas balance until its receipt is read,
    // so it is polled for as a deploy is; ic-git's own writes are not.
    if payer.is_some() {
        let live = match &out {
            Ok(o) => Some(o),
            Err(e) if e.maybe_sent => e.tx.as_ref(),
            Err(_) => None,
        };
        if let Some(o) = live {
            schedule_receipt_poll(o.tx_hash.clone(), 0);
        }
    }
    out
}

/// After an upgrade, which drops timers and any reply still awaited: a
/// hold that never named its transaction was cut off before the signature
/// came back, so nothing was broadcast and it goes back whole; every other
/// hold has its receipt polled for again.
pub fn resume_gas_holds() {
    for h in GAS.holds() {
        match h.tx_hash {
            None => GAS.release(h.id),
            Some(tx) => schedule_receipt_poll(tx, 0),
        }
    }
}

/// The canister-level preconditions for any registry write: a chain config and
/// a parseable registry address. One definition, used twice on purpose --
/// `registry_publish_record` needs the values, and `require_publish_target`
/// lets a caller check them *before* resolving git state.
fn publish_target() -> Result<(EvmConfig, [u8; 20]), String> {
    let cfg = require_config()?;
    let registry = get_registry().ok_or("no registry address; call evm_set_registry first")?;
    let to = parse_address(&registry)?;
    Ok((cfg, to))
}

/// Assert the canister is configured to publish, without doing any work.
///
/// `crate::provenance` calls this before it walks refs and hashes artifacts, so
/// an unconfigured canister answers "call evm_set_config first" instead of a
/// repo-level error about a deploy config the operator was never missing. It
/// also keeps `evm_registry_publish_site` from inflating and hashing a whole
/// site bundle only to discover there is nowhere to write the result.
pub fn require_publish_target() -> Result<(), String> {
    publish_target().map(|_| ())
}

// --- receipt lookup ----------------------------------------------------------

/// Flattened receipt summary; big integers rendered as decimal strings.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct ReceiptSummary {
    /// "success", "reverted", or "unknown" (pre-Byzantium root-only receipts).
    pub status: String,
    pub block_number: u64,
    pub gas_used: String,
    pub effective_gas_price: String,
    pub contract_address: Option<String>,
}

/// None while the transaction is still pending. A found receipt is also
/// folded into any deploy record with this tx hash (receipt_status), so a
/// manual evm_receipt call reconciles the provenance log the same way the
/// post-broadcast poll does.
pub async fn receipt(tx_hash: String) -> Result<Option<ReceiptSummary>, String> {
    receipt_with(&require_config()?, tx_hash, &Meter::default()).await
}

/// `receipt` on `cfg`'s chain, its outcall counted in `meter`: a send
/// reads the receipts of its stale holds on the chain it signs for, not
/// whichever config is in force when the read comes back.
async fn receipt_with(cfg: &EvmConfig, tx_hash: String, meter: &Meter) -> Result<Option<ReceiptSummary>, String> {
    let receipt: Option<TransactionReceipt> = rpc_call(
        cfg,
        "eth_getTransactionReceipt",
        tx_hash.clone(),
        "eth_getTransactionReceipt",
        meter,
    )
    .await?;
    // A found receipt settles what the transaction held of its payer's
    // gas balance, if it held any; once, as the hold is taken.
    if let Some(r) = &receipt {
        GAS.settle(&tx_hash, r.gas_used, r.effective_gas_price);
        // Only the EOA's transactions the float paid for itself measure the
        // cost per transaction (gas::observe_cost): evm_receipt takes any
        // hash, and a tenant chooses what its own cost.
        if cached_eoa(cfg).is_some_and(|eoa| r.from.eq_ignore_ascii_case(&eoa)) {
            let mined_at = (r.block_number, r.transaction_index);
            crate::gas::observe_cost(cfg.chain_id, &tx_hash, mined_at, r.gas_used.saturating_mul(r.effective_gas_price));
        }
    }
    let summary = receipt.map(|r| ReceiptSummary {
        status: match r.status {
            Some(1) => RECEIPT_SUCCESS.into(),
            Some(_) => RECEIPT_REVERTED.into(),
            None => RECEIPT_UNKNOWN.into(),
        },
        block_number: r.block_number.try_into().unwrap_or(u64::MAX),
        gas_used: r.gas_used.to_string(),
        effective_gas_price: r.effective_gas_price.to_string(),
        contract_address: r.contract_address,
    });
    if let Some(s) = &summary {
        mark_receipt(&tx_hash, &s.status);
    }
    Ok(summary)
}

/// ic-git's float as last read (docs/EVM_GAS.md, section 5), without an
/// outcall: the balance and fee cap the last tenant send or refresh read.
pub fn gas_float() -> Result<crate::gas::GasFloat, String> {
    let cfg = require_config()?;
    let max_fee = crate::gas::last_balance().filter(|b| b.chain_id == cfg.chain_id).map_or(0, |b| b.max_fee);
    crate::gas::float_view(cfg.chain_id, max_fee)
}

/// Read the EOA's balance and the fee cap now, for `gas_float`.
pub async fn gas_float_refresh() -> Result<crate::gas::GasFloat, String> {
    read_float(&require_config()?).await?;
    gas_float()
}

/// The EOA's balance and the fee cap, read now and noted for `gas_float`.
pub async fn read_float(cfg: &EvmConfig) -> Result<crate::gas::BalanceRead, String> {
    let meter = Meter::default();
    let from = eoa_of_pubkey(&public_key(cfg).await?)?;
    let (balance, fee_pair) = futures::future::join(eoa_balance(cfg, &from, &meter), fees(cfg, &meter)).await;
    let read = crate::gas::BalanceRead {
        chain_id: cfg.chain_id,
        address: checksum_address(&from),
        wei: balance?,
        max_fee: fee_pair?.0,
        at_ns: crate::clock::now_ns(),
    };
    crate::gas::note_balance(&read);
    Ok(read)
}

// --- tests -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A hold cut off by an upgrade before its transaction was signed
    /// never went out, and the upgrade gives it back whole.
    /// The balance read is Multicall3's getEthBalance, as Sepolia answers
    /// it (2026-11-23, the ckSepoliaETH minter's address).
    #[test]
    fn the_balance_is_read_through_multicall3() {
        let a: [u8; 20] = hex::decode("1789F79e95324A47c5Fd6693071188e82E9a3558").unwrap().try_into().unwrap();
        assert_eq!(get_eth_balance_call(&a), "0x4d2301cc0000000000000000000000001789f79e95324a47c5fd6693071188e82e9a3558");
        assert_eq!(&keccak256(b"getEthBalance(address)")[..4], &GET_ETH_BALANCE);
        assert_eq!(
            uint_return("0x00000000000000000000000000000000000000000000051191c8f3369ccd2501").unwrap(),
            0x051191c8f3369ccd2501
        );
        assert!(uint_return("0x01").is_err());
        assert!(uint_return(&format!("0x01{}", "00".repeat(31))).unwrap_err().contains("past u128"));
    }

    /// A receipt's sender is checked against the EOA of the cached key,
    /// and only for the key name the config signs with.
    #[test]
    fn the_eoa_is_known_from_the_cached_key_alone() {
        let sk = k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
        let cfg = |key: &str| EvmConfig {
            evm_rpc: "aaaaa-aa".into(),
            key_name: key.into(),
            chain_id: 11155111,
            rpc_urls: vec![],
            fee_fallback: None,
        };
        kv::set_json(PUBKEY_CACHE_KEY, &("cached-eoa-test".to_string(), pk.clone()));
        let eoa = checksum_address(&eoa_of_pubkey(&pk).unwrap());
        assert_eq!(cached_eoa(&cfg("cached-eoa-test")), Some(eoa));
        assert_eq!(cached_eoa(&cfg("another-key")), None, "a key cached for another name is not this one's");
    }

    /// No provider took it: a refusal all but one gave is definite, as the
    /// threshold read had it, whatever the odd one said; anything less, or
    /// two refusals each that common, is not.
    #[test]
    fn a_refusal_all_but_one_gave_is_definite() {
        use SendRawTransactionStatus::{InsufficientFunds, NonceTooHigh, NonceTooLow};
        let timeout = || {
            RpcResult::Err(RpcError::HttpOutcallError(HttpOutcallError::IcError {
                code: RejectionCode::SysTransient,
                message: "timed out".into(),
            }))
        };
        let of = |rs: Vec<RpcResult<SendRawTransactionStatus>>| {
            rs.into_iter().enumerate().map(|(i, r)| (RpcService::Provider(i as u64), r)).collect::<Vec<_>>()
        };
        let three = of(vec![RpcResult::Ok(InsufficientFunds), RpcResult::Ok(InsufficientFunds), timeout()]);
        assert_eq!(agreed_refusal(&three), Some(InsufficientFunds));
        let three = of(vec![RpcResult::Ok(NonceTooLow), timeout(), RpcResult::Ok(NonceTooLow)]);
        assert_eq!(agreed_refusal(&three), Some(NonceTooLow));
        let three = of(vec![RpcResult::Ok(NonceTooLow), RpcResult::Ok(NonceTooHigh), timeout()]);
        assert_eq!(agreed_refusal(&three), None, "one each is not all but one");
        let three = of(vec![RpcResult::Ok(NonceTooHigh), timeout(), timeout()]);
        assert_eq!(agreed_refusal(&three), None);
        let two = of(vec![RpcResult::Ok(NonceTooLow), timeout()]);
        assert_eq!(agreed_refusal(&two), Some(NonceTooLow), "with two providers, one");
        let two = of(vec![RpcResult::Ok(NonceTooLow), RpcResult::Ok(InsufficientFunds)]);
        assert_eq!(agreed_refusal(&two), None, "two refusals that common is neither");
    }

    /// The receipt polls run about 28 minutes, and a hold is stale, to be
    /// looked at again when it decides a send, only once they are done.
    #[test]
    fn a_hold_is_stale_only_past_its_receipt_polls() {
        assert_eq!(receipt_poll_secs(), 15 + 30 + 60 + 120 + 6 * 240);
        assert!(STALE_HOLD_NS > receipt_poll_secs() * 1_000_000_000);
    }

    #[test]
    fn an_upgrade_gives_back_a_hold_that_was_never_signed() {
        let ck = Principal::from_slice(&[8; 29]);
        let who = Principal::from_slice(&[7; 29]);
        crate::gas::credit(&ck, &who, 1_000_000);
        let h = crate::gas::reserve(&who, ck, 21_000, 10).unwrap();
        assert_eq!(crate::gas::account_on(&ck, &who).reserved, h.amount);
        resume_gas_holds();
        let a = crate::gas::account_on(&ck, &who);
        assert_eq!((a.available, a.reserved), (1_000_000, 0));
        assert!(crate::gas::holds().iter().all(|x| x.id != h.id));
    }

    /// The cap is three base fees above the window plus the median tip, the
    /// tip never under 1 gwei; an empty window is an error, not a zero fee.
    #[test]
    fn fee_cap_is_three_base_fees_plus_the_median_tip() {
        let gwei = 1_000_000_000u128;
        let hist = FeeHistory {
            reward: vec![vec![3 * gwei], vec![gwei / 20], vec![gwei], vec![2 * gwei], vec![gwei / 20]],
            gas_used_ratio: vec![0.5; 5],
            oldest_block: 100,
            base_fee_per_gas: vec![10 * gwei; 5].into_iter().chain([12 * gwei]).collect(),
        };
        // Median of 0.05, 0.05, 1, 2, 3 gwei is 1; base after the window is 12.
        assert_eq!(fee_pair(&hist).unwrap(), (36 * gwei + gwei, gwei));
        // A quiet chain (Sepolia's base fee rounds to zero): the floor tip.
        let quiet = FeeHistory {
            reward: vec![vec![0]; 5],
            gas_used_ratio: vec![0.0; 5],
            oldest_block: 100,
            base_fee_per_gas: vec![0; 6],
        };
        assert_eq!(fee_pair(&quiet).unwrap(), (gwei, gwei));
        let empty = FeeHistory {
            reward: vec![],
            gas_used_ratio: vec![],
            oldest_block: 0,
            base_fee_per_gas: vec![],
        };
        assert!(fee_pair(&empty).is_err());
    }

    /// A deploy's gas limit has a floor and a ceiling: the EOA is shared,
    /// and the limit is the tenant's to set.
    #[test]
    fn a_deploy_gas_limit_is_bounded_both_ways() {
        set_config("aaaaa-aa".into(), "k".into(), 11155111, vec![]).unwrap();
        assert!(require_deploy_target(52_999).unwrap_err().contains("53k floor"));
        assert_eq!(require_deploy_target(53_000), Ok(()));
        assert_eq!(require_deploy_target(MAX_DEPLOY_GAS), Ok(()));
        assert!(require_deploy_target(MAX_DEPLOY_GAS + 1).unwrap_err().contains("above the 10000000"));
        assert!(require_deploy_target(u64::MAX).is_err());
        // A registry write's own limit is within what a deploy may have.
        const { assert!(REGISTRY_SET_GAS <= MAX_DEPLOY_GAS) };
    }

    /// A config stored before the fallback existed loads with none; the
    /// fallback converts to wei; its bounds hold.
    #[test]
    fn fee_fallback_loads_absent_converts_and_is_bounded() {
        let old: EvmConfig = serde_json::from_str(
            r#"{"evm_rpc":"aaaaa-aa","key_name":"k","chain_id":11155111,"rpc_urls":[]}"#,
        )
        .unwrap();
        assert_eq!(old.fee_fallback, None);
        let f = FeeFallback { max_fee_gwei: 50, tip_gwei: 2 };
        assert_eq!(fallback_fees(&f), (50_000_000_000, 2_000_000_000));
        set_config("aaaaa-aa".into(), "k".into(), 11155111, vec![]).unwrap();
        assert!(set_fee_fallback(Some(FeeFallback { max_fee_gwei: 0, tip_gwei: 1 })).is_err());
        assert!(set_fee_fallback(Some(FeeFallback { max_fee_gwei: 5, tip_gwei: 6 })).is_err());
        set_fee_fallback(Some(f.clone())).unwrap();
        assert_eq!(get_config().unwrap().fee_fallback, Some(f.clone()));
        // Kept across a change of config, cleared only on purpose.
        set_config("aaaaa-aa".into(), "k2".into(), 11155111, vec![]).unwrap();
        assert_eq!(get_config().unwrap().fee_fallback, Some(f));
        set_fee_fallback(None).unwrap();
        assert_eq!(get_config().unwrap().fee_fallback, None);
    }

    #[test]
    fn nonce_is_max_of_confirmed_and_stored_for_same_chain_and_eoa() {
        let stored = NextNonce {
            chain_id: 1,
            from: "0xA".into(),
            next: 10,
        };
        // Sent but unmined: the stored value wins over the confirmed count.
        assert_eq!(choose_nonce(Some(&stored), 1, "0xA", 8), 10);
        // Mined past the store (sends from elsewhere): the chain wins.
        assert_eq!(choose_nonce(Some(&stored), 1, "0xA", 12), 12);
        // Another chain or EOA ignores the store.
        assert_eq!(choose_nonce(Some(&stored), 5, "0xA", 3), 3);
        assert_eq!(choose_nonce(Some(&stored), 1, "0xB", 3), 3);
        assert_eq!(choose_nonce(None, 1, "0xA", 3), 3);
    }

    /// The store lives in stable memory (the META map), so it round-trips
    /// through kv, and only the operator reset clears it.
    #[test]
    fn next_nonce_is_stored_and_reset_by_operator() {
        reset_next_nonce();
        assert_eq!(next_nonce(), None);
        store_next_nonce(11155111, "0xA", 7);
        assert_eq!(
            stored_next_nonce(),
            Ok(Some(NextNonce {
                chain_id: 11155111,
                from: "0xA".into(),
                next: 7
            }))
        );
        assert_eq!(next_nonce(), Some(7));
        reset_next_nonce();
        assert_eq!(next_nonce(), None);
    }

    #[test]
    fn only_transient_read_failures_are_retried() {
        let ic = |code| {
            MultiResult::<u128>::Consistent(RpcResult::Err(RpcError::HttpOutcallError(
                HttpOutcallError::IcError {
                    code,
                    message: "No consensus could be reached".into(),
                },
            )))
        };
        assert!(ic(RejectionCode::SysTransient).is_transient());
        assert!(!ic(RejectionCode::SysFatal).is_transient());
        assert!(!ic(RejectionCode::CanisterReject).is_transient());
        assert!(!MultiResult::<u128>::Consistent(RpcResult::Ok(1)).is_transient());
        let json = MultiResult::<u128>::Consistent(RpcResult::Err(RpcError::JsonRpcError(
            JsonRpcError {
                code: -32000,
                message: "bad".into(),
            },
        )));
        assert!(!json.is_transient());
        assert!(MultiResult::<u128>::Inconsistent(vec![]).is_transient());
        let http = |status| {
            MultiResult::<u128>::Consistent(RpcResult::Err(RpcError::HttpOutcallError(
                HttpOutcallError::InvalidHttpJsonRpcResponse {
                    status,
                    body: String::new(),
                    parsing_error: None,
                },
            )))
        };
        assert!(http(429).is_transient());
        assert!(http(500).is_transient());
        assert!(http(503).is_transient());
        assert!(!http(400).is_transient());
        assert!(!http(404).is_transient());
    }

    /// Init code no chain would take is refused before anything is read,
    /// signed or sent: the whole charge comes back, no nonce is reserved,
    /// and nothing is logged as possibly live.
    #[test]
    fn init_code_past_the_chains_limit_is_refused_before_it_is_signed() {
        assert!(check_initcode(&[]).is_err());
        assert!(check_initcode(&vec![0x60; MAX_INITCODE]).is_ok());
        assert!(check_initcode(&vec![0x60; MAX_INITCODE + 1]).is_err());

        set_config("aaaaa-aa".into(), "k".into(), 11155111, vec![]).unwrap();
        let logged = history_of("big").len();
        let e = futures::executor::block_on(deploy_bytecode("big".into(), vec![0x60; 3 << 20], 1_000_000, "c".into(), None)).unwrap_err();
        assert!(e.message.contains("EIP-3860") && e.message.contains("3145728 bytes"), "{}", e.message);
        assert!(!e.maybe_sent && e.tx.is_none());
        assert_eq!(e.refundable(50), 50, "nothing was spent");
        assert_eq!(next_nonce(), None, "no nonce is reserved");
        assert_eq!(history_of("big").len(), logged, "and nothing is logged as possibly live");
    }

    /// Which broadcast failures leave the transaction possibly held by a
    /// provider (keep the whole charge) and which are definite refusals.
    #[test]
    fn broadcast_failures_classified_by_whether_a_provider_may_hold_the_tx() {
        let http = |status| {
            RpcError::HttpOutcallError(HttpOutcallError::InvalidHttpJsonRpcResponse {
                status,
                body: String::new(),
                parsing_error: None,
            })
        };
        assert!(!http(429).may_have_sent());
        assert!(http(502).may_have_sent());
        assert!(RpcError::HttpOutcallError(HttpOutcallError::IcError {
            code: RejectionCode::SysTransient,
            message: "No consensus could be reached".into(),
        })
        .may_have_sent());
        assert!(!RpcError::JsonRpcError(JsonRpcError {
            code: -32000,
            message: "replacement transaction underpriced".into(),
        })
        .may_have_sent());
        assert!(!RpcError::ProviderError(ProviderError::NoPermission).may_have_sent());
        assert!(!RpcError::ValidationError(ValidationError::Custom("x".into())).may_have_sent());
    }

    #[test]
    fn refund_is_price_less_outcalls_unless_the_tx_may_be_out() {
        let price = 50_000_000_000;
        assert_eq!(SendError::before("no config".into()).refundable(price), price);
        let signed = SendError {
            message: "eth_sendRawTransaction: InsufficientFunds".into(),
            maybe_sent: false,
            spent: 36_000_000_000,
            tx: None,
        };
        assert_eq!(signed.refundable(price), 14_000_000_000);
        let over = SendError {
            spent: price + 1,
            ..signed
        };
        assert_eq!(over.refundable(price), 0);
        let ambiguous = SendError {
            message: "eth_sendRawTransaction: lost consensus".into(),
            maybe_sent: true,
            spent: 1,
            tx: None,
        };
        assert_eq!(ambiguous.refundable(price), 0);
    }

    #[test]
    fn meter_sums_attached_cycles() {
        let m = Meter::default();
        m.add(RPC_CYCLES);
        m.add(RPC_CYCLES);
        m.add(SIGN_CYCLES);
        assert_eq!(m.get() as u128, 2 * RPC_CYCLES + SIGN_CYCLES);
        m.add(u128::MAX);
        assert_eq!(m.get(), u64::MAX);
    }

    fn rlp_bytes(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        rlp::bytes(&mut out, b);
        out
    }

    #[test]
    fn rlp_vectors() {
        // Canonical vectors from the Ethereum wiki RLP page.
        assert_eq!(rlp_bytes(b"dog"), hex::decode("83646f67").unwrap());
        assert_eq!(rlp_bytes(b""), vec![0x80]);
        assert_eq!(rlp_bytes(&[0x0f]), vec![0x0f]);
        assert_eq!(rlp_bytes(&[0x04, 0x00]), hex::decode("820400").unwrap());

        let mut cat_dog = Vec::new();
        rlp::bytes(&mut cat_dog, b"cat");
        rlp::bytes(&mut cat_dog, b"dog");
        assert_eq!(
            rlp::list(&cat_dog),
            hex::decode("c88363617483646f67").unwrap()
        );

        let mut zero = Vec::new();
        rlp::uint(&mut zero, 0);
        assert_eq!(zero, vec![0x80]);

        // 56-byte string crosses into the long form.
        let long = [0x61u8; 56];
        let enc = rlp_bytes(&long);
        assert_eq!(&enc[..2], &[0xb8, 56]);
        assert_eq!(&enc[2..], &long[..]);
    }

    #[test]
    fn eoa_of_generator_point() {
        // privkey = 1 => pubkey = G => the well-known address below.
        let g = hex::decode(
            "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
             483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        )
        .unwrap();
        let addr = eoa_of_pubkey(&g).unwrap();
        assert_eq!(
            checksum_address(&addr),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
        // Same answer from the compressed form.
        let compressed = hex::decode(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap();
        assert_eq!(eoa_of_pubkey(&compressed).unwrap(), addr);
    }

    #[test]
    fn eip55_checksum_vector() {
        // Vector from EIP-55.
        let addr: [u8; 20] = hex::decode("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            checksum_address(&addr),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
    }

    #[test]
    fn create_address_vector() {
        // Canonical vector: sender 0x6ac7ea..., nonce 0.
        let sender: [u8; 20] = hex::decode("6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(create_address(&sender, 0)),
            "cd234a471b72ba2f1ccf0a70fcaba648a5eecd8d"
        );
        assert_eq!(
            hex::encode(create_address(&sender, 1)),
            "343c43a37d37dff08ae8c4a11544c718abb4fcf8"
        );
    }

    /// Sign a fixed transaction with a local k256 key and check the whole
    /// pipeline end to end: parity recovery succeeds, and the raw transaction
    /// round-trips through an independent decode of its signature fields.
    #[test]
    fn sign_and_recover_roundtrip() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};

        let sk = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
        let pk_sec1 = sk.verifying_key().to_encoded_point(true);
        let tx = Tx {
            chain_id: 11155111,
            nonce: 7,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 21_000,
            to: Some([0x11; 20]),
            value: 1_000_000_000_000_000,
            data: vec![],
        };
        let sighash = tx.signature_hash();
        let sig: Signature = sk.sign_prehash(&sighash).unwrap();
        let sig64: [u8; 64] = sig.to_bytes().into();

        let (parity, r, s) = recover_parity(pk_sec1.as_bytes(), &sighash, &sig64).unwrap();
        assert!(parity < 2);
        // s must be in the low half-order (EIP-2).
        let s_scalar = k256::ecdsa::Signature::from_scalars(r, s).unwrap();
        assert!(s_scalar.normalize_s().is_none());

        let raw = tx.raw_signed(parity, &r, &s);
        assert_eq!(raw[0], 0x02);
        // The signed body must extend the unsigned field list: same fields,
        // three more items, strictly longer.
        assert!(raw.len() > rlp::list(&tx.payload()).len() + 2);
    }

    /// Records written before repo/ok/message existed must still load, with
    /// the success-only history of that era reflected in the defaults.
    #[test]
    fn old_deploy_records_still_load() {
        let old = r#"{"commit":"abc","chain_id":11155111,"contract_address":"0x1",
            "tx_hash":"0x2","nonce":3,"bytecode_sha256":"d","bytecode_len":4,"at_ns":5}"#;
        let rec: EvmDeployRecord = serde_json::from_str(old).unwrap();
        assert_eq!(rec.repo, "");
        assert!(rec.ok);
        assert_eq!(rec.message, "");
        assert_eq!(rec.receipt_status, "");
        assert_eq!(rec.nonce, 3);
    }

    #[test]
    fn deploy_log_caps_per_repo() {
        let rec = |repo: &str, nonce: u64| EvmDeployRecord {
            repo: repo.into(),
            commit: String::new(),
            chain_id: 1,
            contract_address: String::new(),
            tx_hash: String::new(),
            nonce,
            bytecode_sha256: String::new(),
            bytecode_len: 0,
            ok: true,
            message: String::new(),
            receipt_status: String::new(),
            at_ns: 0,
        };
        record(rec("quiet", 0)).unwrap();
        for n in 0..(MAX_LOG as u64 + 5) {
            record(rec("chatty", n)).unwrap();
        }
        let chatty = history_of("chatty");
        assert_eq!(chatty.len(), MAX_LOG);
        assert_eq!(chatty[0].nonce, 5); // oldest five dropped
        assert_eq!(history_of("quiet").len(), 1);
    }

    fn logged(repo: &str, commit: &str, tx_hash: &str, at_ns: u64) -> EvmDeployRecord {
        EvmDeployRecord {
            repo: repo.into(),
            commit: commit.into(),
            chain_id: 1,
            contract_address: String::new(),
            tx_hash: tx_hash.into(),
            nonce: 0,
            bytecode_sha256: String::new(),
            bytecode_len: 0,
            ok: true,
            message: String::new(),
            receipt_status: String::new(),
            at_ns,
        }
    }

    /// The log from before it was split is read where a repo has no value
    /// of its own, and a repo's first write moves its records out of it:
    /// nothing is lost, nothing is counted twice, and the old value goes
    /// when its last repo has left it.
    #[test]
    fn the_old_log_is_read_until_each_repo_has_its_own() {
        kv::set_json(LOG_KEY, &vec![logged("old-a", "c1", "0xa1", 1), logged("old-b", "c1", "0xb1", 2), logged("old-a", "c2", "0xa2", 3)]);
        assert_eq!(history_of("old-a").len(), 2);
        assert!(latest_deploy("old-b", "c1").is_some());
        assert!(latest_deploy("old-b", "c2").is_none(), "another repo's commit is not this one's");
        assert_eq!(history(None).iter().filter(|r| r.repo.starts_with("old-")).count(), 3);
        // A receipt for a record still in the old log finds it by its hash.
        mark_receipt("0xA2", RECEIPT_REVERTED);
        assert!(latest_deploy("old-a", "c2").is_none());
        assert_eq!(history_of("old-a").len(), 2, "moved whole, not copied");
        assert_eq!(read_legacy().unwrap().iter().map(|r| r.repo.as_str()).collect::<Vec<_>>(), vec!["old-b"]);
        // A deploy moves the other, and the old value is gone.
        record(logged("old-b", "c2", "0xb2", 4)).unwrap();
        assert_eq!(history_of("old-b").iter().map(|r| r.commit.as_str()).collect::<Vec<_>>(), vec!["c1", "c2"]);
        assert!(kv::get_bytes(LOG_KEY).is_none());
        assert_eq!(history(None).iter().filter(|r| r.repo.starts_with("old-")).count(), 4);
        // And a receipt for a new record goes by what its hash is filed under.
        mark_receipt("0xB2", RECEIPT_SUCCESS);
        assert_eq!(history_of("old-b")[1].receipt_status, RECEIPT_SUCCESS);
        // A record moved out of the old log is filed too: its receipt, come
        // after the move, still reaches it, a revert included.
        assert_eq!(kv::get_json::<String>(&tx_key("0xa1")).as_deref(), Some("old-a"));
        mark_receipt("0xA1", RECEIPT_REVERTED);
        assert!(latest_deploy("old-a", "c1").is_none(), "moved by a receipt, then reverted");
        mark_receipt("0xB1", RECEIPT_REVERTED);
        assert!(latest_deploy("old-b", "c1").is_none(), "moved by a deploy, then reverted");
    }

    /// With no repo named the history is the newest across all of them and
    /// has an end; what a repo's log drops, it stops filing.
    #[test]
    fn the_history_across_repos_is_bounded() {
        for n in 0..(MAX_LOG as u64 + 3) {
            record(logged("many-a", "c", &format!("0xaa{n:04x}"), 1_000 + n)).unwrap();
        }
        record(logged("many-b", "c", "0xbb", 5_000)).unwrap();
        let all = history(None);
        assert_eq!(all.len(), MAX_HISTORY);
        assert_eq!(all.last().unwrap().repo, "many-b", "oldest first, so the newest is last");
        assert_eq!(history(Some("many-a")).len(), MAX_LOG);
        assert!(kv::get_json::<String>(&tx_key("0xaa0000")).is_none(), "a dropped record's hash is filed no longer");
        assert_eq!(kv::get_json::<String>(&tx_key("0xAA0003")).as_deref(), Some("many-a"));
    }

    /// An undecodable deploy log must stop a deploy BEFORE it broadcasts, and
    /// must not be silently replaced by an empty one.
    ///
    /// Both halves matter and they fail in opposite directions. Overwriting
    /// destroys every prior deploy's provenance; broadcasting first and failing
    /// to record leaves a paid, live contract that `latest_deploy` cannot see,
    /// so the push path's same-commit dedupe goes blind and every retry deploys
    /// it again. `preflight_log` is what makes the deploy fail closed while the
    /// gas is still unspent.
    #[test]
    fn corrupt_deploy_log_blocks_deploy_and_survives_intact() {
        kv::set_json(&log_key("r"), &"not a deploy log at all".to_string());

        assert!(
            preflight_log("r").is_err(),
            "preflight must refuse before any broadcast"
        );
        assert!(preflight_log("another").is_ok(), "and it is this repo's log alone that stops");
        let err = record(EvmDeployRecord {
            repo: "r".into(),
            commit: "c".into(),
            chain_id: 1,
            contract_address: String::new(),
            tx_hash: "0x01".into(),
            nonce: 0,
            bytecode_sha256: String::new(),
            bytecode_len: 0,
            ok: true,
            message: String::new(),
            receipt_status: String::new(),
            at_ns: 0,
        });
        assert!(err.is_err(), "record must propagate, not swallow");

        // The original bytes are still there: nothing was clobbered.
        let raw: String = kv::get_json(&log_key("r")).expect("original value intact");
        assert_eq!(raw, "not a deploy log at all");
        kv::remove(&log_key("r"));
    }

    /// A reverted receipt (folded case-insensitively by tx hash) must
    /// disqualify a record from the push path's dedupe lookup.
    #[test]
    fn receipt_fold_disqualifies_dedupe() {
        record(EvmDeployRecord {
            repo: "r".into(),
            commit: "c".into(),
            chain_id: 1,
            contract_address: String::new(),
            tx_hash: "0xABCD".into(),
            nonce: 0,
            bytecode_sha256: String::new(),
            bytecode_len: 0,
            ok: true,
            message: String::new(),
            receipt_status: String::new(),
            at_ns: 0,
        })
        .unwrap();
        assert!(latest_deploy("r", "c").is_some());
        mark_receipt("0xabcd", "success");
        assert!(latest_deploy("r", "c").is_some());
        mark_receipt("0xABcd", "reverted");
        assert!(latest_deploy("r", "c").is_none());
    }

    /// A failed deploy with a tx hash had an unknown broadcast outcome and may
    /// be live, so it blocks a same-commit redeploy until a receipt shows it
    /// reverted. A definite failure logs no hash and blocks nothing.
    #[test]
    fn unknown_outcome_deploy_blocks_redeploy_until_reverted() {
        let rec = |commit: &str, tx_hash: &str| EvmDeployRecord {
            repo: "r-unknown".into(),
            commit: commit.into(),
            chain_id: 1,
            contract_address: String::new(),
            tx_hash: tx_hash.into(),
            nonce: 0,
            bytecode_sha256: String::new(),
            bytecode_len: 0,
            ok: false,
            message: String::new(),
            receipt_status: String::new(),
            at_ns: 0,
        };
        record(rec("definite", "")).unwrap();
        assert!(latest_deploy("r-unknown", "definite").is_none());
        record(rec("unknown", "0xFEED")).unwrap();
        assert!(latest_deploy("r-unknown", "unknown").is_some());
        mark_receipt("0xfeed", RECEIPT_SUCCESS);
        assert!(latest_deploy("r-unknown", "unknown").is_some());
        mark_receipt("0xfeed", RECEIPT_REVERTED);
        assert!(latest_deploy("r-unknown", "unknown").is_none());
    }

    #[test]
    fn abi_set_layout() {
        let commit = [0xaa; 20];
        let bundle = [0xbb; 32];
        let enc = abi_encode_set("evm-demo", &commit, &bundle);
        // selector + 3 head words + length word + 1 padded data word
        assert_eq!(enc.len(), 4 + 32 * 5);
        assert_eq!(enc[4..36], {
            let mut w = [0u8; 32];
            w[31] = 0x60;
            w
        });
        assert_eq!(&enc[36..56], &commit); // bytes20 left-aligned
        assert_eq!(&enc[56..68], &[0u8; 12]); // right padding
        assert_eq!(&enc[68..100], &bundle);
        assert_eq!(enc[100..132].last(), Some(&8)); // len("evm-demo")
        assert_eq!(&enc[132..140], b"evm-demo");
        assert_eq!(&enc[140..164], &[0u8; 24]); // pad to word
    }

    #[test]
    fn create_tx_encodes_empty_to() {
        let tx = Tx {
            chain_id: 1,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2,
            gas_limit: 100_000,
            to: None,
            value: 0,
            data: vec![0x60, 0x00],
        };
        let payload = rlp::list(&tx.payload());
        // `to` must appear as the empty string 0x80, not as 20 zero bytes.
        assert!(payload.windows(2).any(|w| w == [0x80, 0x80]));
    }
}
