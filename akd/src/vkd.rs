//! AKD behind the [`vkd`] traits (feature `vkd`): [`AkdVkd`] implements
//! [`VkdServer`] and [`AkdScheme`] implements [`VkdScheme`], for any AKD
//! [`Configuration`].
//!
//! Proofs are encoded with bincode, the encoding the original AKD benchmark
//! used to report sizes.

use std::time::Duration;

use std::marker::PhantomData;

use async_trait::async_trait;
use vkd::wire::{Reader, Writer};
use vkd::{Label, Result, Value, VkdError, VkdScheme, VkdServer, Wire};

use crate::append_only_zks::AzksParallelismConfig;
use crate::ecvrf::{HardCodedAkdVRF, VRFKeyStorage};
use crate::storage::manager::StorageManager;
use crate::storage::memory::AsyncInMemoryDatabase;
use crate::storage::Database;
use crate::{
    AkdLabel, AkdValue, AppendOnlyProof, Configuration, Digest, Directory, HistoryParams,
    HistoryProof, LookupProof,
};

fn dir_err(e: impl std::fmt::Display) -> VkdError {
    VkdError::Directory(e.to_string())
}

fn bincode_wire<T: serde::Serialize>(t: &T) -> Vec<u8> {
    bincode::serialize(t).expect("bincode serialization of an AKD proof")
}

fn bincode_read<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T> {
    bincode::deserialize(b).map_err(|e| VkdError::Decode(e.to_string()))
}

/// AKD's commitment: the epoch and the root hash of the append-only tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AkdCommitment {
    /// Epoch.
    pub epoch: u64,
    /// Root hash.
    pub root: Digest,
}

impl Wire for AkdCommitment {
    fn to_wire(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.epoch).bytes(&self.root);
        w.0
    }
    fn from_wire(b: &[u8]) -> Result<Self> {
        let mut r = Reader(b);
        let epoch = r.u64()?;
        let root = <[u8; 32]>::from_wire(r.bytes()?)?;
        r.finish()?;
        Ok(Self { epoch, root })
    }
}

/// `Directory::lookup` proof.
#[derive(Clone)]
pub struct AkdLookupProof(pub LookupProof);

impl Wire for AkdLookupProof {
    fn to_wire(&self) -> Vec<u8> {
        bincode_wire(&self.0)
    }
    fn from_wire(b: &[u8]) -> Result<Self> {
        Ok(Self(bincode_read(b)?))
    }
}

/// `Directory::key_history` proof, with the parameters it was requested
/// with (the verifier needs them).
#[derive(Clone)]
pub struct AkdHistoryProof {
    /// Requested history.
    pub params: HistoryParams,
    /// The proof.
    pub proof: HistoryProof,
}

impl Wire for AkdHistoryProof {
    fn to_wire(&self) -> Vec<u8> {
        let mut w = Writer::new();
        write_history_params(&mut w, self.params);
        w.bytes(&bincode_wire(&self.proof));
        w.0
    }
    fn from_wire(b: &[u8]) -> Result<Self> {
        let mut r = Reader(b);
        let params = read_history_params(&mut r)?;
        let proof = bincode_read(r.bytes()?)?;
        r.finish()?;
        Ok(Self { params, proof })
    }
}

fn write_history_params(w: &mut Writer, p: HistoryParams) {
    match p {
        HistoryParams::Complete => w.u64(0),
        HistoryParams::MostRecent(n) => w.u64(n as u64 + 1),
    };
}

fn read_history_params(r: &mut Reader<'_>) -> Result<HistoryParams> {
    Ok(match r.u64()? {
        0 => HistoryParams::Complete,
        n => HistoryParams::MostRecent((n - 1) as usize),
    })
}

/// A history query: [`HistoryParams`] (defined in `akd_core`) with a
/// [`Wire`] encoding.
#[derive(Clone, Copy, Debug)]
pub struct AkdHistoryParams(pub HistoryParams);

impl From<HistoryParams> for AkdHistoryParams {
    fn from(p: HistoryParams) -> Self {
        Self(p)
    }
}

impl Wire for AkdHistoryParams {
    fn to_wire(&self) -> Vec<u8> {
        let mut w = Writer::new();
        write_history_params(&mut w, self.0);
        w.0
    }
    fn from_wire(b: &[u8]) -> Result<Self> {
        let mut r = Reader(b);
        let p = read_history_params(&mut r)?;
        r.finish()?;
        Ok(Self(p))
    }
}

/// `Directory::audit` proof for one epoch.
#[derive(Clone)]
pub struct AkdAuditProof(pub AppendOnlyProof);

impl Wire for AkdAuditProof {
    fn to_wire(&self) -> Vec<u8> {
        bincode_wire(&self.0)
    }
    fn from_wire(b: &[u8]) -> Result<Self> {
        Ok(Self(bincode_read(b)?))
    }
}

/// AKD's verifiers for configuration `TC`. Public parameters are the VRF
/// public key bytes.
pub struct AkdScheme<TC>(PhantomData<fn() -> TC>);

#[async_trait]
impl<TC: Configuration> VkdScheme for AkdScheme<TC> {
    type Commitment = AkdCommitment;
    type PublicParams = Vec<u8>;
    type LookupProof = AkdLookupProof;
    type HistoryParams = AkdHistoryParams;
    type HistoryProof = AkdHistoryProof;
    type AuditProof = AkdAuditProof;
    type AuditorState = ();

    fn commitment_epoch(c: &AkdCommitment) -> u64 {
        c.epoch
    }

    fn new_auditor_state(_: &Vec<u8>, _: &AkdCommitment) {}

    fn verify_lookup(
        vrf_pk: &Vec<u8>,
        c: &AkdCommitment,
        label: &[u8],
        p: &AkdLookupProof,
    ) -> Result<Value> {
        let r = crate::client::lookup_verify::<TC>(
            vrf_pk,
            c.root,
            c.epoch,
            AkdLabel(label.to_vec()),
            p.0.clone(),
        )
        .map_err(|e| VkdError::verify(e.to_string()))?;
        Ok(r.value.0)
    }

    /// AKD history proofs verify against the current root only.
    fn history_epochs(_: &AkdHistoryProof, current: u64) -> Vec<u64> {
        vec![current]
    }

    fn verify_history(
        vrf_pk: &Vec<u8>,
        cs: &[AkdCommitment],
        label: &[u8],
        requested: &AkdHistoryParams,
        p: &AkdHistoryProof,
    ) -> Result<()> {
        // `HistoryParams` has no `PartialEq`; compare encodings.
        if requested.to_wire() != AkdHistoryParams(p.params).to_wire() {
            return Err(VkdError::verify(format!(
                "history proof is for {:?}, requested {:?}",
                p.params, requested
            )));
        }
        let c = cs.last().ok_or_else(|| VkdError::verify("no commitment"))?;
        crate::client::key_history_verify::<TC>(
            vrf_pk,
            c.root,
            c.epoch,
            AkdLabel(label.to_vec()),
            p.proof.clone(),
            crate::HistoryVerificationParams::Default {
                history_params: p.params,
            },
        )
        .map_err(|e| VkdError::verify(e.to_string()))?;
        Ok(())
    }

    async fn verify_audit(
        _: &Vec<u8>,
        _: &mut (),
        prev: &AkdCommitment,
        next: &AkdCommitment,
        p: &AkdAuditProof,
    ) -> Result<()> {
        if p.0.epochs != [prev.epoch] {
            return Err(VkdError::verify(format!(
                "audit proof covers epochs {:?}",
                p.0.epochs
            )));
        }
        crate::auditor::audit_verify::<TC>(vec![prev.root, next.root], p.0.clone())
            .await
            .map_err(|e| VkdError::verify(e.to_string()))
    }
}

/// A [`Directory`] with configuration `TC`, over storage `S`, with VRF key
/// `V`.
pub struct AkdVkd<TC: Configuration, S: Database + 'static, V: VRFKeyStorage + 'static> {
    dir: Directory<TC, S, V>,
    vrf_pk: Vec<u8>,
}

impl<TC: Configuration, S: Database + 'static, V: VRFKeyStorage + 'static> AkdVkd<TC, S, V> {
    /// Opens (or creates) a directory over `storage`.
    pub async fn new(storage: StorageManager<S>, vrf: V) -> Result<Self> {
        let dir = Directory::<TC, _, _>::new(storage, vrf, AzksParallelismConfig::default())
            .await
            .map_err(dir_err)?;
        let vrf_pk = dir
            .get_public_key()
            .await
            .map_err(dir_err)?
            .as_bytes()
            .to_vec();
        Ok(Self { dir, vrf_pk })
    }

    /// The underlying directory.
    pub fn directory(&self) -> &Directory<TC, S, V> {
        &self.dir
    }
}

impl<TC: Configuration> AkdVkd<TC, AsyncInMemoryDatabase, HardCodedAkdVRF> {
    /// An in-memory directory with AKD's fixed test VRF key and the same cache
    /// settings as the original AKD benchmark.
    pub async fn in_memory() -> Result<Self> {
        let storage = StorageManager::new(
            AsyncInMemoryDatabase::new(),
            Some(Duration::from_secs(10 * 60)),
            None,
            Some(Duration::from_secs(15)),
        );
        Self::new(storage, HardCodedAkdVRF {}).await
    }
}

#[async_trait]
impl<TC: Configuration, S: Database + 'static, V: VRFKeyStorage + 'static> VkdServer
    for AkdVkd<TC, S, V>
{
    type Scheme = AkdScheme<TC>;

    fn public_params(&self) -> Vec<u8> {
        self.vrf_pk.clone()
    }

    async fn publish(&self, updates: Vec<(Label, Value)>) -> Result<AkdCommitment> {
        let updates = updates
            .into_iter()
            .map(|(l, v)| (AkdLabel(l), AkdValue(v)))
            .collect();
        // Every publish is an epoch, even an empty one (vkd requires it).
        let h = self.dir.publish_advancing(updates).await.map_err(dir_err)?;
        Ok(AkdCommitment {
            epoch: h.epoch(),
            root: h.hash(),
        })
    }

    async fn commitment(&self) -> Result<AkdCommitment> {
        let h = self.dir.get_epoch_hash().await.map_err(dir_err)?;
        Ok(AkdCommitment {
            epoch: h.epoch(),
            root: h.hash(),
        })
    }

    async fn lookup(&self, label: &[u8]) -> Result<AkdLookupProof> {
        let (p, _) = self
            .dir
            .lookup(AkdLabel(label.to_vec()))
            .await
            .map_err(dir_err)?;
        Ok(AkdLookupProof(p))
    }

    async fn history(&self, label: &[u8], params: &AkdHistoryParams) -> Result<AkdHistoryProof> {
        let (p, _) = self
            .dir
            .key_history(&AkdLabel(label.to_vec()), params.0)
            .await
            .map_err(dir_err)?;
        Ok(AkdHistoryProof {
            params: params.0,
            proof: p,
        })
    }

    async fn audit(&self, prev_epoch: u64) -> Result<AkdAuditProof> {
        Ok(AkdAuditProof(
            self.dir
                .audit(prev_epoch, prev_epoch + 1)
                .await
                .map_err(dir_err)?,
        ))
    }
}
