//! AKD through the `vkd` traits: lookups, history and audits verify, and a
//! proof does not transfer to another label.
#![cfg(all(feature = "vkd", feature = "whatsapp_v1"))]

use akd::vkd::AkdVkd;
use akd::{HistoryParams, WhatsAppV1Configuration};
use vkd::{VkdScheme, VkdServer, Wire};

type AkdScheme = akd::vkd::AkdScheme<WhatsAppV1Configuration>;

#[tokio::test]
async fn akd_through_the_traits() {
    let dir = AkdVkd::<WhatsAppV1Configuration, _, _>::in_memory()
        .await
        .unwrap();
    let pp = dir.public_params();
    let c0 = dir.commitment().await.unwrap();
    let label = |i: u32| format!("user-{i}").into_bytes();
    let mut commitments = vec![c0];
    for (round, range) in [(0u32, 0..8u32), (1, 0..2)] {
        let c = dir
            .publish(
                range
                    .map(|i| (label(i), format!("v{round}-{i}").into_bytes()))
                    .collect(),
            )
            .await
            .unwrap();
        assert_eq!(AkdScheme::commitment_epoch(&c), round as u64 + 1);
        commitments.push(c);
    }
    let now = commitments.last().unwrap();

    let p = dir.lookup(&label(1)).await.unwrap();
    let p = <AkdScheme as VkdScheme>::LookupProof::from_wire(&p.to_wire()).unwrap();
    assert_eq!(
        AkdScheme::verify_lookup(&pp, now, &label(1), &p).unwrap(),
        b"v1-1"
    );
    assert!(AkdScheme::verify_lookup(&pp, now, &label(2), &p).is_err());

    let params = HistoryParams::Complete.into();
    let h = dir.history(&label(0), &params).await.unwrap();
    let epochs = AkdScheme::history_epochs(&h, now.epoch);
    let cs: Vec<_> = epochs
        .iter()
        .map(|&e| commitments[e as usize].clone())
        .collect();
    AkdScheme::verify_history(&pp, &cs, &label(0), &params, &h).unwrap();

    // AKD's audit is stateless: its auditor state is `()`.
    AkdScheme::new_auditor_state(&pp, &commitments[0]);
    for e in 0..2 {
        let proof = dir.audit(e).await.unwrap();
        AkdScheme::verify_audit(
            &pp,
            &mut (),
            &commitments[e as usize],
            &commitments[e as usize + 1],
            &proof,
        )
        .await
        .unwrap();
    }
}

/// Every publish is an epoch, even with nothing to insert: lookups,
/// history and audits verify across the empty epochs.
#[tokio::test]
async fn empty_publishes_advance_the_epoch() {
    let dir = AkdVkd::<WhatsAppV1Configuration, _, _>::in_memory()
        .await
        .unwrap();
    let pp = dir.public_params();
    let label = |i: u32| format!("user-{i}").into_bytes();
    let mut commitments = vec![dir.commitment().await.unwrap()];
    let batches: Vec<Vec<(Vec<u8>, Vec<u8>)>> = vec![
        vec![],
        (0..4).map(|i| (label(i), b"v0".to_vec())).collect(),
        vec![],
        // Re-publishing a value the directory already holds.
        vec![(label(0), b"v0".to_vec())],
        vec![(label(1), b"v1".to_vec())],
        vec![],
    ];
    for (i, b) in batches.into_iter().enumerate() {
        let c = dir.publish(b).await.unwrap();
        assert_eq!(AkdScheme::commitment_epoch(&c), i as u64 + 1);
        commitments.push(c);
    }
    let now = commitments.last().unwrap();
    let p = dir.lookup(&label(1)).await.unwrap();
    assert_eq!(
        AkdScheme::verify_lookup(&pp, now, &label(1), &p).unwrap(),
        b"v1"
    );
    let params = HistoryParams::Complete.into();
    let h = dir.history(&label(1), &params).await.unwrap();
    let cs: Vec<_> = AkdScheme::history_epochs(&h, now.epoch)
        .iter()
        .map(|&e| commitments[e as usize].clone())
        .collect();
    AkdScheme::verify_history(&pp, &cs, &label(1), &params, &h).unwrap();
    for e in 0..commitments.len() - 1 {
        let proof = dir.audit(e as u64).await.unwrap();
        AkdScheme::verify_audit(&pp, &mut (), &commitments[e], &commitments[e + 1], &proof)
            .await
            .unwrap_or_else(|err| panic!("audit {e} -> {}: {err}", e + 1));
    }
}
