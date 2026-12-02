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
