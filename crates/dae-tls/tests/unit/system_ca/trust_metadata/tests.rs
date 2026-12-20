use super::*;
use serde_json::json;

#[test]
fn group_replaces_members_only_when_all_are_trusted() {
    let metadata = serde_json::to_vec(&json!({
        "groups": [{
            "id": "80.1",
            "members": [
                {"id": "50", "sha256": "11".repeat(32)},
                {"id": "51", "sha256": "22".repeat(32)}
            ]
        }]
    }))
    .unwrap();
    let both =
        TrustMetadata::from_bundle(Some(&metadata), &HashSet::from([[0x11; 32], [0x22; 32]]))
            .unwrap();
    assert_eq!(both.requested_x509_ids, [2, 80, 1]);
    assert_eq!(both.individual_x509_ids, [1, 50, 1, 51]);
    let partial =
        TrustMetadata::from_bundle(Some(&metadata), &HashSet::from([[0x11; 32]])).unwrap();
    assert_eq!(partial.requested_x509_ids, [1, 50]);
    assert_eq!(partial.individual_x509_ids, [1, 50]);
}

#[test]
fn rejects_ambiguity_in_anchor_ids() {
    assert_eq!(
        encode_relative_oid("32473.1").unwrap(),
        [0x81, 0xfd, 0x59, 1]
    );
    for malformed in ["", ".1", "1.", "01.2", "18446744073709551616", "1.-2"] {
        assert!(encode_relative_oid(malformed).is_err(), "{malformed}");
    }
    for group_id in ["50", "80.1"] {
        let metadata = serde_json::to_vec(&json!({
            "groups": [
                {"id": group_id, "members": [{"id": "50", "sha256": "11".repeat(32)}]},
                {"id": "80.2", "members": [{"id": "50", "sha256": "22".repeat(32)}]}
            ]
        }))
        .unwrap();
        assert!(TrustMetadata::from_bundle(Some(&metadata), &HashSet::new()).is_err());
    }
}
