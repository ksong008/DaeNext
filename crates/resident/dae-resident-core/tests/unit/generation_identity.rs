use super::*;

#[test]
fn publication_epoch_wraps_without_implying_numeric_order() {
    let last = PublicationEpoch::new(u64::MAX);
    assert_eq!(last.next(), PublicationEpoch::new(0));
    assert_ne!(last, last.next());
}

#[test]
fn generation_token_keeps_physical_and_logical_identity_distinct() {
    let token = GenerationToken::new(PhysicalRuntimeId::new(7), LogicalGenerationId::new(11));
    assert_eq!(token.physical().get(), 7);
    assert_eq!(token.logical().get(), 11);
}
