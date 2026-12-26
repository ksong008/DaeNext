use super::*;

#[test]
fn underlay_contract_rejects_oversized_magic_network() {
    let network = "x".repeat(u8::MAX as usize + 1);
    assert!(matches!(
        underlay_contract(&network, 0, false),
        Err(OutboundError::BadJuicity(message)) if message.contains("network too long")
    ));
}

#[test]
fn export_url_roundtrips_special_characters_in_userinfo_and_name() {
    let link = JuicityLink {
        name: "node #1 / 100%".to_owned(),
        user: "user".to_owned(),
        password: "p@ss:w%rd&+?".to_owned(),
        server: "example.com".to_owned(),
        port: 443,
        sni: "sni.example.com".to_owned(),
        allow_insecure: Some(true),
        congestion_control: "bbr".to_owned(),
        pinned_certchain_sha256: String::new(),
        protocol: "juicity".to_owned(),
    };
    let exported = link.export_url();
    assert!(exported.contains("p%40ss%3Aw%25rd"));
    assert!(exported.contains("%23"));
    let parsed = JuicityLink::parse(&exported).unwrap();
    assert_eq!(parsed, link);
}
