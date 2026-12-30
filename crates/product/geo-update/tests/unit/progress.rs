use super::*;

#[test]
fn buffered_replay_and_stale_completion_cannot_regress_progress() {
    let c = ProductGeodataUpdateCoordinator::default();
    let kind = GeodataKind::Geoip;
    c.progress.begin(kind, 9);
    let (mut reader, _writer) = ProgressReader::pair().unwrap();
    for event in ["downloading 24 42", "downloading 0 42", "downloading 9 0"] {
        reader.partial = event.as_bytes().to_vec();
        reader.apply(&c, kind);
    }
    c.progress.finish(kind, 8, &Ok(json!({"changed":true})));
    assert_eq!(
        c.progress()["geoip"],
        json!({"generation":9,"phase":"downloading","bytes":24,"total":42})
    );
    assert!(c.progress()["geosite"].is_null());
    c.progress.finish(
        kind,
        9,
        &Err(io::Error::new(io::ErrorKind::TimedOut, "private-source")),
    );
    assert_eq!(c.progress()["geoip"]["reason"], "timeout");
    assert!(!c.progress().to_string().contains("private-source"));
}
