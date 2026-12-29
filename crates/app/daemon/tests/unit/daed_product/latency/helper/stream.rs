use super::*;

#[test]
fn latency_frames_reject_stale_duplicates_truncation_and_missing_end() {
    let links = vec!["socks://127.0.0.1:1#a".to_owned()];
    let mut stream = Frames::new(&links, 12, 3);
    let mut frame = json!({"type":"result","job_id":"12","seq":1,"snapshot":{
        "reloadGeneration":3,"linkHash":runtime_link_hash(&links[0]),
        "executionIdentity":control_api::subscription::runtime_execution_identity(&links[0])
    }});
    let mut count = 0;
    let mut emit = |_: &Value| count += 1;
    assert!(stream.consume(&frame.to_string(), &mut emit).is_err());
    frame["job_id"] = json!("11");
    assert!(stream.consume(&format!("{frame}\n"), &mut emit).is_err());
    frame["job_id"] = json!("12");
    frame["snapshot"]["reloadGeneration"] = json!(2);
    assert!(stream.consume(&format!("{frame}\n"), &mut emit).is_err());
    frame["snapshot"]["reloadGeneration"] = json!(3);
    stream.consume(&format!("{frame}\n"), &mut emit).unwrap();
    assert!(stream.finish().is_err());
    assert!(stream.consume(&format!("{frame}\n"), &mut emit).is_err());
    frame = json!({"type":"end","job_id":"12","seq":1,"reason":"completed"});
    stream.consume(&format!("{frame}\n"), &mut emit).unwrap();
    assert!(stream.consume(&format!("{frame}\n"), &mut emit).is_err());
    stream.finish().unwrap();
    assert_eq!(count, 1);
}
