use super::*;
use serde_json::json;

#[test]
fn hierarchical_map_matches_golden_fixture() {
    let fixture = dae_golden::load_json("config/utils/common.json").unwrap();

    for case in fixture["hierarchical_map"].as_array().unwrap() {
        let mut map = match case["name"].as_str().unwrap() {
            "set-new-path" => Map::new(),
            "extend-existing-map" => {
                let Value::Object(map) = json!({"global": {"mptcp": true}}) else {
                    unreachable!()
                };
                map
            }
            "existing-non-map-error" => {
                let Value::Object(map) = json!({"global": "not-map"}) else {
                    unreachable!()
                };
                map
            }
            other => panic!("unhandled hierarchical map fixture case {other}"),
        };

        let got = set_value_hierarchical_map(
            &mut map,
            case["key"].as_str().unwrap(),
            case["value"].clone(),
        );
        assert_eq!(got.is_ok(), case["ok"].as_bool().unwrap());
        match got {
            Ok(()) => assert_eq!(Value::Object(map), case["map"]),
            Err(err) => assert_eq!(err.to_string(), case["error"].as_str().unwrap()),
        }
    }
}

#[test]
fn hierarchical_struct_matches_golden_fixture() {
    let fixture = dae_golden::load_json("config/utils/common.json").unwrap();

    for case in fixture["hierarchical_struct"].as_array().unwrap() {
        let mut config = DemoConfig::default();
        let got = set_value_hierarchical_struct(
            &mut config,
            case["key"].as_str().unwrap(),
            case["value"].as_str().unwrap(),
        );
        assert_eq!(got.is_ok(), case["ok"].as_bool().unwrap());
        match got {
            Ok(()) => assert_eq!(config.snapshot(), case["after"]),
            Err(err) => assert_eq!(err.to_string(), case["error"].as_str().unwrap()),
        }
    }
}

#[derive(Default)]
struct DemoConfig {
    global: DemoGlobal,
}

#[derive(Default)]
struct DemoGlobal {
    mptcp: bool,
    duration: ConfigDuration,
    labels: Option<Vec<String>>,
    url: UrlOrEmpty,
}

impl TaggedStruct for DemoConfig {
    fn field_mut(&mut self, tag: &str) -> Option<TaggedFieldMut<'_>> {
        match tag {
            "global" => Some(TaggedFieldMut::Struct(&mut self.global)),
            _ => None,
        }
    }
}

impl TaggedStruct for DemoGlobal {
    fn field_mut(&mut self, tag: &str) -> Option<TaggedFieldMut<'_>> {
        match tag {
            "mptcp" => Some(TaggedFieldMut::Bool(&mut self.mptcp)),
            "duration" => Some(TaggedFieldMut::Duration(&mut self.duration)),
            "labels" => Some(TaggedFieldMut::StringSlice(&mut self.labels)),
            "url" => Some(TaggedFieldMut::UrlOrEmpty(&mut self.url)),
            _ => None,
        }
    }
}

impl DemoConfig {
    fn snapshot(&self) -> Value {
        json!({
            "global": {
                "mptcp": self.global.mptcp,
                "duration": self.global.duration.to_string(),
                "labels": self.global.labels,
                "url": {
                    "empty": self.global.url.empty,
                    "url": self.global.url.url,
                },
            },
        })
    }
}
