use super::*;
use serde_json::Value;

#[test]
fn fuzzy_decode_matches_basic_golden_fixture() {
    let fixture = dae_golden::load_json("config/fuzzy/basic.json").unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        match case["name"].as_str().unwrap() {
            "bool-true-aliases" | "bool-false-aliases" => assert_bool_case(case),
            "bool-invalid" => assert_bool_invalid_case(case),
            "int-base-zero" => assert_int_case(case),
            "uint16-limit" => assert_uint16_case(case),
            "duration" => assert_duration_case(case),
            "string" => assert_string_case(case),
            "url-or-empty" => assert_url_or_empty_case(case),
            "string-slice" => assert_string_slice_case(case),
            "duration-slice-single" => assert_duration_slice_case(case),
            other => panic!("unhandled fuzzy fixture case {other}"),
        }
    }
}

fn assert_bool_case(case: &Value) {
    let want = case["want"].as_bool().unwrap();
    for input in case["inputs"].as_array().unwrap() {
        assert_eq!(fuzzy_decode::<bool>(input.as_str().unwrap()), Some(want));
    }
}

fn assert_bool_invalid_case(case: &Value) {
    for input in case["inputs"].as_array().unwrap() {
        assert_eq!(fuzzy_decode::<bool>(input.as_str().unwrap()), None);
    }
}

fn assert_int_case(case: &Value) {
    for input in case["inputs"].as_array().unwrap() {
        let value = input["value"].as_str().unwrap();
        let want = input["want"].as_i64().unwrap();
        assert_eq!(fuzzy_decode::<i64>(value), Some(want));
    }
}

fn assert_uint16_case(case: &Value) {
    for input in case["inputs"].as_array().unwrap() {
        let value = input["value"].as_str().unwrap();
        let ok = input["ok"].as_bool().unwrap();
        let got = fuzzy_decode::<u16>(value);
        assert_eq!(got.is_some(), ok);
        if ok {
            assert_eq!(got.unwrap(), input["want"].as_u64().unwrap() as u16);
        }
    }
}

fn assert_duration_case(case: &Value) {
    for input in case["inputs"].as_array().unwrap() {
        let value = input["value"].as_str().unwrap();
        let ok = input["ok"].as_bool().unwrap();
        let got = fuzzy_decode::<ConfigDuration>(value);
        assert_eq!(got.is_some(), ok);
        if ok {
            assert_eq!(got.unwrap().to_string(), input["want"].as_str().unwrap());
        }
    }
}

fn assert_string_case(case: &Value) {
    for input in case["inputs"].as_array().unwrap() {
        let value = input["value"].as_str().unwrap();
        assert_eq!(
            fuzzy_decode::<String>(value).unwrap(),
            input["want"].as_str().unwrap()
        );
    }
}

fn assert_url_or_empty_case(case: &Value) {
    for input in case["inputs"].as_array().unwrap() {
        let value = input["value"].as_str().unwrap();
        let ok = input["ok"].as_bool().unwrap();
        let got = fuzzy_decode::<UrlOrEmpty>(value);
        assert_eq!(got.is_some(), ok);
        if ok {
            let got = got.unwrap();
            assert_eq!(got.empty, input["want"]["empty"].as_bool().unwrap());
            assert_eq!(got.url.as_deref(), input["want"]["url"].as_str());
        }
    }
}

fn assert_string_slice_case(case: &Value) {
    for input in case["inputs"].as_array().unwrap() {
        let value = input["value"].as_str().unwrap();
        let got = fuzzy_decode::<Vec<String>>(value).unwrap();
        let want: Vec<_> = input["want"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(got, want);
    }
}

fn assert_duration_slice_case(case: &Value) {
    for input in case["inputs"].as_array().unwrap() {
        let value = input["value"].as_str().unwrap();
        let ok = input["ok"].as_bool().unwrap();
        let got = fuzzy_decode::<Vec<ConfigDuration>>(value);
        assert_eq!(got.is_some(), ok);
        if ok {
            let got: Vec<_> = got
                .unwrap()
                .into_iter()
                .map(|duration| duration.to_string())
                .collect();
            let want: Vec<_> = input["want"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(got, want);
        }
    }
}
