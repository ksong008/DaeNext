use super::*;

pub(crate) fn export_flat_desc(version: &str) -> Value {
    let outline = export_outline(version);
    let mut rows = Vec::new();
    flatten_outline("", outline["structure"].as_array().unwrap(), &mut rows);
    Value::Array(rows)
}

pub(super) fn flatten_outline(prefix: &str, structure: &[Value], rows: &mut Vec<Value>) {
    for elem in structure {
        let mapping = elem["mapping"].as_str().unwrap_or_default();
        let path = if prefix.is_empty() || mapping == "_" {
            mapping.to_owned()
        } else {
            format!("{prefix}.{mapping}")
        };
        rows.push(json!({
            "path": path,
            "name": elem["name"].as_str().unwrap_or_default(),
            "mapping": mapping,
            "type": elem["type"].as_str().unwrap_or_default(),
            "desc": elem["desc"].as_str().unwrap_or_default(),
        }));
        if let Some(children) = elem["structure"].as_array() {
            let child_prefix = if mapping == "_" { prefix } else { &path };
            flatten_outline(child_prefix, children, rows);
        }
    }
}
