use super::*;

/// Expand aliases once, before building matchers. A group may reference
/// named aliases and groups with the same scheduling semantics.
#[derive(Default)]
pub(super) struct Resolvers(BTreeMap<String, Function>);

impl Resolvers {
    pub fn new(config: &Config) -> Result<Self, String> {
        let mut result = Self::default();
        for line in &config.dns.resolver {
            let (name, value) = line.split_once(':').ok_or("missing resolver name")?;
            let name = name.trim();
            if matches!(
                name,
                "" | "asis" | "reject" | "ordered" | "parallel" | "staggered"
            ) || config
                .dns
                .upstream
                .iter()
                .any(|s| s.split_once(':').is_some_and(|(k, _)| k.trim() == name))
            {
                return Err(format!("invalid or shadowed resolver {name}"));
            }
            let f = Self::parse(value)?;
            if result.0.insert(name.into(), f).is_some() {
                return Err(format!("duplicate resolver {name}"));
            }
        }
        for name in result.0.keys() {
            let resolved = result.expand(
                &Function {
                    name: name.clone(),
                    ..Default::default()
                },
                &mut Vec::new(),
            )?;
            let valid = |tag: &str| {
                config
                    .dns
                    .upstream
                    .iter()
                    .any(|s| s.split_once(':').is_some_and(|(k, _)| k.trim() == tag))
            };
            if (resolved.params.is_empty() && !valid(&resolved.name))
                || resolved.params.iter().any(|p| !valid(&p.val))
            {
                return Err(format!("unknown upstream in resolver {name}"));
            }
        }
        Ok(result)
    }

    pub fn parse(text: &str) -> Result<Function, String> {
        let text = text.trim();
        let Some((kind, values)) = text.split_once('(') else {
            return Ok(Function {
                name: text.into(),
                ..Default::default()
            });
        };
        let params: Vec<_> = values
            .strip_suffix(')')
            .ok_or("unclosed resolver group")?
            .split(',')
            .map(|s| Param {
                val: s.trim().into(),
                ..Default::default()
            })
            .collect();
        if !matches!(kind, "parallel" | "ordered" | "staggered") || params.len() < 2 {
            return Err("invalid resolver group".into());
        }
        Ok(Function {
            name: kind.into(),
            params,
            not: false,
        })
    }

    pub fn resolve(&self, f: &Function) -> Result<Function, String> {
        self.expand(f, &mut Vec::new())
    }
    fn expand(&self, f: &Function, path: &mut Vec<String>) -> Result<Function, String> {
        if f.params.is_empty() {
            let Some(next) = self.0.get(&f.name) else {
                return Ok(f.clone());
            };
            if path.len() >= 16 || path.contains(&f.name) {
                return Err(format!("resolver cycle or depth limit at {}", f.name));
            }
            path.push(f.name.clone());
            let result = self.expand(next, path);
            path.pop();
            return result;
        }
        let mut output = Function {
            name: f.name.clone(),
            not: f.not,
            ..Default::default()
        };
        for param in &f.params {
            if !self.0.contains_key(&param.val) {
                output.params.push(param.clone());
                continue;
            }
            if !param.key.is_empty()
                || !param.annotation.is_empty()
                || !param.and_functions.is_empty()
            {
                return Err("invalid named resolver argument".into());
            }
            let next = self.expand(
                &Function {
                    name: param.val.clone(),
                    ..Default::default()
                },
                path,
            )?;
            if next.params.is_empty() {
                output.params.push(Param {
                    val: next.name,
                    ..Default::default()
                });
            } else if next.name == f.name {
                output.params.extend(next.params);
            } else {
                return Err("nested DNS resolver groups must use the same strategy".into());
            }
            if output.params.len() > 255 {
                return Err("too many DNS resolver members".into());
            }
        }
        Ok(output)
    }

    // Match the real upstream that returned the packet. A resolver alias in
    // upstream(...) denotes any of its members, independent of their strategy.
    fn expand_sources(&self, matcher: &mut Function) -> Result<(), String> {
        let mut sources = Vec::new();
        for param in std::mem::take(&mut matcher.params) {
            let Some(alias) = self.0.get(&param.val) else {
                sources.push(param);
                continue;
            };
            if !param.key.is_empty()
                || !param.annotation.is_empty()
                || !param.and_functions.is_empty()
            {
                return Err("invalid upstream resolver argument".into());
            }
            let group = self.resolve(alias)?;
            if group.params.is_empty() {
                sources.push(Param {
                    val: group.name,
                    ..Param::default()
                });
            } else {
                sources.extend(group.params);
            }
        }
        matcher.params = sources;
        Ok(())
    }

    pub fn expand_config(&self, config: &Config) -> Result<Option<Config>, String> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let mut out = config.clone();
        let routing = &mut out.dns.routing;
        for (rules, response) in [(&mut routing.request, false), (&mut routing.response, true)] {
            // Preserve the built-in response action even in older configurations
            // with a request-only resolver named "accept".
            let resolve = |f: &Function| {
                if response && f.name == "accept" && f.params.is_empty() {
                    Ok(f.clone())
                } else {
                    self.resolve(f)
                }
            };
            for rule in &mut rules.rules {
                rule.outbound = resolve(&rule.outbound)?;
                if response {
                    for matcher in &mut rule.and_functions {
                        if matcher.name == "upstream" {
                            self.expand_sources(matcher)?;
                        }
                    }
                }
            }
            if let Some(f) = routing::dynamic_to_optional_single_function(&rules.fallback)? {
                rules.fallback = DynamicFunctionValue::Function(resolve(&f)?);
            }
        }
        Ok(Some(out))
    }
}
