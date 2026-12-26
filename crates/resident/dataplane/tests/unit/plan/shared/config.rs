use super::*;
pub(crate) fn parse_config(input: &str) -> Config {
    let sections = ::config::parser::parse_config(input).unwrap();
    ::config::schema::build_config(&sections).unwrap()
}

pub(crate) fn resident_tcp_handler_config() -> Config {
    parse_config(
        r#"
        global {
        lan_interface: daerust0
        allow_insecure: false
        so_mark_from_dae: 1234
        mptcp: false
        }
        routing {
        fallback: direct
        }
        "#,
    )
}
