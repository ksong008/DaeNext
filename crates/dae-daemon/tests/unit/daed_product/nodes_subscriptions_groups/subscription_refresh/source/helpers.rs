use super::*;

pub(crate) fn fetch_subscription_content(
    config_dir: &Path,
    tag: Option<&str>,
    link: &str,
) -> io::Result<String> {
    let control_runtime = product_test_control_runtime();
    fetch_subscription_content_with_proxy_config(&control_runtime, config_dir, tag, link, None)
        .map(|fetched| fetched.content)
}
