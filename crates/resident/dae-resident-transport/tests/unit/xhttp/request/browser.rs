use super::*;

#[test]
fn xhttp_client_hints_place_brands_in_official_order() {
    // These seeds exercise the two non-self-inverse permutations.
    assert_eq!(
        client_hints(147, "Google Chrome"),
        "\"Google Chrome\";v=\"147\", \"Not.A/Brand\";v=\"8\", \"Chromium\";v=\"147\""
    );
    assert_eq!(
        client_hints(148, "Microsoft Edge"),
        "\"Chromium\";v=\"148\", \"Microsoft Edge\";v=\"148\", \"Not/A)Brand\";v=\"99\""
    );
}
