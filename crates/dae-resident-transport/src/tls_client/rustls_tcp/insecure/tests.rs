use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain,
};

#[test]
fn explicit_insecure_verifier_still_checks_handshake_signatures() {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::internal::msgs::codec::{Codec, Reader};
    let chain =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    let certificate =
        rustls::pki_types::CertificateDer::from(chain.leaf_identity.certificate_der().unwrap());
    let verifier = super::InsecureVerifier {
        algorithms: rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
    };
    let signature = [vec![0x08, 0x04, 0, 64], vec![0; 64]].concat();
    let signature = rustls::DigitallySignedStruct::read(&mut Reader::init(&signature)).unwrap();
    assert!(
        verifier
            .verify_tls12_signature(b"transcript", &certificate, &signature)
            .is_err()
    );
    assert!(
        verifier
            .verify_tls13_signature(b"transcript", &certificate, &signature)
            .is_err()
    );
}
