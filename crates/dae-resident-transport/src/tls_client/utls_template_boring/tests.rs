use super::*;

#[test]
fn zlib_certificate_decoder_requires_a_complete_bounded_stream() {
    use std::io::Write;

    let plaintext = vec![b'a'; 16_384];
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&plaintext).unwrap();
    let encoded = encoder.finish().unwrap();
    let mut output = Vec::new();
    decompress_zlib_certificate(&encoded, &mut output, plaintext.len()).unwrap();
    assert_eq!(output, plaintext);
    assert!(decompress_zlib_certificate(&encoded, &mut Vec::new(), plaintext.len() - 1).is_err());
    assert!(
        decompress_zlib_certificate(
            &encoded[..encoded.len() - 1],
            &mut Vec::new(),
            plaintext.len()
        )
        .is_err()
    );
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decompress_zlib_certificate(&trailing, &mut Vec::new(), plaintext.len()).is_err());
    let mut corrupt = encoded;
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(decompress_zlib_certificate(&corrupt, &mut Vec::new(), plaintext.len()).is_err());
}

#[test]
fn bounded_cert_writer_accepts_writes_within_the_budget() {
    let mut sink = Vec::new();
    let mut bounded = BoundedCertWriter::new(&mut sink, 5);
    std::io::Write::write_all(&mut bounded, b"abcd").unwrap();
    assert!(!bounded.exhausted());
    assert_eq!(sink, b"abcd");
}

#[test]
fn bounded_cert_writer_rejects_writes_beyond_the_budget() {
    let mut sink = Vec::new();
    let mut bounded = BoundedCertWriter::new(&mut sink, 4);
    std::io::Write::write_all(&mut bounded, b"abcd").unwrap();
    assert!(bounded.exhausted());
    assert!(std::io::Write::write_all(&mut bounded, b"e").is_err());
    assert_eq!(sink, b"abcd");
}

#[test]
fn bounded_cert_writer_marks_exhausted_when_budget_is_filled_exactly() {
    let mut sink = Vec::new();
    let mut bounded = BoundedCertWriter::new(&mut sink, 2);
    std::io::Write::write_all(&mut bounded, b"xy").unwrap();
    assert!(bounded.exhausted());
}
