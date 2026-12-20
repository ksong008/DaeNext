use super::*;
use crate::shadowsocks::ss2022::cipher_confs;
use tokio::io::AsyncWriteExt;

#[tokio::test(flavor = "current_thread")]
async fn in_place_stream_chunks_match_allocating_wire_for_every_cipher() {
    for conf in cipher_confs() {
        let psk = vec![0x31; conf.key_len];
        let salt = vec![0x52; conf.salt_len];
        let mut allocating = Ss2022TcpClientStreamEncoder {
            codec: Ss2022StreamCodec::new(conf, &psk, &salt).unwrap(),
        };
        let mut in_place = Ss2022TcpClientStreamEncoder {
            codec: Ss2022StreamCodec::new(conf, &psk, &salt).unwrap(),
        };
        let mut decoder = Ss2022TcpServerStreamDecoder {
            codec: Ss2022StreamCodec::new(conf, &psk, &salt).unwrap(),
        };

        for payload_len in [1, 4097, TCP_CHUNK_MAX_LEN] {
            let payload = vec![payload_len as u8; payload_len];
            let expected = allocating.encode_chunk(&payload).unwrap();
            let mut wire = vec![0_u8; payload_len + 2 + SS2022_TCP_TAG_LEN * 2];
            in_place
                .chunk_payload_buffer(&mut wire)
                .copy_from_slice(&payload);
            let wire_len = in_place
                .encode_chunk_in_place(&mut wire, payload_len)
                .unwrap();
            assert_eq!(&wire[..wire_len], expected.as_slice(), "{}", conf.cipher);

            let (mut writer, mut reader) = tokio::io::duplex(wire_len + 1);
            writer.write_all(&wire[..wire_len]).await.unwrap();
            writer.shutdown().await.unwrap();
            let mut decoded = Vec::new();
            let decoded_len = decoder
                .read_next_chunk_in_place_async(&mut reader, &mut decoded)
                .await
                .unwrap();
            assert_eq!(
                &decoded[..decoded_len],
                payload.as_slice(),
                "{}",
                conf.cipher
            );
        }
    }
}
