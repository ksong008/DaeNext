use super::*;
impl Ss2022UdpCodec {
    pub fn new(cipher: &str, password: &str, session_id: [u8; 8]) -> Result<Self, OutboundError> {
        Self::new_with_replay_policy(
            cipher,
            password,
            session_id,
            Ss2022UdpReplayPolicy::default(),
        )
    }

    pub fn new_with_replay_policy(
        cipher: &str,
        password: &str,
        session_id: [u8; 8],
        replay_policy: Ss2022UdpReplayPolicy,
    ) -> Result<Self, OutboundError> {
        let conf = require_cipher_conf(cipher)?;
        let psk_list = parse_psk_list(password, conf.key_len)?;
        let upsk = psk_list
            .last()
            .ok_or_else(|| OutboundError::BadShadowsocks("SS2022 PSK list is empty".to_owned()))?
            .clone();
        let client_header_cipher = Ss2022AesBlockCipher::new(&psk_list[0])?;
        let server_header_cipher = Ss2022AesBlockCipher::new(&upsk)?;
        let client_payload_cipher = if conf.packet_cipher {
            None
        } else {
            Some(separate_payload_cipher(&conf, &upsk, &session_id)?)
        };
        Ok(Self {
            conf,
            cipher: cipher.to_owned(),
            psk_list,
            upsk,
            client_header_cipher,
            server_header_cipher,
            client_payload_cipher,
            server_payload_cipher: None,
            session_id,
            next_packet_id: 0,
            server_replay: Ss2022UdpReplayTable::new(replay_policy)?,
        })
    }

    pub fn session_id(&self) -> [u8; 8] {
        self.session_id
    }

    pub fn psk_count(&self) -> usize {
        self.psk_list.len()
    }

    pub fn upsk_index(&self) -> usize {
        self.psk_list.len().saturating_sub(1)
    }

    /// Data-plane callers only need owned wire bytes for the send queue.
    pub fn encode_client_wire(
        &mut self,
        target: &Socks5Address,
        payload: &[u8],
        timestamp: u64,
        packet_nonce: Option<&[u8]>,
    ) -> Result<Vec<u8>, OutboundError> {
        let mut out = Vec::new();
        self.encode_client_wire_into(target, payload, timestamp, packet_nonce, &mut out)?;
        Ok(out)
    }

    pub fn encode_client_wire_into(
        &mut self,
        target: &Socks5Address,
        payload: &[u8],
        timestamp: u64,
        packet_nonce: Option<&[u8]>,
        out: &mut Vec<u8>,
    ) -> Result<(), OutboundError> {
        out.clear();
        self.append_client_wire(target, payload, timestamp, packet_nonce, out)
    }

    /// Roll back the bytes on failure, never the packet counter.
    pub fn append_client_wire(
        &mut self,
        target: &Socks5Address,
        payload: &[u8],
        timestamp: u64,
        packet_nonce: Option<&[u8]>,
        out: &mut Vec<u8>,
    ) -> Result<(), OutboundError> {
        let packet_id = self.next_packet_id;
        self.next_packet_id += 1;
        let start = out.len();
        let result = if self.conf.packet_cipher {
            self.append_merged_client(out, packet_id, target, payload, timestamp, packet_nonce)
        } else {
            encode_separate_client_wire(
                out,
                &self.psk_list,
                &self.client_header_cipher,
                self.client_payload_cipher.as_ref().ok_or_else(|| {
                    OutboundError::BadShadowsocks(
                        "SS2022 client payload cipher is not initialized".to_owned(),
                    )
                })?,
                self.session_id,
                packet_id,
                target,
                payload,
                timestamp,
            )
        };
        result.inspect_err(|_| out.truncate(start))
    }

    fn append_merged_client(
        &self,
        out: &mut Vec<u8>,
        packet_id: u64,
        target: &Socks5Address,
        payload: &[u8],
        timestamp: u64,
        packet_nonce: Option<&[u8]>,
    ) -> Result<(), OutboundError> {
        use chacha20poly1305::aead::AeadInPlace;
        let nonce = checked_packet_nonce(&self.conf, packet_nonce)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&self.upsk).map_err(|_| {
            OutboundError::BadShadowsocks("bad SS2022 XChaCha packet key".to_owned())
        })?;
        out.reserve(nonce.len() + 16 + 11 + target.encoded_len() + payload.len() + 16);
        out.extend_from_slice(nonce);
        let offset = out.len();
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&packet_id.to_be_bytes());
        append_client_message(out, target, payload, timestamp)?;
        let tag = cipher
            .encrypt_in_place_detached(
                chacha20poly1305::XNonce::from_slice(nonce),
                &[],
                &mut out[offset..],
            )
            .map_err(|_| OutboundError::BadShadowsocks("SS2022 UDP encrypt failed".to_owned()))?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    pub fn encode_client_packet(
        &mut self,
        target: &str,
        payload: &[u8],
        timestamp: u64,
        packet_nonce: Option<&[u8]>,
    ) -> Result<Ss2022UdpEncodedPacket, OutboundError> {
        let packet_id = self.next_packet_id;
        self.next_packet_id += 1;
        if self.conf.packet_cipher {
            encode_merged_header_packet(
                &self.conf,
                &self.cipher,
                &self.upsk,
                packet_nonce,
                HEADER_TYPE_CLIENT_PACKET,
                self.session_id,
                packet_id,
                None,
                target,
                payload,
                timestamp,
            )
        } else {
            encode_separate_header_client_packet(
                &self.cipher,
                &self.psk_list,
                &self.client_header_cipher,
                self.client_payload_cipher.as_ref().ok_or_else(|| {
                    OutboundError::BadShadowsocks(
                        "SS2022 client payload cipher is not initialized".to_owned(),
                    )
                })?,
                self.session_id,
                packet_id,
                target,
                payload,
                timestamp,
            )
        }
    }

    pub fn decode_server_packet(
        &mut self,
        input: &[u8],
        now: u64,
    ) -> Result<Ss2022UdpDecodedPacket, OutboundError> {
        let decoded = if self.conf.packet_cipher {
            decode_merged_header_packet(&self.conf, &self.cipher, &self.upsk, input, now)?
        } else {
            decode_separate_header_server_packet(
                &self.conf,
                &self.cipher,
                &self.upsk,
                &self.server_header_cipher,
                &mut self.server_payload_cipher,
                input,
                now,
            )?
        };
        if decoded.packet_type != HEADER_TYPE_SERVER_PACKET {
            return Err(OutboundError::BadShadowsocks(format!(
                "SS2022 UDP expected server packet type {}, got {}",
                HEADER_TYPE_SERVER_PACKET, decoded.packet_type
            )));
        }
        if decoded.client_session_id != Some(self.session_id) {
            return Err(OutboundError::BadShadowsocks(
                "SS2022 UDP server packet client session mismatch".to_owned(),
            ));
        }
        self.server_replay
            .check(decoded.session_id, decoded.packet_id, now)?;
        Ok(decoded)
    }

    pub fn replay_metrics_snapshot(&self) -> Ss2022UdpReplayMetricsSnapshot {
        self.server_replay.metrics_snapshot()
    }

    pub fn client_payload_cipher_cached(&self) -> bool {
        self.client_payload_cipher.is_some()
    }

    pub fn cached_server_payload_session(&self) -> Option<[u8; 8]> {
        self.server_payload_cipher
            .as_ref()
            .map(|(session_id, _)| *session_id)
    }

    pub fn prune_expired_replay_sessions(&mut self, now: u64) {
        self.server_replay.expire(now);
    }
}

impl Ss2022UdpReplayTracker {
    pub fn with_policy(policy: Ss2022UdpReplayPolicy) -> Result<Self, OutboundError> {
        Ok(Self {
            replay: Ss2022UdpReplayTable::new(policy)?,
        })
    }

    pub fn check(&mut self, session_id: [u8; 8], packet_id: u64) -> Result<(), OutboundError> {
        self.check_at(session_id, packet_id, unix_timestamp_now())
    }

    pub fn check_at(
        &mut self,
        session_id: [u8; 8],
        packet_id: u64,
        now: u64,
    ) -> Result<(), OutboundError> {
        self.replay.check(session_id, packet_id, now)
    }

    pub fn replay_metrics_snapshot(&self) -> Ss2022UdpReplayMetricsSnapshot {
        self.replay.metrics_snapshot()
    }

    pub fn prune_expired(&mut self, now: u64) {
        self.replay.expire(now);
    }
}
