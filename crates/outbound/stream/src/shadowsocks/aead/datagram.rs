use super::*;

impl AeadUdpCodec {
    pub fn new(cipher: &str, password: &str) -> Result<Self, OutboundError> {
        let spec = cipher_spec(cipher)?;
        Ok(Self {
            spec,
            master_key: evp_bytes_to_key(password.as_bytes(), spec.key_len),
        })
    }

    pub fn salt_len(&self) -> usize {
        self.spec.salt_len
    }

    pub fn encode_packet(
        &self,
        salt: &[u8],
        target: &Socks5Address,
        payload: &[u8],
    ) -> Result<Vec<u8>, OutboundError> {
        let mut out = Vec::new();
        self.encode_packet_into(salt, target, payload, &mut out)?;
        Ok(out)
    }

    /// Reuse storage while deriving an independent salt-bound cipher per packet.
    pub fn encode_packet_into(
        &self,
        salt: &[u8],
        target: &Socks5Address,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), OutboundError> {
        out.clear();
        self.append_packet(salt, target, payload, out)
    }

    /// Append one independently authenticated datagram. A failed append
    /// leaves all earlier datagrams intact.
    pub fn append_packet(
        &self,
        salt: &[u8],
        target: &Socks5Address,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), OutboundError> {
        let mut packet_cipher = self.packet_cipher(salt)?;
        let start = out.len();
        out.reserve(salt.len() + target.encoded_len() + payload.len() + TAG_LEN);
        out.extend_from_slice(salt);
        target.write_to(out).inspect_err(|_| out.truncate(start))?;
        out.extend_from_slice(payload);
        let tag = packet_cipher
            .encrypt_in_place(&nonce_from_counter(0), &mut out[start + salt.len()..])
            .inspect_err(|_| out.truncate(start))?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    pub fn decode_packet(&self, packet: &[u8]) -> Result<ShadowsocksAeadUdpPacket, OutboundError> {
        if packet.len() < self.spec.salt_len + TAG_LEN {
            return Err(OutboundError::BadShadowsocks(
                "udp packet missing salt or tag".to_owned(),
            ));
        }
        let (salt, encrypted) = packet.split_at(self.spec.salt_len);
        let plain = self
            .packet_cipher(salt)?
            .decrypt(&nonce_from_counter(0), encrypted)?;
        let (target, consumed) = Socks5Address::decode(&plain)?;
        Ok(ShadowsocksAeadUdpPacket {
            target: target.authority(),
            payload: plain[consumed..].to_vec(),
            salt_len: salt.len(),
            packet_len: packet.len(),
        })
    }

    pub(super) fn packet_cipher(&self, salt: &[u8]) -> Result<AeadCipher, OutboundError> {
        validate_salt_len("udp", salt, self.spec.salt_len)?;
        let subkey = hkdf_sha1_subkey(&self.master_key, salt, self.spec.key_len)?;
        AeadCipher::new(self.spec.cipher, &subkey)
    }
}

pub fn encode_udp_packet(
    cipher: &str,
    password: &str,
    salt: &[u8],
    target: &str,
    payload: &[u8],
) -> Result<Vec<u8>, OutboundError> {
    AeadUdpCodec::new(cipher, password)?.encode_packet(
        salt,
        &Socks5Address::parse(target)?,
        payload,
    )
}

pub fn decode_udp_packet(
    cipher: &str,
    password: &str,
    packet: &[u8],
) -> Result<ShadowsocksAeadUdpPacket, OutboundError> {
    AeadUdpCodec::new(cipher, password)?.decode_packet(packet)
}
