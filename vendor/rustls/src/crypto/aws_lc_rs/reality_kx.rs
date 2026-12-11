use alloc::boxed::Box;
use aws_lc_rs::agreement::{self, PrivateKey, PublicKey, UnparsedPublicKey};

use crate::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use crate::{Error, NamedGroup, PeerMisbehaved};

#[derive(Debug)]
struct X25519Group;

/// X25519 with an additional shared-secret derivation for REALITY authentication.
pub static X25519: &dyn SupportedKxGroup = &X25519Group;

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let private = PrivateKey::generate(&agreement::X25519).map_err(super::unspecified_err)?;
        let public = private
            .compute_public_key()
            .map_err(super::unspecified_err)?;
        Ok(Box::new(Exchange { private, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct Exchange {
    private: PrivateKey,
    public: PublicKey,
}

impl Exchange {
    fn agree(&self, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != 32 {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        agreement::agree(
            &self.private,
            &UnparsedPublicKey::new(&agreement::X25519, peer),
            Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare),
            |secret| Ok(SharedSecret::from(secret)),
        )
    }
}

impl ActiveKeyExchange for Exchange {
    fn reality_shared_secret(&self, peer: &[u8; 32]) -> Result<Option<SharedSecret>, Error> {
        self.agree(peer).map(Some)
    }

    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.agree(peer)
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn pub_key(&self) -> &[u8] {
        self.public.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aws_lc_rs::kx_group::REALITY_X25519MLKEM768;

    #[test]
    fn authentication_and_tls_use_the_same_classical_private_key() {
        for group in [X25519, REALITY_X25519MLKEM768] {
            let client = group.start().unwrap();
            let server = X25519.start().unwrap();
            let client_share = client
                .hybrid_component()
                .map_or(client.pub_key(), |(_, share)| share)
                .to_vec();
            let server_share: [u8; 32] = server.pub_key().try_into().unwrap();
            let authentication = client
                .reality_shared_secret(&server_share)
                .unwrap()
                .unwrap();
            let expected = server.complete(&client_share).unwrap();
            let tls = if client.group() == NamedGroup::X25519 {
                client.complete(&server_share).unwrap()
            } else {
                client
                    .complete_hybrid_component(&server_share)
                    .unwrap()
            };
            assert_eq!(authentication.secret_bytes(), expected.secret_bytes());
            assert_eq!(tls.secret_bytes(), expected.secret_bytes());
        }
    }

    #[test]
    fn authentication_rejects_low_order_public_keys() {
        for group in [X25519, REALITY_X25519MLKEM768] {
            let exchange = group.start().unwrap();
            assert!(
                exchange
                    .reality_shared_secret(&[0; 32])
                    .is_err()
            );
            assert!(
                exchange
                    .reality_shared_secret(&[1; 32])
                    .unwrap()
                    .is_some()
            );
        }
    }
}
