use super::*;

impl ResidentExecutableGraphDescriptor {
    pub(super) fn underlay_factory_value(&self) -> Value {
        let fingerprint = self.utls_fingerprint.as_ref().map(|fingerprint| {
            json!({
                "source": fingerprint.source,
                "requested": &fingerprint.requested,
                "canonical": &fingerprint.canonical,
                "family": &fingerprint.family,
                "client": &fingerprint.client,
                "randomized": fingerprint.randomized,
                "alpnPolicy": &fingerprint.alpn_policy,
                "defaultAlpn": &fingerprint.default_alpn,
                "templateMode": fingerprint_template_mode_label(fingerprint),
                "fullUtlsParityDeclared": false,
            })
        });
        let quic_provider = (self.security_underlay == "quic-tls").then(|| {
            if self.stream_wrapper == "xhttp" {
                ResidentXhttpQuicTlsProvider::for_endpoint(self.utls_fingerprint.as_ref())
                    .map(ResidentXhttpQuicTlsProvider::as_str)
                    .unwrap_or("unsupported")
            } else {
                "quinn-boringssl"
            }
        });
        let reality_with_boring_features = self.security_underlay == "reality"
            && (self.utls_fingerprint.is_some() || self.reality_mldsa65_sha256.is_some());
        let provider =
            if self.ech_config_list_sha256.is_some() && self.security_underlay != "quic-tls" {
                "boringssl-ech"
            } else if reality_with_boring_features {
                "reality-boringssl"
            } else if let Some(tls_provider) = self.tls_provider {
                tls_provider
            } else {
                match self.security_underlay.as_str() {
                    "quic-tls" => quic_provider.unwrap_or("unsupported"),
                    "aead" => "protocol-aead-codec",
                    "aead-2022" => "protocol-aead-2022-codec",
                    "legacy-cipher" => "protocol-legacy-stream-codec",
                    "none" => "plain",
                    _ => "unsupported",
                }
            };
        let (tls_provider, quic_crypto_provider) = if self.security_underlay == "quic-tls" {
            (Value::Null, Value::from(provider))
        } else if matches!(
            self.security_underlay.as_str(),
            "standard-tls" | "insecure-tls" | "tls-fragment" | "fingerprint-aware-tls" | "reality"
        ) {
            (Value::from(provider), Value::Null)
        } else {
            (Value::Null, Value::Null)
        };
        let status = if provider == "unsupported" {
            "fail-closed"
        } else {
            "admitted"
        };
        let unsupported_reason = if provider == "unsupported" {
            json!("security underlay is not backed by a resident runtime factory")
        } else {
            Value::Null
        };
        json!({
            "schemaVersion": 1,
            "status": status,
            "provider": provider,
            "tlsProvider": tls_provider,
            "quicCryptoProvider": quic_crypto_provider,
            "transportUnderlay": self.transport_underlay,
            "securityUnderlay": self.security_underlay,
            "verificationPolicy": self.verification_policy,
            "allowInsecure": self.allow_insecure,
            "alpn": self.alpn,
            "congestionControl": self.quic_congestion_control,
            "tuicUdpRelayMode": self.tuic_udp_relay_mode,
            "flow": self.flow,
            "fingerprint": fingerprint,
            "ech": {
                "requested": self.ech_config_list_sha256.is_some(),
                "configListSha256": self.ech_config_list_sha256,
                "retryPolicy": if self.ech_config_list_sha256.is_some() {
                    "authenticated-once"
                } else {
                    "not-requested"
                },
                "nonEchFallback": false,
            },
            "realityPqv": {
                "pqvRequested": self.reality_mldsa65_sha256.is_some(),
                "mldsa65Verified": Value::Null,
                "keySha256": self.reality_mldsa65_sha256,
                "verificationPolicy": if self.reality_mldsa65_sha256.is_some() {
                    "mandatory-at-handshake"
                } else {
                    "not-requested"
                },
            },
            "quicLifecycle": quic_lifecycle_value(self.quic_lifecycle_scope),
            "sessionPolicy": {
                "resumption": self.session_policy.resumption_label(),
                "cacheScope": self.session_policy.cache_scope_label(),
                "zeroRtt": self.session_policy.zero_rtt_admitted(),
            },
            "unsupportedReason": unsupported_reason,
        })
    }

    pub(super) fn stream_wrapper_factory_value(&self) -> Value {
        let (status, provider, unsupported_reason) = match self.stream_wrapper.as_str() {
            "none" => ("admitted", "none", Value::Null),
            "frame-stream" => ("admitted", "resident-frame-stream", Value::Null),
            "quic-stream" => ("admitted", "resident-quic-stream", Value::Null),
            "packet-stream" => ("admitted", "resident-packet-stream", Value::Null),
            "websocket" => ("admitted", "resident-websocket-binary-frame", Value::Null),
            "httpupgrade" => ("admitted", "resident-http-upgrade-stream", Value::Null),
            "http-transport" => ("admitted", "resident-http-connect-transport", Value::Null),
            "grpc" => ("admitted", "resident-grpc-h2-stream", Value::Null),
            "h2" => ("admitted", "resident-http2-body-stream", Value::Null),
            "connect-udp-h2" => (
                "admitted",
                "resident-connect-udp-h2-capsule-session",
                Value::Null,
            ),
            "connect-udp-h3" => (
                "admitted",
                "resident-connect-udp-h3-datagram-session",
                Value::Null,
            ),
            "meek" => ("admitted", "resident-meek-polling", Value::Null),
            "mux" => ("admitted", "resident-vless-mux-framing", Value::Null),
            "xhttp" => (
                "admitted",
                self.xhttp_http_version().provider_for_mode(self.xhttp_mode),
                Value::Null,
            ),
            "simple-obfs-http" => ("admitted", "resident-simple-obfs-http", Value::Null),
            "simple-obfs-tls" => ("admitted", "resident-simple-obfs-tls", Value::Null),
            "legacy-obfs" => ("admitted", "resident-legacy-obfs-http-simple", Value::Null),
            "v2ray-plugin-tls-websocket" => (
                "admitted",
                "resident-v2ray-plugin-tls-websocket",
                Value::Null,
            ),
            _ => (
                "fail-closed",
                "unsupported",
                json!("stream wrapper is not backed by a resident runtime factory"),
            ),
        };
        json!({
            "schemaVersion": STREAM_WRAPPER_FACTORY_SCHEMA_VERSION,
            "status": status,
            "wrapper": self.stream_wrapper,
            "provider": provider,
            "endpoint": {
                "hostHash": self.stream_host_hash,
                "pathEvidence": self.stream_path_evidence_value(),
            },
            "protocolFraming": self.protocol_framing,
            "runtimeLimits": stream_wrapper_runtime_limits_value(
                &self.stream_wrapper,
                self.quic_lifecycle_scope,
            ),
            "xhttpMode": if self.stream_wrapper == "xhttp" {
                json!(self.xhttp_mode.as_str())
            } else {
                Value::Null
            },
            "xhttpExtendedSettings": if self.stream_wrapper == "xhttp" {
                json!({
                    "primary": xhttp_settings_evidence_value(&self.xhttp_settings),
                    "download": self.xhttp_download_settings.as_ref().map(|settings| {
                        let declared_provider = self
                            .xhttp_download_quic_tls_provider
                            .map(ResidentXhttpQuicTlsProvider::as_str);
                        json!({
                            "mode": self
                                .xhttp_download_mode
                                .map(ResidentXhttpMode::as_str)
                                .unwrap_or("packet-up"),
                            "settings": xhttp_settings_evidence_value(settings),
                            "endpointRole": "download",
                            "httpVersion": self
                                .xhttp_download_http_version
                                .map(ResidentXhttpHttpVersion::alpn_label),
                            "declaredTlsProvider": declared_provider,
                            "factoryTlsProvider": declared_provider,
                            "fingerprint": self.xhttp_download_fingerprint.as_ref().map(|fingerprint| {
                                json!({
                                    "requested": fingerprint.requested,
                                    "canonical": fingerprint.canonical,
                                    "family": fingerprint.family,
                                })
                            }),
                            "cacheIdentity": {
                                "roleScoped": true,
                                "providerScoped": true,
                                "systemCaSnapshotScoped": true,
                                "sessionNamespaceScoped": true,
                                "xmuxSettingsScoped": true,
                            },
                            "echConfigListSha256": self.xhttp_download_ech_config_list_sha256,
                            "realityPqv": {
                                "pqvRequested": self.xhttp_download_reality_mldsa65_sha256.is_some(),
                                "mldsa65Verified": Value::Null,
                                "keySha256": self.xhttp_download_reality_mldsa65_sha256,
                                "verificationPolicy": if self.xhttp_download_reality_mldsa65_sha256.is_some() {
                                    "mandatory-at-handshake"
                                } else {
                                    "not-requested"
                                },
                            },
                        })
                    }),
                    "primaryTransport": {
                        "endpointRole": "primary",
                        "httpVersion": self.xhttp_primary_http_version.alpn_label(),
                        "declaredTlsProvider": self
                            .xhttp_primary_quic_tls_provider
                            .map(ResidentXhttpQuicTlsProvider::as_str),
                        "factoryTlsProvider": self
                            .xhttp_primary_quic_tls_provider
                            .map(ResidentXhttpQuicTlsProvider::as_str),
                        "cacheIdentity": {
                            "roleScoped": true,
                            "providerScoped": true,
                            "systemCaSnapshotScoped": true,
                            "sessionNamespaceScoped": true,
                            "xmuxSettingsScoped": true,
                        },
                    },
                })
            } else {
                Value::Null
            },
            "unsupportedReason": unsupported_reason,
        })
    }

    pub(super) fn stream_path_evidence_value(&self) -> Value {
        json!({
            "present": self.stream_path_present,
            "hash": self.stream_path_hash,
        })
    }

    fn xhttp_http_version(&self) -> ResidentXhttpHttpVersion {
        match self.security_underlay.as_str() {
            "reality" => ResidentXhttpHttpVersion::H2,
            "none" => ResidentXhttpHttpVersion::H1,
            _ => ResidentXhttpHttpVersion::from_tls_alpn(&self.alpn),
        }
    }

    pub(super) fn chain_executor_value(&self) -> Value {
        let (mode, executor) = if self.chain_parent_count > 0 {
            ("parent-proxy", "resident-parent-connect-chain")
        } else {
            ("none", "single-resident-graph")
        };
        json!({
            "schemaVersion": 1,
            "status": "admitted",
            "mode": mode,
            "parentCount": self.chain_parent_count,
            "flattened": false,
            "executor": executor,
            "unsupportedReason": Value::Null,
        })
    }
}
