# Craftls 移植实验

将 SockRocket 所用 Craftls 的部分 ClientHello 行为移到官方 rustls 0.23.48。实验使用独立 Cargo 工作区，与 DaeNext 的发布构建分开。脚本校验官方 crate 的 SHA256，再应用补丁。TLS 握手状态机、证书验证和密码套件实现沿用 rustls。 [SockRocket 模板源码](https://github.com/sockrockets/sockrocket/blob/a2761b2631976caab2fcad23cb545424072ec9c3/crates/craftls/src/craft/fingerprints.rs) · [rustls 0.23.48](https://github.com/rustls/rustls/releases/tag/v/0.23.48)

```sh
RUSTUP_TOOLCHAIN=1.100.0 bash experiments/craftls-port/run.sh
```

## 已通过

- TCP 样本采用 Craftls Chrome 133 的部分字段。检查密码套件和组的顺序、密码套件／组／版本／扩展中的 GREASE、真实 X25519MLKEM768 与 X25519 份额、ALPN 和证书压缩扩展。通过 TLS 1.2、TLS 1.3 和 HelloRetryRequest，使用会话票据完成再次握手并校验 PSK 扩展位于末尾。
- `tokio-rustls 0.26.6` 通过真实本机 TCP 回显，未知签发者被拒绝。默认配置的 ClientHello 不发送本实验新增的 GREASE 字段。
- QUIC 样本采用 Craftls Chrome 115 的部分字段。检查 X25519、`h3` ALPN 与 QUIC transport parameters，使用 Quinn 在真实 UDP socket 上完成握手和双向流回显。 [测试夹具](harness/tests/interop.rs)

## 覆盖边界

实验复用官方 rustls 的扩展随机排序和握手状态。TCP 样本只调整实际支持的组、签名算法和密码套件，完整模板匹配仍需对照 ALPS、SCT、ECH 与 ECH GREASE 等字段。QUIC 测试覆盖 TLS 协商和流传输，HTTP/3 帧和浏览器 QUIC transport parameters 的一致性仍待验证。 [原型补丁](rustls-clienthello.patch)

REALITY 还需要把认证数据绑定到实际 ClientHello 和 X25519 份额，并对照 Xray 验证认证证书。Vision 需要在 `DIRECT` 前后保持 TLS 记录边界和已读数据顺序。完整移除 BoringSSL 还涉及 DaeNext 的 QUIC 指纹、信任策略和 VLESS Encryption 的 AEAD 调用。 [SockRocket REALITY](https://github.com/sockrockets/sockrocket/blob/a2761b2631976caab2fcad23cb545424072ec9c3/crates/craftls/src/reality.rs#L235) · [SockRocket Vision](https://github.com/sockrockets/sockrocket/blob/a2761b2631976caab2fcad23cb545424072ec9c3/crates/sockrocket-core/src/proxy/vision.rs#L223)
