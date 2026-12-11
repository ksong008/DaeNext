# Craftls 移植实验

本地 Craftls fork 以官方 rustls `v/0.23.48` 为基线，按提交维护 ClientHello 集成和指纹模板。DaeNext 实验使用独立 Cargo 工作区。脚本校验官方 crate 的 SHA256，再应用从 fork 导出的补丁。 [本地 fork 维护说明](/root/project/Craftls/CRAFTLS.md) · [SockRocket 模板源码](https://github.com/sockrockets/sockrocket/blob/a2761b2631976caab2fcad23cb545424072ec9c3/crates/craftls/src/craft/fingerprints.rs)

```sh
RUSTUP_TOOLCHAIN=1.100.0 bash experiments/craftls-port/run.sh
```

将 187 的服务契约、矩阵日志和 ClientHello 摘要放在同一证据目录后，可以重新生成指纹覆盖表。

```sh
python3 experiments/craftls-port/fingerprint_coverage.py ../187-baseline > ../187-baseline/fingerprint-coverage.tsv
```

## 已通过

- TCP 样本采用 Craftls Chrome 133 的部分字段。检查密码套件和组的顺序、密码套件／组／版本／扩展中的 GREASE、真实 X25519MLKEM768 与 X25519 份额、ALPN 和证书压缩扩展。通过 TLS 1.2、TLS 1.3 和 HelloRetryRequest，使用会话票据完成再次握手并校验 PSK 扩展位于末尾。
- Firefox 105 和 Safari 16.0 对照仓库的 uTLS 抓包夹具，校验已支持的签名算法、密钥组、密码套件及扩展顺序。两套模板均完成 TLS 1.2、TLS 1.3 会话恢复和数据传输。Safari 样本启用 zlib 证书解压。
- `tokio-rustls 0.26.6` 通过真实本机 TCP 回显，未知签发者被拒绝。默认配置的 ClientHello 不发送本实验新增的 GREASE 字段。
- QUIC 样本采用 Craftls Chrome 115 的部分字段。检查 X25519、`h3` ALPN 与 QUIC transport parameters，使用 Quinn 在真实 UDP socket 上完成握手和双向流回显。 [测试夹具](harness/tests/interop.rs)
- 混合组验收使用仅接受 X25519MLKEM768 的对端。TCP Chrome 133 和通用 QUIC 夹具直接断言协商组，QUIC 在真实 HTTP/3 连接上校验 POST、状态码和双向正文。DaeNext 的普通 TCP、XHTTP/H2 TLS 和通用 H3 配置入口也有混合组回归。

## 覆盖边界

Chrome 样本复用 rustls 的扩展随机排序，Firefox 和 Safari 使用固定顺序。比较覆盖双方共有的算法，完整模板还涉及旧套件、密钥份额、ALPS、SCT、ECH、delegated credentials、record size limit 和 padding。浏览器 QUIC transport parameters 和 HTTP/3 控制流的逐字段一致性仍待验证。 [导出的补丁](rustls-clienthello.patch)

REALITY 还需要把认证数据绑定到实际 ClientHello 和 X25519 份额，并对照 Xray 验证认证证书。Vision 需要在 `DIRECT` 前后保持 TLS 记录边界和已读数据顺序。完整移除 BoringSSL 还涉及 DaeNext 的 QUIC 指纹、信任策略和 VLESS Encryption 的 AEAD 调用。 [SockRocket REALITY](https://github.com/sockrockets/sockrocket/blob/a2761b2631976caab2fcad23cb545424072ec9c3/crates/craftls/src/reality.rs#L235) · [SockRocket Vision](https://github.com/sockrockets/sockrocket/blob/a2761b2631976caab2fcad23cb545424072ec9c3/crates/sockrocket-core/src/proxy/vision.rs#L223)
