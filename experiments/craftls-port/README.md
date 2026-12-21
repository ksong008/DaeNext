# Craftls 移植实验

生产构建使用 `vendor/rustls` 和 `vendor/craftls-aws-lc-record`。Craftls 源码补丁随 DaeNext 的 `craftls` 分支维护，以 crates.io 的 `rustls 0.23.49` 为基线。更新 vendored Rustls 源码或 Cargo 清单时同步更新补丁。`run.sh` 校验官方 crate 的 SHA256，应用补丁，核对重建源码和 Cargo 清单与 vendor 一致，然后在独立 Cargo 工作区执行互操作测试。 [Craftls 补丁](../../vendor/craftls/rustls-0.23.49.patch) · [SockRocket 模板源码](https://github.com/sockrockets/sockrocket/blob/a2761b2631976caab2fcad23cb545424072ec9c3/crates/craftls/src/craft/fingerprints.rs)

TLS 和 QUIC 回环使用 Rustls、Quinn 与测试专用 rcgen。要重跑跨引擎 ECH、Trust Anchor、旧 TLS 套件或 ClientHello 对照，在独立工作树检出本地 `craftls-boringssl-reference` 或提交 `a4ced6dca`。原 rb100 产品性能对照使用 `work/boringssl`。

```sh
RUSTUP_TOOLCHAIN=1.100.0 bash experiments/craftls-port/run.sh
```

`bash experiments/craftls-port/run.sh --check-patch` 只重建并核对补丁。手动 CI 和发布工作流通过 `scripts/test_craftls_vendor.sh` 验证重建结果，运行互操作测试，再执行 vendor 单元测试。

### rustls 0.23.49 的密钥共享选择

未设置指纹时使用上游的 `PostQuantumAndClassical`。默认 AWS-LC 提供方在首次握手中发送 X25519MLKEM768 和 P-384。应用指纹时，`with_client_hello_profile` 会安装对应的 `KeyShareSelector`，由 rustls 统一管理共享密钥交换组件、服务端选择和握手重试。

- Chrome 132、152、155、混合 QUIC 模板和 Safari 27.2 首次发送 X25519MLKEM768 和 X25519。Firefox 150 还发送 P-256，REALITY 等受限提供方仅使用其支持的组。Firefox 105 发送 X25519 和 P-256，Safari 16.0 首次发送 X25519。
- Chrome 133、Chrome 115 QUIC 与 Safari 16.0 继续使用已缓存的服务端组提示。固定模板在恢复连接时保持原始选择。
- 仅提供 X25519 初始密钥共享的模板连接到偏好 P-384 的服务端时，可能收到一次 `HelloRetryRequest`。重试仅发送请求的共享。互操作测试分别验证默认服务端、限定组的服务端、恢复连接与 QUIC 首包。

[上游 0.23.49 发布说明](https://github.com/rustls/rustls/releases/tag/v%2F0.23.49)

将 187 的服务契约、矩阵日志和 ClientHello 摘要放在同一证据目录后，可以重新生成指纹覆盖表。

```sh
python3 experiments/craftls-port/fingerprint_coverage.py ../187-baseline > ../187-baseline/fingerprint-coverage.tsv
```

用 `--contract PATH` 可以按当前服务契约生成覆盖表。新增名称及映射变化的别名标记为 pending，旧抓包不计为新版证据。上面的命令仍可重建原始 49 项覆盖表。

## 已通过

- TCP Chrome 102 与 Edge 106 共享一个部分模板。套件、组、签名、SCT、Brotli 和 512 字节首个 ClientHello 已核对。Chrome 132 TCP 要求 X25519MLKEM768，保留真实 X25519 份额并验证恢复路径。TCP 样本还覆盖 Craftls Chrome 133 的部分字段。检查密码套件和组的顺序、密码套件／组／版本／扩展中的 GREASE、真实 X25519MLKEM768 与 X25519 份额、ALPN 和证书压缩扩展。通过 TLS 1.2、TLS 1.3 和 HelloRetryRequest，使用会话票据完成再次握手并校验 PSK 扩展位于末尾。
- Firefox 105 和 Safari 16.0 对照仓库的 uTLS 抓包夹具，校验已支持的签名算法、密钥组、密码套件及扩展顺序。两套模板均完成 TLS 1.2、TLS 1.3 会话恢复和数据传输。Safari 样本启用 zlib 证书解压和 SCT。Firefox 105 与 Safari 16.0 可以真实协商 P-521，短 ClientHello 按模板补齐至 512 字节。
- `tokio-rustls 0.26.6` 通过真实本机 TCP 回显，未知签发者被拒绝。默认配置的 ClientHello 不发送本实验新增的 GREASE 字段。
- QUIC 样本采用 Craftls Chrome 115 的部分字段。检查 X25519、`h3` ALPN 与 QUIC transport parameters，使用 Quinn 在真实 UDP socket 上完成握手和双向流回显。 [测试夹具](harness/tests/interop.rs)
- 混合组验收使用仅接受 X25519MLKEM768 的对端。TCP Chrome 133 和通用 QUIC 夹具直接断言协商组，QUIC 在真实 HTTP/3 连接上校验 POST、状态码和双向正文。DaeNext 的普通 TCP、XHTTP/H2 TLS 和通用 H3 配置入口也有混合组回归。

- XHTTP/H3 支持 Chrome 132、152 和 155。默认 Chrome 使用 155，首包测试覆盖混合组、ALPN 和 H3 应用设置。混合组对端只接受 X25519MLKEM768，收到响应并核对完整正文。

## 覆盖边界

Chrome 样本复用 rustls 的扩展随机排序，Firefox 和 Safari 使用固定顺序。比较覆盖双方共有的算法，完整模板还涉及旧套件、密钥份额、ALPS、SCT、ECH、delegated credentials、record size limit 和 padding。Chrome QUIC 的现有参考还包含 RSA/SHA-1 签名值，候选使用当前认证算法。Chrome 152 的 Craftls 模板包含 ALPS、ECH GREASE、服务器填充和信任锚协商。

REALITY 的逐连接认证已绑定实际 ClientHello 和同一次 X25519 密钥交换，支持经典与 X25519MLKEM768、Ed25519 认证证书和 ML-DSA65 PQV。实验产品入口包括普通代理和 xHTTP endpoint，当前 Craftls 产品入口可不指定指纹。Chrome、Firefox 和 Safari 的默认版本分别为 155、150 和 27.2，保留显式选择旧版本的能力。Chrome 132 TCP 支持 ALPS 和 ECH GREASE。Chrome 152 普通 TCP、真实 ECH、REALITY 和 XHTTP/H3 均接入 Craftls。daemon 正常构建默认使用 Craftls，BoringSSL 仅通过参考夹具的开发依赖引入。验证路径仅在本地信任快照存在匹配 ID 且首次握手返回未知签发者时重拨同一对端。MTC 配置逐次验证有效期、吊销和证明。TLS Vision 已接入逐记录读取和交接门禁。完整移植仍需精确模板、指纹 ECH、其余 QUIC 指纹、信任策略及最终发布验收。 [SockRocket REALITY](https://github.com/sockrockets/sockrocket/blob/a2761b2631976caab2fcad23cb545424072ec9c3/crates/craftls/src/reality.rs#L235) · [SockRocket Vision](https://github.com/sockrockets/sockrocket/blob/a2761b2631976caab2fcad23cb545424072ec9c3/crates/sockrocket-core/src/proxy/vision.rs#L223)
