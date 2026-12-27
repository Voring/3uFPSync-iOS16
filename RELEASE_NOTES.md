1.1.3(1) — ATC 回到自写 TLS，修掉误用 FFI 流导致的闪退

- 回退 1.1.2 的做法：1.1.2 把 `idevice_to_stream` 交出的 TLS 流交给 `adapter_recv`，FFI 把 `ReadWriteOpaque` 当成 RSD 的 `StreamHandle` 解释，`StreamHandle::poll_read` 里 `ReadBuf::put_slice` 往空指针 memmove，授权阶段 `EXC_BAD_ACCESS at 0x0` 闪退。传统 lockdown 通道的 ATC / installation_proxy 现在重新走 `TlsSocket` 的系统 TLS。
- 修 `-9807`（errSSLXCertChainInvalid）的原因：`kCFStreamPropertySocketSecurityLevel` 写在 SSL 设置字典之后会清掉那份字典，等于把证书链校验收回来。现在先设 `NegotiatedSSL`、最后写 SSL 字典，并在日志里打印设置是否生效（`direct TLS: SSLSettings read=… write=… chain=…`）。
- 不变：i4 / 3uTools 双通道与 a775、c1f2 双口座、两份内置 LocalDevVPN 样本、ATC 前先建立 heartbeat、AFC 仍走 FFI。
