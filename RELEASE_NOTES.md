1.1.2(1) — ATC 改走 FFI 的 TLS，修复 -9807

- 传统 lockdown 通道里 ATC / installation_proxy 的 TLS 不再用自写的 CFStream 客户端，改为 `idevice_start_session` + `idevice_to_stream`，与 AFC、heartbeat 用同一套已被设备接受的 SSL 实现。
- 现象：自写 TLS 在 ATC 上握手完成后立刻被设备断开（`domain=3 code=-9807`），首条消息都收不到；换成 FFI SSL 后可读到 ATC 的 Capabilities…SyncAllowed 启动序列。
- 保留：i4 / 3uTools 双通道与 a775、c1f2 双口座、两份内置 LocalDevVPN 样本、ATC 前先建立 heartbeat、心跳句柄只由 heartbeat 客户端释放（不再 double free）。
