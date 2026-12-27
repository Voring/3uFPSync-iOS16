1.1.1(1) — 修复授权阶段闪退

- 修复传统 lockdown 通道建立 heartbeat 后闪退：`heartbeat_client_free` 已经连带释放底层服务句柄，心跳线程退出时又对同一句柄释放一次，触发 malloc 的 double free（SIGABRT）。现在句柄只由心跳客户端释放。
- 保留 1.1.0 的内容：i4 授权通道（`a2-s.i4.cn`，a775 口座）与 3uTools（`a2-s.3u.com`，c1f2 口座）可切换、SINF 双口座互转、两份内置 LocalDevVPN 样本按通道选择、ATC 之前先建立 `com.apple.mobile.heartbeat` 并回应 Marco/Polo、重包移除 `iTunesMetadata.plist`。
