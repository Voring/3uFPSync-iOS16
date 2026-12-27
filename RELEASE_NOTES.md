1.1.0(1) — i4 授权通道 + 传统通道心跳修复

- 新增 i4 授权通道：设置里的授权服务可选 i4（`a2-s.i4.cn`，a775 口座）或 3uTools（默认，`a2-s.3u.com`，c1f2 口座）。
- SINF 再个性化支持在 c1f2 与 a775 两个口座之间互转，解不开时按「源凭证」回退。
- 内置两份 LocalDevVPN 样本（`LocalDevVPN_1.3.0.c1f2.ipa` / `LocalDevVPN_1.3.0.a775.ipa`），一键安装按所选通道取对应样本。
- 修复传统 lockdown 通道授权失败：ATC 之前先建立 `com.apple.mobile.heartbeat` 并回应 Marco/Polo。没有心跳连接时 `com.apple.atc` 会在第一条消息上直接断开，表现就是 TLS 握手成功后立刻 -9807。
- 重包输出会移除 `iTunesMetadata.plist`。
