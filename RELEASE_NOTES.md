1.0.9(3) — 新增 i4 授权通道

- 新增「设置 → 授权服务」：可选 3uTools（c1f2 包，a2-s.3u.com）或 i4（a775 包，a2-s.i4.cn），默认仍是 3uTools。
- SINF 再个性化支持多口座目标：内置 c1f2 与 i4 的 a775 密钥，可在两者之间互转；解不开时仍按「源凭证」回退。
- i4 通道自带已个性化到 a775 的内置 LocalDevVPN 样本（`LocalDevVPN_1.3.0.a775.ipa`），一键安装按所选通道取对应样本。
- 重包输出会移除 `iTunesMetadata.plist`（匿名化）。
- 授权请求、日志与设置页文案随所选通道变化；iOS 16 的传统 lockdown 链路保持不变。
