1.1.7(1) — 保留 iTunesMetadata（清账号字段），App Store 可认出已安装

- 现象：同一台设备上，别的工具装的 App 在 App Store 里显示「打开」，我们用重包后的 IPA 装的 App 显示「未下载」。
- 原因：App Store 是用 `Payload/*.app/iTunesMetadata.plist` 里的 `itemId` / bundle id 把已安装的 App 关联到账号购买记录；之前重包把这整份 plist 删了（匿名化），App Store 就当成侧载应用。
- 改法：保留 `iTunesMetadata.plist`，只删购买者身份字段（`AppleID`、`DSPersonID`、`iTunesAccount`、`com.apple.iTunesStore.downloadInfo`、`AccountInfo` 等，含嵌套层），`itemId`、bundle id、版本这些关联字段原样保留。
- 说明：仍要求设备当前登录的 Apple ID 买过这款 App，才会显示「打开」；`SC_Info` 重新个性化与此无关。
- 不变：授权（heartbeat → ATC → AFC）与安装链路（AFC 探针 + installation_proxy）。
