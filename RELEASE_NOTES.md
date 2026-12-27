1.0.8(2) — iOS 16 支持

- 部署目标由 iOS 17.0 下调到 **iOS 16.4**。
- 新增传统 lockdown 会话：AFC、ATC、installation_proxy 全部通过 `lockdownd_start_service` 打开，iOS 16 上（没有 `CoreDeviceProxy` / RSD）也能完成授权与安装。
- 传统会话建立不起来时，iOS 17.4 及以上仍会回退到原有 RSD 直连；RSD 路线逻辑未改。
- iOS 17 专属 SwiftUI API（`.sensoryFeedback`、`ContentUnavailableView`、双参数 `onChange`、`.smooth` 动画）替换为 iOS 16.4 可用的实现。
- 注意：iOS 16 只能走传统 lockdown，必须导入含 classic lockdown 记录的直连/复合配对文件；无线配对仍只支持 iOS 27。
