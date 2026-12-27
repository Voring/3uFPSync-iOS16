1.1.4(1) — AFC 改在同步会话之后才开，修 afsync.rq 被设备断开

- 修 1.1.3 真机上 `打开 /AirFair/sync/afsync.rq 失败：peer closed connection without sending TLS close_notify`：授权用的 `com.apple.afc` 原先在 step2 之前就建立，AirTraffic 在 ATC 同步会话开始时会把这条旧链路断掉。现在 AFC 在 `ReadyForSync` 之后才新建，读 `afsync.rq` / `.sig` 与写 `afsync.rs` / `.sig` 都走它，被断开时自动重开一次再重试。
- 上传安装包用的 AFC 同样在授权结束后新建，不再复用授权前的那条。
- 不变：ATC 自写 TLS（1.1.3 已验证可完成 startup 四条命令与 `ReadyForSync`）、i4 / 3uTools 双通道、heartbeat 先于 ATC。
