1.1.6(1) — 先起 heartbeat 再动 AFC，修 /PublicStaging 一进去就被关

- 1.1.5 真机日志把断点钉到了第一行：授权跳过时，`afc_make_directory("/PublicStaging")` 就收到 `peer closed`，重开一条 AFC 后探针同样立刻被关——不是 `/PublicStaging` 的权限问题，是**没有 heartbeat 连接时 AirTraffic 直接掐掉 AFC**。
- 对照同一台机器的 1.1.4：授权段先起 heartbeat、再做 ATC、再开 AFC，`afsync.rq` 读写全部正常。差别就在 heartbeat。
- 修法：连接就绪后立即建立 heartbeat（`com.apple.mobile.heartbeat`），覆盖授权、上传、安装三段；AFC 与 installation_proxy 都在它之后。
- 不变：AFC 在 `ReadyForSync` 后新建、上传前探针与断线重开、ATC 自写 TLS。
