1.1.5(1) — 上传阶段先探针再传，AFC 断开自动重开

- 真机 1.1.4 日志：授权整条已通（step2 → ATC → afsync.rq 1605 字节 → step3 → 写入 afsync.rs 13181 字节 → SyncFinished → auth numbers 1…37），改为授权后上传失败：打开 `/PublicStaging/fpsync-staging.ipa` 写入时报 `peer closed connection`。
- 修法：上传前先对 `/PublicStaging` 做一次探针写（建空文件再删），确认这条 AFC 可写；探针或上传中断时重开一条 AFC 再试（上传会从头重传一次）。
- 诊断：`makeDirectory` / `remove` 不再吞错误，AFC 的建目录、删除、打开写入都打日志，先暴露第一次出错的那一步。
- 不变：授权段（AFC 在 `ReadyForSync` 后新建）与 ATC 自写 TLS。
