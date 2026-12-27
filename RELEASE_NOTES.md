1.1.8(1) — iTunesMetadata.plist 原样保留，跟原版包一致

- 1.1.7 的做法（保留条目、清除 AppleID 等账号字段）实测后 App Store 仍显示「未下载」，设备上也查不到这个文件，不再做任何改动。
- 改回与上游一致：重包时 `Payload/*.app/iTunesMetadata.plist` **原样透传，一个字节都不改**（之前是被整份删掉，1.1.7 是改字段，两种都会让 App Store 认不出）。
- 新增两条日志：源包里是否带这个文件（`原样保留 …（N 字节）` / `源包内没有 iTunesMetadata.plist…`）。如果源包本来就没有，任何工具都无法凭空生成，App Store 只能显示未下载。
- 设置页说明同步改成「原样保留 iTunesMetadata」。
- 不变：授权与安装链路。
