# Handoff

接手时先读这一页。它只写现在的状态、已知缺口和下一步，不重复代码里已有的说明。

## 这是什么

`E:\Projects\sift` 是一个 cargo workspace，目前只有一个 crate：`sift-sdk`。
目标是做快速磁盘搜索：直接扫 NTFS 的 MFT，不通过路径遍历文件。

远程仓库是 `git@github.com:Binary-Song/sift.git`。push 走 HTTPS，原因见文末。

## 代码在哪

```
crates/sift-sdk/src/
├── lib.rs          模块声明和 Config/Request 骨架（还没接上实现）
└── ntfs/
    ├── mod.rs      导出 + demo 驱动（DemoOptions / run_demo / DemoReport）
    ├── volume.rs   卷：开设备、read_at、read_extents。不认识 MFT
    ├── mft.rs      Mft：把 mft crate 接在 Volume 上，产出 FileRecord
    ├── mft/tests.rs 记录层的单元测试
    └── sys.rs      Win32 调用，全仓库唯一有 unsafe 的文件
```

分层约定：`volume` 只认簇和偏移，`mft` 只认记录和属性，`sys` 只认系统调用。
新增 MFT 相关的逻辑放 `mft.rs`，不要放回 `volume.rs`。

## 怎么跑

需要管理员权限，因为要打开原始卷设备。

```sh
cargo run --release --example mft_demo -- C:
cargo run --release --example mft_demo -- C: 2 10485760   # 2 个样本，10 MiB 上限
cargo run --release --example mft_demo -- C: 0 10485760 1 # 开扩展记录解析
```

第四个参数是 `resolve_extensions`，默认关。打开后慢 7 秒左右。

检查：

```sh
cargo test  --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## 现在能做什么

- 全盘枚举：读 MFT 的 runlist，按记录顺序扫完，产出 `FileRecord`（名字、父记录号、大小、四个时间戳、段表）。
- 读文件内容：按段表直接读簇，不经过文件系统，不需要路径。
- 拿扩展记录里的名字：`resolve_extensions` 打开时可用。
- 图文档：`docs/ntfs-primer.html`，十一张图，深色。

## 已知缺口

按严重程度排。

1. **扩展记录里的 `$DATA` 段没有合并。**
   `file_record` 只看 base 记录。如果一个文件的段表跨到了扩展记录，读出来的内容会在中途变成零，而且不报错。
   机制已经确认，但这块盘上有多少文件受影响，还没测。
   要测的话：遍历带 `$ATTRIBUTE_LIST` 的记录，看扩展记录里有没有无名且 `vnc_first != 0` 的 `$DATA`。

2. **扫描期间卷在变。** 没有做 USN 快照和回放，扫出来的结果只代表扫描过程中的某个瞬间。

3. **不索引 ADS。** 只处理无名 `$DATA`。具名流既不计大小也读不到。

4. **不读压缩和 EFS。** 会被识别并跳过，`read_file` 直接返回错。

5. **没有索引文件。** 原始需求里的 mmap 存储还没设计，目前扫完就丢。

6. **无名的记录被跳过。** 这块盘上约一万条，没有 `$FILE_NAME` 就进不了索引。

## 下一步的候选

按依赖顺序，前两个是原始需求里没动的部分。

- **定 mmap 索引格式。** 定长行 + 字符串池，按 `(卷序列号, 文件引用号)` 做主键。
- **USN 增量。** 先快照 `NextUsn`，再增量重放。USN 是 64 位偏移量，不是文件身份。
- **决定要不要补扩展记录的段。** 见缺口 1。
- **补一页 reference。** 每种属性的字段偏移表在改版时被删掉了，需要的话单独做一页，不要混进 primer。

## 环境上的坑

- **SSH 22 端口不通。** `~\.ssh\config` 里把 `github.com` 指到 `ssh.github.com:443` 才能用 `git@github.com:` 的地址。
- **本机 SSH key 是 `functor-cat`，对 `Binary-Song/sift` 没有写权限。** 所以 `origin` 的 push URL 是 HTTPS，凭证由 Git Credential Manager 里的 `Binary-Song` 账号提供。
- **打开卷需要管理员。** 非提权时 `Volume::open` 会返回带提示的错误，别把它当成路径错误。
- **无头 Edge 默认报 `prefers-color-scheme: dark`。** 想截浅色必须让媒体查询不匹配，否则截出来永远是深色。
- **`[System.IO.File]` 用进程当前目录，不跟 PowerShell 的 `cd`。** 在仓库外跑脚本时要用绝对路径，否则静默失败。
- **`mft` crate 要求 Rust 1.90。** workspace 的 `rust-version` 因此被抬高，改回去会编译不过。
