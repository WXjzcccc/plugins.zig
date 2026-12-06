# 对标的上游 Rust SDK

本仓库（`plugins.zig`）是 LovelyCarve 插件 SDK 的 Zig 实现。协议、描述格式和
记录结构以父目录的 Rust 插件工作区为准：

- 上游仓库：`LovelyTeams/LovelyCarve-Plugins`（父目录 `plugins/`）
- 上游 crate：`lovelycarve-plugin`，版本 **0.4.0**
- 当前对标提交：`819bb4b95e38a2451b7845f1a2bd07e6d6494366`
  （2026-12-05，`feat: parse iPhones and iPads with ten plugins`）
- 协议：**LPP v3**（`PROTOCOL_VERSION = 3`）；描述格式 **3**
- Zig SDK 版本：`0.4.0`，目标 Zig **0.17.0**

宿主与 Rust SDK 的协议实现是判断行为的标准；上游文档只作说明。Zig 侧与宿主
一致、与上游文档不一致的地方，以本文件记录（例如 `blob` 字段的键是
`{ blob, mime }`，上游 `docs/PLUGIN_PROTOCOL.md` 有处写作 `{ id, mime }`）。

## 同步记录

| 日期 | 上游 Rust 提交 | 本次同步内容 |
| --- | --- | --- |
| 2026-12-06 | `819bb4b` | 对齐插件运行时：全部字段类型（`ref` / `geo` / `url`）、语义特征、四种宿主服务（SQLite / 文本 / plist / 注册表）、`records.read` 类型化读取、`ReadDescriptor` 与 `requires.plugins`、`VALUE_UNFIT`、`TimeConversion`、`plist.parse` 与 `NSKeyedArchiver` 还原、`View.file` / `FileLocation` / `NodeAddress`、标题与展示文本规则、图标 LF 规范化（`33579ce`）、描述序列化顺序修正，以及协议文档同步（`6dc8ca2`、`819bb4b`）。 |

更新 SDK 时：

1. 以父目录 `plugins` 的最新提交为准，在表中追加一行（日期、完整或短提交、
   同步了什么）。
2. 对照 `sdk/src` 的协议与记录结构，逐项更新 `zig-sdk/src`；协议版本、描述
   格式或 SDK 版本变化时同时更新本文件顶部的三项。
3. 运行 `zig build test`（根目录，覆盖 SDK 与全部插件），并更新
   `zig-sdk/README.md` 的覆盖范围和差异说明。

## 已覆盖

- LPP v3 帧、C ABI v1、`plugin.hello`、描述格式 3 与 FNV-1a 描述/结构哈希
- 目标、探测器、分析器声明，`run.start` / `run.emit` / `run.warn` /
  `run.progress` / `run.blob`
- 记录结构、类型化记录和运行时结构（`DynamicRecord`）、来源
- 全部字段类型：文本、整数、浮点、布尔、时间、大小、时长、路径、哈希、IP、
  枚举、列表、JSON、`ref`、`file`、`blob`、`geo`、`url`
- 语义特征（`account`、`contact`、`location`、`web_visit`、`call`），
  以及 `messages(...)` 的 `message` 特征
- 只读视图与文件句柄（`view.stat` / `view.open` / `view.list` /
  `view.find`）、`view.file`
- 宿主服务：`sqlite@1`、`text@1`、`plist@1`、`registry@1`，可从
  `View` 或 `FileRef` 打开
- `records.read` 类型化读取（`lc.reads`）、字段过滤、可选/跨检材/生产者声明
- 媒体展示、消息/分组/删除等展示角色
- 值超出字段范围时的截断与丢空（`VALUE_UNFIT`）
- 时间换算（Unix、Unix 毫秒/微秒/纳秒、WebKit、FILETIME、Apple 绝对时间）
- 属性列表解析（XML/二进制）与 `NSKeyedArchiver` 还原（`libs/plist.zig`）
- 测试桩（`lc.testing.Stub`）和快照

## 尚未覆盖

这些是 Rust SDK 中面向宿主/构建工具、而不是 Zig 插件库运行时的部分：

- 声明式插件包的共享执行器（`package.toml`、`descriptor/engines` 的运行时；
  Zig 侧已能构造并序列化引擎描述，由 Rust 宿主执行）
- 宿主侧动态加载器（`loader` feature）
- 插件市场索引（应用/网站功能，不是 SDK）
- Rust 侧 iOS 插件（`ios*`）；Zig 仓库只维护自己的 Zig 插件
- `testing::Harness` 的本地夹具宿主；Zig 提供 `lc.testing.Stub`，
  由测试自己回答宿主方法
