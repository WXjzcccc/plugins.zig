# time.zig

LovelyCarve Zig 插件共用的时间转换库（包 `time_zig`）：

- **纪元换算**：Unix 秒/毫秒/微秒/纳秒、WebKit、FILETIME、Apple 绝对时间，以及
  带偏移的日历时（`Instant.fromCivil`）、RFC 3339 / 本地时间文本、X.509 时间。
- **时区**：`Zone` 用固定偏移（分钟，东为正）渲染与解析时间；`Zone.parse` 还接受
  `UTC`、`Z`、`±HH:MM`、`±HHMM`、`UTC+8` 与常见无夏令时的 IANA / Windows 时区名。
  有夏令时的时区不猜测，调用方应从证据读取 bias/偏移后再用 `Zone.fixed`。
- **输出**：`Zone.formatRfc3339` 直接得到带时区偏移的 RFC 3339 文本（UTC 用 `Z`，
  其他时区用 `±HH:MM`，用于 `timestamp` 类型字段），可选小数位数；
  `Zone.formatDisplay` 输出可读文本 `YYYY-MM-DD HH:MM:SS UTC+8`（空格分隔、`UTC+8`
  时区后缀，用于文本字段）；`formatParsedRfc3339` 保留无时区本地时间的原样语义。

所有插件的时间值都应通过本包转换和格式化，便于审计时间来源、历元、单位与时区。

```zig
const time = @import("time_zig");

const instant = time.Instant.fromUnix(1_784_205_683);
const zone = time.Zone.parse("Asia/Shanghai").?;
const text = zone.formatRfc3339(instant, .{}).?; // 2026-07-28T10:21:23+08:00
const shown = zone.formatDisplay(instant, .{}).?; // 2026-07-28 10:21:23 UTC+8
```

`zig build test` 运行本库的单元测试。
