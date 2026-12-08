---
description: 记录调用者提供的电表余额，在本地检查至少十五分钟的观测间隔和阈值变化。
---

# 电费余额与提醒（`buaa electricity`）

`buaa electricity` 从标准输入读取一个 JSON 对象。`poll` 记录调用者已取得的读数，并根据同一电表的上一条读数判断是否跨越阈值。运行一次命令只处理一条读数。

## 在哪里找到

- `buaa schema` 的 `commands.electricity` 列出输入和输出格式。
- 命令通过 `src/main.rs` 分派到 `src/electricity.rs` 的 `run`。
- 验收条目 `electricity` 见 [acceptance.json](../../acceptance.json)。

## 离线观测

以下示例为一块测试电表记录一条读数。`binding` 必须同时给出楼栋 `building`、房间 `room` 和电表编号 `meter_no`，`authorization_confirmed` 必须为 `true`。该声明只表示调用者确认可使用输入读数。`balance_kwh` 和非负的 `threshold_kwh` 都使用千瓦时。`observed_at_unix_ms` 是采集读数的 Unix 毫秒整数，必须早于或等于当前时间。

```sh
buaa electricity <<'JSON'
{
  "operation": "poll",
  "binding": {"building": "Synthetic", "room": "101", "meter_no": "Test"},
  "authorization_confirmed": true,
  "balance_kwh": 12,
  "threshold_kwh": 10,
  "observed_at_unix_ms": 1000000
}
JSON
```

在空缓存中，这条观测建立基线，`alert.transition` 为 `null`。将时间改为 `1900000`、余额改为 `10`，再次提交后得到 `below_threshold`。余额等于阈值时归入低值一侧，回到阈值以上时得到 `above_threshold`。之后停留在同一侧时，`transition` 为 `null`。更换阈值会重新建立基线。`notified` 表示本次结果是否触发提醒，由调用者负责发送。两次提醒至少间隔一小时，冷却期内的跨越仍有 `transition`，但 `notified` 为 `false`。

同一电表的两条读数默认至少间隔 900 秒。可用 `poll_interval_seconds` 指定本次提交要求的更长间隔。间隔不足时结构化错误为 `request_gap`（进程退出类别 `rate_limited`/8），重复或倒退的时间戳得到 `conflict`，两种拒绝都保留原有读数。每个电表的最近读数、阈值和相关时间戳保存在当前系统用户的 `~/.buaa-cli-electricity` 私有目录中。状态文件和锁文件以电表绑定的摘要区分，目录权限为 `0700`，文件权限为 `0600`。同一电表的更新在文件锁内完成。

## 在线限制

`resolve`、`balance` 和带 `--online` 的 `poll` 都会返回 `result: "blocked"` 和机器可读的 `reason`，`network_requests` 为 `0`。上游目录含他人的卡号及电表资料。待确认有单表授权且满足隐私要求的读取接口后，才能在线获取余额。
