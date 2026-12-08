---
description: buaa-cli 的校园功能指南索引：每项功能的本地契约、显式在线入口与当前验证边界。
---

# 校园功能指南

默认全部离线：命令从标准输入读取调用者提供的记录，在本地投影。带 `--online`
的入口才访问校园服务，且受共享调度器约束。下表「在线验证」一栏写明每项功能
在真实服务上实际验证到了哪一步；未写到的部分没有在线证明。

## 参考 UBAA 行为的功能

以下三个功能的行为参考 BUAASubnet/UBAA 的 `docs/site/features/`
（`3ac2ebd6c30162cd1ce1fc50964caa25ed22092f`，MIT，© 2026 MooreFoss），
实现为原创代码，未复制上游实现。来源与许可评估见
[REFERENCES](../REFERENCES.md#buaasubnetubaa)。

| 功能 | 命令 | 在线验证 |
| --- | --- | --- |
| [希冀作业](judge.md) | `buaa judge`、`buaa judge session --online` | 已验证到「授权账号课程列表为空」这一步；逐课程解析只有离线样例证明 |
| [财务查询](finance.md) | `buaa finance`、`buaa finance session --online` | 登录与跳转已实测；当前部署不再提供学生收入查询应用，读到的是停用事实而非收入行 |
| [日程与待办](agenda.md) | `buaa agenda`、`buaa agenda session --online` | 已验证到「解析出第11周、当天 0 条」这一步 |

## 其他功能

| 功能 | 命令 | 在线验证 |
| --- | --- | --- |
| [成绩与 GPA](marks.md) | `buaa marks gpa`、`buaa marks monitor`、`buaa marks baseline save\|show` | 研究生成绩读取实测返回完整的空结果；多页结果、本科来源与官方绩点政策未验证 |
| [毕业学分](credits.md) | `buaa credits calculate`、`buaa credits school6` | 纯离线计算；权威培养方案与重修、替代、免修规则未取得 |
| [选课](enrol.md) | `buaa enrol` | 未验证；IEAS 与 yjsxk 两个应用的在线路径均有阻塞，不执行任何选课写操作 |
| [教学评价](evaluation.md) | `buaa evaluation`、`buaa evaluation session --online` | CAS 登录成功，但评价系统票据交换两次返回 HTTP 500；不提交评价 |
| [博雅](boya.md) | `buaa boya`、`buaa boya session --online` | 已选列表与学期课程分页读取已验证；选课、退课、签到写操作未验证 |
| [课堂签到](checkin.md) | `buaa checkin` | 未验证；CAS 成功后未获得 `loginName` 会话，不提交签到 |
| [CourseGrading 作业提交](coursegrading.md) | `buaa coursegrading preview\|status\|submit` | 纯离线的预览与提交准入；作业身份、提交字段与受理后置条件未验证 |
| [电费余额](electricity.md) | `buaa electricity` | 纯离线的读数记录与阈值提醒；没有经授权的电表读取来源 |
| [校园网盘](drive.md) | `buaa drive` | OAuth 流程已观测到回调，但回调返回 400；API 根路径、分页、传输与写操作均未验证 |
| [OS 实验跳板机](os-lab.md) | `buaa os-lab plan\|workflow\|validate` | 跳板机域名解析为 NXDOMAIN；仅离线计划与校验，不发起连接 |
| [录播与对象校验](recordings.md) | `buaa recordings search`、`buaa recordings verify` | 目录检索与溯源为纯离线；`verify` 只校验操作者提供的本地文件字节，远端对象取回与来源鉴权未验证 |
| [播放器字幕服务](recording-subtitle-service.md) | `buaa recordings subtitles serve` | 在回放沙盒内物化字幕并启动 mpv/VLC；渲染、同步、直播更新与原生轨道绑定未验证 |
| [基物实验选课](physics-select.md) | `buaa physics-experiment` | 纯离线的预览、回放与提交准入（调用方自有账本）；没有经授权的实验服务契约，在线读取、选课与退课均未验证 |
| [公告与附件](announcements.md) | `buaa announcements list\|article\|document\|history` | 已观测到多个学院的列表/正文切片与一个源声明 PDF；`document` 可按序号选择已声明附件并校验字节形状，但非 PDF 字节取回仍被出口拒绝 |
| [研讨室](venue.md) | `buaa venue [--online]`、`buaa venue reserve\|cancel`、`buaa venue preview` | 读已实测；34 个已还原端点生成 GET/POST 签名预览，不发出请求 |
| [ihome 诉求板](ihome.md) | `buaa ihome list\|detail [--online]`、`buaa ihome session --online`、`buaa ihome preview` | 列表与一次会话读取已实测；62 个公共前端请求配置生成离线预览，附件下载只还原请求、不取回字节 |
| [图书馆座位](libbook.md) | `buaa libbook libraries\|areas\|area\|seats\|bookings [--online]`、`buaa libbook reserve\|cancel`、`buaa libbook preview` | 读已实测（含空预约列表）；预约、签到、离座、退座与收藏生成前端同构预览，不发出请求 |
| [SPOC](spoc.md) | `buaa spoc surface\|script`、`buaa spoc inventory`、`buaa spoc preview` | 公共表面、371 个请求配置与通用 inco AES 预览已还原；授权课程目录仍无会话/具体 sqlid 契约，只记录意图 |
| [研究生课表](timetable-pg.md) | `buaa timetable session [--online]`、`buaa timetable-pg parse` | 已实测 20261 学期的原生读；`terms` 学期列表读取已实现但未在线观测 |

配套材料：

- [STATUS](../STATUS.md)：带日期的证据与阻塞项。
- [acceptance.json](../../acceptance.json)：机器可读的验收投影。
- [README](../../README.md)：安装、构建、发布边界与命令总表。
