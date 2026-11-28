# 电梯物联网边缘网关 · 加固版报文拼接层（C）

针对渗透测试发现的栈越界写：循环里把 `snprintf` 的「应写长度」累加进偏移，
再用 `缓冲区总长 - 偏移` 求剩余长度，超长楼层别名使偏移越界、无符号剩余长度
**下溢成巨大值**，后续写入覆盖栈上维保授权标志；同份代码还存在
`strncat` 长度参数误用为缓冲区总大小、`strlcpy` 返回的源串长度被当作实际拷贝
长度两类问题。

本目录提供一套**有界、自检、截断即作废**的报文拼接层，以及复现、测试、静态
审计和迁移工具，保证正常报文的字节格式与吞吐不变。

## 目录结构

```
msgbuf/
├── include/
│   ├── msgbuf.h            核心 writer：契约、错误码、API、printf 格式属性
│   └── msgbuf_legacy.h     低改动迁移垫片（mprintf/mstrncat/mstrlcpy 等）
├── src/
│   └── msgbuf.c            核心实现（C89 可编译，无 malloc/VLA/递归/全局态）
├── demo/                   示例协议 + 新旧构建器 + 复现程序
│   ├── report_proto.*      示例文本帧协议与校验和
│   ├── safe_builder.*      加固构建器（生产可用样式）
│   ├── legacy_builder.*    含三类 bug 的脆弱构建器（仅复现/测试，勿入产线）
│   ├── poc_main.c          金丝雀版整体复现
│   └── poc_asan.c          每类 bug 独立函数，ASan 精确定位
├── tests/
│   ├── test_msgbuf.c       单元 + 等价 + 2000 组确定性差分测试（2802 项断言）
│   ├── bench.c             吞吐对比（ns/帧）
│   └── fixtures/fixture_unsafe.c  扫描器规则覆盖夹具
├── tools/
│   ├── scan_concat.py      危险拼接模式静态扫描（R0–R4，可作 CI 门禁）
│   └── test_scanner.py     扫描器自检（命中夹具 + 加固库零误报）
├── Makefile
└── MIGRATION.md            上百处调用点的分阶段迁移指南与评审清单
```

## 核心设计：把长度算术关在一个翻译单元里

调用方**再也不持有偏移、不算剩余长度**。一个 `msg_writer_t` 绑定调用方自己的
栈/全局缓冲区，内部维护游标与粘滞错误状态：

- 每次 append 返回 `int`：`0` 成功，负值（`MSGW_EINVAL/MSGW_ETRUNC/MSGW_EENCODING`）失败。
- `vsnprintf` 的「应写长度」只用于**比较**是否超容量，绝不累加到游标。
- 截断即**中毒**：游标停在上一个完好边界，后续 append 全部短路；
  发送前 `msgw_ok()` 为假，整条报文作废，绝不发送半成品。
- 容量判断 `size - off - 1`（预留 NUL）在 `off < size` 不变量下不可能下溢，
  并有防御性兜底，损坏对象也只会「失败关闭」。
- 不可信字段：`msgw_puts_max` 限宽 + `msgw_puts_esc` 转义 `= ; \ 换行 控制字节`，
  阻止别名注入 `;AUTH=1` 之类的协议结构。

## 构建与验证

```
make            # 严格警告 + ASan+UBSan 跑全部 C 测试与扫描器门禁
make test CC=gcc
make bench      # 吞吐对比（无 sanitizer，-O2）
make poc-plain  # 金丝雀视图：直观看到 auth 标志被覆盖 vs 加固版完好
make poc-asan POC_CASE=b1   # b1/b2/b3 各自的 ASan 越界证据；safe 为干净对照
make all-targets
```

### 实测证据（本机 darwin / arm64，clang 与 gcc 均通过）

- **功能与安全**：`2802 checks, 0 failures`，clang/gcc、ASan+UBSan 下零警告；
  无 sanitizer 的发布形态（`-O2`）同样全过。
- **三类 bug 的 ASan 定位**：
  - B1 `legacy_builder.c` snprintf 偏移越界 + 下溢后写 → `stack-buffer-overflow`
  - B2 `strncat(..., sizeof(...))` → `stack-buffer-overflow`
  - B3 `strlcpy` 源串长度当拷贝长度 → `stack-buffer-overflow`
  - 同一攻击输入下加固版返回 `-2 (MSGW_ETRUNC)`，报文作废、无越界。
- **金丝雀视图**：脆弱 B2 路径 `auth=2619` 被改写、金丝雀 `CORRUPTED`；
  加固路径金丝雀始终 `intact`、`auth=0`。
- **逐字节等价**：所有正常输入，加固构建器与旧构建器 `memcmp` 完全相同。
- **吞吐**：约 `157 → 169 ns/帧`（约 1.07x），同量级，无动态分配。
- **可移植**：核心库 `-std=c89 -pedantic -Wconversion` 干净编译，适配老旧
  嵌入式工具链；仅依赖 `vsnprintf/memcpy/strlen` 等标准接口。

## 静态审计（驱动上百处调用点的迁移）

```
python3 -I tools/scan_concat.py <固件源码目录> --exclude /3rdparty,/build
```

规则：R0 无界系列（critical）、R1 snprintf 返回值累加、R2 剩余长度下溢、
R3 strncat 总大小误用、R4 strlcpy/strlcat 源串长度误用。先剥离注释并做
逻辑行合并，能识别跨行写法；退出码非 0 可直接作 CI 门禁。迁移步骤、
三种改造形态与评审清单见 [MIGRATION.md](MIGRATION.md)。

## 安全边界与注意事项

- `demo/legacy_builder.c` 仅用于复现与等价测试，**严禁链接进产线固件**；
  迁移完成后应连同 `msgbuf_legacy.h` 一并移除。
- 转义方案需平台侧配合做 `\XX` 反转义；若平台暂不支持，先只开 `puts_max`
  宽度限制（见 MIGRATION.md 第 3 节）。
- 本库保证**内存安全与帧完整性**，不替代鉴权、加密或重放防护；它修复的是
  本次的内存破坏与协议注入面。
