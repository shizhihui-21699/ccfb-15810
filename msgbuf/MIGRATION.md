# 报文拼接层迁移指南（MIGRATION）

本指南面向固件里上百处散落的 `snprintf/strncat/strlcpy` 拼接点。目标：
在**不改变正常报文字节格式与吞吐**的前提下，消除越界写与无符号下溢。

## 0. 先量化风险，再排期

```
python3 -I tools/scan_concat.py <固件源码目录> --exclude /3rdparty,/build
```

输出按 `critical / high` 排序，每条给出 `文件:行`、规则号、问题和替换建议。
规则号与本次事故的对应关系：

| 规则 | 模式 | 事故中的角色 |
|------|------|--------------|
| R1/R1b | `off += snprintf(...)`、`snprintf(buf+off, size-off, ...)` | 偏移越过末尾的根因 |
| R2/R2b | `remain = size - off` 等剩余长度手算 | 无符号下溢成巨大值 |
| R3 | `strncat(dst, src, sizeof(dst))` | 长度参数传成总大小 |
| R4 | `n = strlcpy(...)` 后把 `n` 当拷贝长度 | 用源串长度推进游标 |
| R0 | `strcpy/strcat/sprintf/vsprintf/gets` | 完全无界，最高优先级 |

迁移顺序建议：**R0 → R1/R2（同函数往往成对出现）→ R3 → R4**。
处理「外部输入字段」（楼层别名、维保文本、设备名等）的函数优先于纯内部常量拼接。

## 1. 三种迁移形态，按改动量从小到大

### 形态 A：保留 `off` 局部变量，只替换调用（最小 diff）

适合一次性机械改造大量函数。游标记账移到 writer 内部，调用点仍拿到偏移。

```c
#include "msgbuf_legacy.h"

int build_frame(char *frame, size_t cap, const field_t *f) {
    msg_writer_t w;
    size_t off = msgw_legacy_init(&w, frame, cap);
    if (off == MSGW_LEGACY_ERROR) return -1;

    off = msgw_legacy_snprintf(&w, frame, cap, off, "FL=");
    if (off == MSGW_LEGACY_ERROR) goto discard;

    off = msgw_legacy_snprintf(&w, frame, cap, off, "%s", f->alias);
    if (off == MSGW_LEGACY_ERROR) goto discard;
    /* ... 其余字段同理 ... */
    return (int)off;
discard:
    return -1;                 // 整条报文作废，禁止发送
}
```

### 形态 B：保留 `buf + off, size - off` 的参数顺序（`mprintf/mstrncat/mstrlcpy`）

适合不想引入 writer 变量、希望逐行替换的模块。

```c
size_t off = 0;
if (mprintf(frame, sizeof(frame), &off, "DEV=%s;", id) < 0) goto discard;
if (mstrncat(frame, sizeof(frame), &off, state_text)   < 0) goto discard;
if (mstrlcpy(slot, sizeof(slot), &copied, alias)       < 0) goto discard;
```

三类原 bug 的语义被分别修正：

- `mprintf`：截断返回负值，**不**返回「应写长度」，`off` 仅在成功时推进。
- `mstrncat`：按 `*offp` 处的**实际剩余空间**约束，而非总大小。
- `mstrlcpy`：`*copiedp` 是**实际拷贝**字节数；源串过长即判截断、整条作废。

### 形态 C：新代码 / 重点模块直接用原生 writer API（推荐长期目标）

```c
msg_writer_t w;
msgw_init(&w, frame, sizeof(frame));
if (msgw_printf(&w, "ELR|%u;DEV=%s;", seq, dev) < 0) goto discard;
if (msgw_puts_max(&w, alias, ALIAS_MAX)     < 0) goto discard; // 宽度校验
if (msgw_puts_esc(&w, untrusted_text)       < 0) goto discard; // 防注入
...
if (!msgw_ok(&w)) goto discard;
send(frame, msgw_len(&w));                    // 长度以 writer 为准
```

## 2. 截断处理的统一约定（关键）

> **任何一次 append 返回负值 → 丢弃整条报文，绝不继续拼接、绝不发送半成品。**

- writer 是「粘滞错误」状态：首次失败后所有后续 append 直接短路返回同一错误，
  因此即便某处漏判，`msgw_ok()` 在发送前的总检查仍会拦住。
- 在发送边界加一道总闸，作为纵深防御：

```c
if (!msgw_ok(&w)) {
    metrics_inc(METRIC_FRAME_TRUNCATED);   // 计数，便于观察是否有字段需要扩容
    return ERR_FRAME_DISCARDED;
}
net_send(msgw_data(&w), msgw_len(&w));
```

截断计数应进入监控：频繁截断说明某字段的协议宽度（如 `ALIAS_MAX`）或
`FRAME_CAP` 需要重新评估，而不是悄悄裁断。

## 3. 不可信字段：宽度 + 转义双重处理

楼层别名这类可被外部写入的文本，使用 `msgw_puts_max()`（限宽）+
`msgw_puts_esc()`（转义 `=`、`;`、`\`、换行及控制字节）。转义采用
`\XX` 十六进制，平台侧可逆，且不丢数据，因此**合法字段不会因转义而被截断**。
若平台当前未实现反转义，先只启用 `msgw_puts_max` 的宽度限制，并在平台侧排期
对接转义解码；两条路径在 `safe_builder.c` 中分别给出
（`safe_build_report` 与 `safe_build_report_escaped`）。

## 4. 保持格式与吞吐不变的验证方法

- **逐字节等价**：`tests/test_msgbuf.c::test_normal_equivalence` 对一组正常输入，
  断言新构建器与旧构建器输出 `memcmp == 0`、长度相同。每迁移一个模块，照此
  补一条该模块正常报文的等价用例。
- **吞吐**：`make bench` 在本机测得加固版约为旧版 1.07–1.10x（同量级，纳秒级/帧）。
  所有拼接仍是栈上有界操作，无动态分配、无 VLA、无递归。
- **安全不变量**：`test_differential_random` 以确定性 PRNG 生成 2000 组含
  分隔符/超长别名的输入，断言「被接受的帧一定在容量内且 NUL 终止；被拒绝的
  帧返回 `MSGW_ETRUNC/EINVAL`」。在 ASan+UBSan 下运行，无任何越界。

## 5. 分阶段落地节奏（建议）

1. **入库与门禁**：合入 `src/msgbuf.c`、`include/msgbuf*.h`，把
   `scan_concat.py` 接进 CI，对 R0 设为阻断（新代码不得引入），其余先告警。
2. **修最高危函数**：处理外部输入的拼接函数优先，形态 A/B 机械替换，每函数补
   等价用例。
3. **批量迁移**：按扫描报告逐模块推进，保持每个 PR 只动一个模块、附测试。
4. **收敛到原生 API**：新代码与被重构的旧代码统一用形态 C；CI 把 R1–R4 也升为阻断。
5. **移除垫片**：当全树无匹配后，删除 `msgbuf_legacy.h` 与 `legacy_builder.c`
   （后者仅用于测试/复现，永不入产线固件）。

## 6. 代码评审检查清单

- [ ] 每个 `msgw_*` / `m*` 调用的返回值都被检查，失败路径 `goto discard` 或返回错误。
- [ ] 发送前存在 `msgw_ok()` 总闸；不存在「截断后继续拼」的路径。
- [ ] 没有手算的 `size - off` / `sizeof(buf) - off`，没有裸 `off += snprintf(...)`。
- [ ] 外部输入字段使用 `puts_max`（和按需 `puts_esc`）。
- [ ] 线上发送长度取自 `msgw_len()`，不是 `strlen()`（二进制帧可能含 NUL）。
- [ ] 新模块在 `scan_concat.py` 下零 R0–R4 命中。
