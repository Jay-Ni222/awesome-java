# HCI 固件一致性工具快速开始（Python）

## 功能范围（当前版本）
- 解析 `btsnoop` 日志。
- 支持 HCI `CMD / EVENT / ACL` 三类基础包。
- 覆盖经典蓝牙常见命令/事件的字段解析（如 Inquiry、Create Connection、Disconnect、Command Status/Complete、Connection Complete）。
- 提供 before/after 差异对比（字段级）。
- 提供基础协议规则检查（Create Connection 关联 Connection Complete 等）。

## 安装/运行

```bash
python -m pip install -e .
```

### 1) 解析日志
```bash
hci-tool parse -i path/to/input.btsnoop -o parsed.json
```

### 2) 对比日志
```bash
hci-tool diff --before before.btsnoop --after after.btsnoop -o diff.json
```

### 3) 忽略字段
```bash
hci-tool diff --before before.btsnoop --after after.btsnoop --ignore-field scan_enable
```

## 输出说明
- `parse` 输出逐帧结构化结果：
  - 原始 bytes（`raw_hex`）
  - 字段树（`fields` + `children`）
- `diff` 输出：
  - 字段差异列表
  - before/after 两侧规则告警

## 后续扩展建议
- 增加 Vendor Specific opcode/event 插件。
- 增加会话重建（按 handle / BD_ADDR）。
- 增加范围匹配、正则匹配、依赖关系 DSL。
- 增加 HTML 报告与 AI 摘要接口。
