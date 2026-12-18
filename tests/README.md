# Tests 目录骨架（备料占位·非提交代码）

> 状态：pytest 结构占位。R1 红线——正式测试代码必须 2026-12-19 10:00 TWT 开赛后在本窗口内写；本文件只是"开赛后照着写"的蓝图，不是可提交代码。

按 `Precision赛道备赛方案.html` 四、测试矩阵规划，开赛后写以下五个测试文件：

- `test_normalize.py` — 正常/边界输入的标准化（标准 JSON、纯文本、空串、合法 Unicode、边界长度）
- `test_policy_engine.py` — 策略判定正确性（pass/sanitize/reject、规则优先级、kill switch）
- `test_broken_data_flags.py` — 恶意输入打标（Trap Pack 式样本：注入、路径穿越、脚本标签、编码绕过、零宽字符）
- `test_trace_writer.py` — 审计完整性（每次判定留痕、可导出 JSON line）
- `test_cli.py` — 端到端（错误码/退出码/不崩、一条命令可跑）

测试依赖：pyproject.toml 已配 `dev = ["pytest>=7"]`、`testpaths=["tests"]`、`addopts="-q"`。
验证命令（评委 quick-start 用）：`python -m pytest -q`。
