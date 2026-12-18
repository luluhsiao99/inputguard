# Trap Pack 样本集占位（备料·非提交代码）

> 状态：恶意输入样本集目录占位。样本内容在 12/19 开赛后开发窗口内生成，本文件只是目录蓝图。

用途：自制恶意输入样本集（评委喂输入的精神），对应 README quick-start 里的
`python -m inputguard tests/trap-pack/03_shell_rm.txt --policy policy/default.json`。

规划样本（12 文件，含 expected-reason-code manifest）：截断 JSON、非法 UTF-8、
null 字节、命令注入（03_shell_rm.txt）、路径穿越 ../、脚本标签、提示注入句、
Unicode 同形字、URL 双重编码、零宽字符、类型混淆、超长输入。
