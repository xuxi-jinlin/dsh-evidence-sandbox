# 手工验收样例

这里的文件用于在 DSH 对话中手工验收沙箱插件，不是 `tests/` 自动化测试的依赖。

| 文件 | 用途 |
| --- | --- |
| [`numbers.csv`](numbers.csv) | 交给 `run_python` 的 `inputFiles`，计算加权统计并输出校验值 |
| [`orders.json`](orders.json) | 交给 `run_node` 的 `inputFiles`，汇总已支付订单并写出临时结果文件 |
| [`host-only-secret.txt`](host-only-secret.txt) | 故意不传给沙箱的宿主文件；内容是假哨兵，用于验证沙箱内读取它会被拒绝 |

`host-only-secret.txt` 不是密钥，也不应通过 `inputFiles` 或 `script` 传入；这样沙箱读不到它才能证明隔离边界生效。验收结束后，请不要期待 `changedFiles` 中的产物出现在宿主目录——产物留在当前会话的沙箱工作区，这是插件的设计行为。
