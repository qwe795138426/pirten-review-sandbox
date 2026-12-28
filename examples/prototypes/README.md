# 两个独立的离线原型

在 Linux 上使用 Python 3.11 或更新版本，从仓库根目录运行。两个示例各自有一个名为 `solution.py` 的模块，请分开启动测试进程。无需模型账号、第三方包、网络或容器。

## 双代理计划与审查

```sh
python3 -B -m unittest discover -s examples/prototypes/dual_agent -v
```

- `solution.py` 校验任务配置与所有者批准的参数。工作目录和状态目录只做路径规划。
- `launch_plan.py` 将配置与目录、会话绑定，生成参数列表和公开环境变量。凭据只记录变量名。真实客户端的版本、授权、端点、目录权限和进程隔离由外部适配器核验。
- `coordinator.py` 使用限定格式的消息和证据，按顺序处理独立实现、交叉评审、纠正、取消与恢复。测试用两个内存适配器制造可复现的分歧，由独立测试结果决定是否采纳更改。
- 可从 `test_bc.py` 的 `test_actual_disagreement_cross_review_and_owner_correction` 查看完整示例。这里没有启动真实 Gemini 或 Codex 客户端，也没有建立物理隔离或证明外部服务支持续接。

## 多租户调度模拟器

```sh
python3 -B -m unittest discover -s examples/prototypes/scheduler -v
python3 -B examples/prototypes/scheduler/solution.py <<'JSON'
{
  "window": 3,
  "lanes": {"demo": {"slots": 1, "quota": 1, "routes": {"batch": null}}},
  "events": [
    {"op": "add", "at": 0, "id": "a", "tenant": "red", "lane": "demo", "route": "batch", "deadline": 8, "max_attempts": 1},
    {"op": "add", "at": 1, "id": "b", "tenant": "blue", "lane": "demo", "route": "batch", "deadline": 8, "max_attempts": 1},
    {"op": "finish", "at": 1, "id": "a", "attempt": 1, "outcome": "ok"},
    {"op": "pulse", "at": 3}
  ]
}
JSON
```

任务 a 在时刻 0 启动。时刻 1 完成后释放并发名额，启动配额仍被占用。时刻 3 的事件使旧记录离开滚动窗口，任务 b 才能启动。输出包括启动记录、被忽略的命令序号和各任务最终状态。

模拟器只处理输入事件，不执行真实任务。每份输入最多 1000 个事件。等待索引、截止时间堆和滚动记录队列能减少重复检查，仍可能需要遍历多个可用队列。测试使用合成事件和操作计数，不能直接预测生产吞吐量。

## 来源与许可

两个示例都针对独立编写的合成问题开发，并使用了 AI 辅助编程。双代理配置初稿经过独立审查、修订和回归测试。启动计划、协调器和调度器分别开发和测试。示例没有打包第三方客户端或实际应用仓库的源代码。

此版本未指定开源许可证。公开可读不代表已授予任意使用、修改或再分发的许可。
