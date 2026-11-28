# 入口域名交接裁定所

本地模拟共享入口网关的域名权属、证书交付与分段流量交接。三个入口分别管理域名租约和证明、包含 SAN 集合的证书订单及网关部署、切换计划和健康样本。数据保存在 SQLite，测试和演示不访问真实 DNS、CA 或集群。

```sh
python -m edgehandoff demo --db demo.sqlite
python -m edgehandoff replay --db demo.sqlite
python -m unittest discover -s tests -v
```

各入口可独立运行 `python -m edgehandoff ownership|certificate|cutover --db state.sqlite --fixture fixtures/<入口>_normal.json`，另有对应 `failure` 样例。三个正常样例按顺序在同一数据库执行时，域名证明与委托允许证书订单，部署确认允许切换计划；网关代次改变或健康样本失败会阻断推进。`replay` 将原始输入重新执行到空数据库并逐表比较状态。重新演示请使用新数据库路径。

## 访问日志真实删除与依法保全（`erasure` 子系统）

`central_ack` 只裁本地删除单状态，不代表任何物理字节消失。`erasure` 子系统以**客户身份 + 域名权属代次 + 日志产生时段 + 原始字节摘要**四元组确定删除范围，每个网关缓存段、对象版本、跨站副本、备份各有独立台账去向：

- `resolve_scope`：同主机不同权属代次的条目归 `ownership_epoch`（新持有人删不到旧持有人的字节，旧持有人的副本也不会被漏掉），共享压缩块内其他客户的请求归 `other_customer`，绝不随块公开或销毁。
- `intake_hold` / `release_hold`：核对签发者信任期、到达时间（`arrived_at` 先于 `issued_at` 即倒填，判 `backdated`）、通知有效期与解除文书；删除后才到的通知判 `late_notice`。保全只封存命中窗口的最少字节，解除前物理删除被拒绝。
- `submit_command` / `reconcile_command`：外部命令带摘要防护；连接中断恢复时先 `inspect` 认回已发生的删除（`reclaimed_lost_ack`），对象仍在时只允许重新签发带摘要校验的新命令，绝不盲目重发可能毁掉证据的 destroy。
- 两种合法处置（同一原始块的两套 fixture）：
  - `split_disposition`（`fixtures/erasure_split.json`）：可安全拆块时重组为各客户独立对象，销毁原块与全部旧版本，仅封存甲被保全的最小片段；客户拿到分段证明，迁移产生新对象版本与额外校验责任。
  - `quarantine_disposition`（`fixtures/erasure_quarantine.json`）：设备无法安全拆块时整块移入限权保全库、停止普通访问，明确甲**未**完成物理删除；在解除通知与设备级销毁证明到来前，完成证明一律 `completion_refused`。
- `erasure_proofs` 与 `hold_inventories` 只追加不改写：误发证明通过 `correct_proof` 或复活检测追加 `correction` 修订，原版证明原样保留；`detect_resurrection` 处理对象版本复活，`gateway_purge_report` 处理网关离线恢复后的补报。

```sh
python -m edgehandoff erasure --db state.sqlite --fixture fixtures/erasure_split.json
python -m edgehandoff erasure --db state.sqlite --fixture fixtures/erasure_quarantine.json
```

