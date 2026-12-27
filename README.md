# Domain-Rules

公开域名维护工具。目前处于建库阶段，收录为零，尚无可订阅文件。所有检查只读，程序不会自动合并、授权或发布。

## 在本地运行

在干净副本根目录使用 Python 3.11 或更高版本，仅依赖标准库。

```sh
python3 -B -m unittest discover -s tests -v
python3 -B tools/monitor.py offline
python3 -B tools/monitor.py daily
python3 -B tools/monitor.py weekly
```

前两条可离线执行。提交到 main 的 PR 及 main 更新均执行 domain-integrity。联网核对仅在 main 定时或手动运行。每日 UTC 23:17 核对 32 份排除参考，周六 UTC 02:17 加查 15 份候选线索。实际触发时间可能延后。公开仓库长期无活动时请检查定时任务是否仍启用。

在 Actions 的 Read-only upstream review 查看摘要。changed 表示正文摘要变化，需要复核。仅统计线索源中精确及后缀条件的新增和删除。失败表示检查不完整，禁止用空结果覆盖基线。成功不意味着新规则获准。当前没有已收录主机，联网任务只检查上游，不能代替设备验证。

## 数据约束

- policy/hosts.csv 仅保留表头。未来每条记录使用小写完整主机，服务标签以 + 连接并按字母排序，记录功能、国内依据、独占性、设备验证、扩展开关、状态、两条公开参考、日期及复核 PR。不同来源站点仍须人工排除转载。高风险条目复核周期最多 30 天，其余最多 90 天。
- policy/exclusions.csv 中的后缀按标签边界排除，包含自身。来源有冲突、共用租户、疑似跨境或用途不明时暂缓。当前禁止扩展匹配及非空授权表。新增路径需要单独审查。测试仅使用合成数据。
- sources/registry.json 区分来源族、用途、格式和快照。仅作观测，未授权复制整表。遵循各项目的许可条款。镜像与上游算同一来源。sources/hints.lock 保存截短的变更指纹，仅供比较。正文另以完整 SHA-256 比对。更新基线应在独立 PR 中复核地址、条数、摘要和差异。
- 观测来源包括 [Sukka](https://github.com/SukkaW/Surge)、[blackmatrix7](https://github.com/blackmatrix7/ios_rule_script)、[anti-AD](https://github.com/privacy-protection-tools/anti-AD) 和 [Public Suffix List](https://publicsuffix.org/)。部分来源通过 jsDelivr 读取，可能存在缓存时差。
- 检查器对重定向、超限、未知类型、声明数量不符和条数异常报错。已知非域名条件单列计数，特定复合条件保守地按域名排除。无法由此判断协议、IP 或实际出口。

## 维护

本地先审查再提交。不得提交个人配置、访问记录、账号、凭据或未经批准的候选。PR 和日志均公开，自动扫描不能替代上传前检查。工具、来源和授权变更分开提交。任何放行均需独立审核、私下回放及单独发布决定。授权变化超过 10 项或旧版的 5% 时须拆批评估。回退通过新 PR 恢复已核对的版本，避免重写历史。
