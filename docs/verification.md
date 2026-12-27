# 版本与验收

## 核对正式制品

从 [Releases](https://github.com/WangJinyangX/CampusEats/releases) 选择版本，核对正式标签、源码提交和发布清单。以同版 Release 记录的摘要拉取 Server 与 Web。首次部署按同一标签构建 MySQL 与 Redis，已有环境先核对依赖版本与三卷数据。详见[部署与升级](platform-deployment.md)和[许可及对应源码](licensing.md)。

[Verify CampusEats](https://github.com/WangJinyangX/CampusEats/actions/workflows/verify.yml) 区分 PR 验证、主线制品导出与标签验证。只有主线成功运行导出的制品可以进入[发布流程](../.github/workflows/publish-images.yml)。发布前还须核实同一提交的标签 CI 与安全检查通过，在 master 上手动触发发布工作流。对照 `release-manifest.json` 核实源码提交、运行编号、镜像身份和迁移清单。标签和镜像的实际发布状态以对应 Release 为准。

## v1.2.4 验证范围

CI 的镜像报告覆盖 Server、Web、MySQL、Redis 最终镜像中识别出的系统包，以及服务端 JAR 对应的 Java 运行依赖。前端依赖审计针对两端 npm 项目。查看报告时请核对工作流运行编号、镜像 ID 和扫描时间。

这些报告没有单独评估 Maven/JDK 和 Node 构建镜像、打包中间阶段、更新前的运行基底或 Redis 上游镜像的全部内容。MySQL 的 `scratch` 阶段仅暂存 RPM，签名与摘要校验用于确认包的来源和完整性。

| 场景 | 可核查的判据 |
| --- | --- |
| 请求和表单 | 集合中的空元素返回 HTTP 400 和 `INVALID_INPUT`，回归测试在服务端核对错误索引。上传进行中不能保存，失败后可重选同一文件。编辑后新建营销规则使用初始值。 |
| 交易和权限 | 在隔离演示数据上通过学生、店长、配送员和平台页面核对合单报价、拆单、核销、分次退款、跨店限制与私有凭证访问。 |
| 双节点 | 跨节点会话、幂等和消息广播通过。停掉一台后，另一台必须完成新订单的支付事件。 |
| 数据与恢复 | 暂停写入，对原列、主键、逐行摘要及新增行分别核对。数据库独立导入后验证表计数、校验值和金额约束，再逐文件核对上传目录。 |
| 工具与制品 | 核对四个实际构建上下文、运行镜像 ID、仓库、修订与平台。验证源码来源、软件物料清单及[安全工作流](../.github/workflows/security.yml)。 |

回归入口见[贡献指南](../CONTRIBUTING.md)、[脚本索引](../scripts/README.md)及[备份恢复](operations.md#检查与备份)。演示支付与通知适配器的结果不能证明微信资金、外部发送、真机或云环境可用。生产前须另做[外部接入验收](production-readiness.md)。

## 历史容量基线

以下为 2026-11-06 的合成场景，不能作为 v1.2.4 容量承诺。[各版本原始验证记录和首轮候选留档](https://github.com/WangJinyangX/CampusEats/tree/3525b01d1f8bab9c943c059944705edc814b1340/docs/verification)保留在固定提交中。

使用原午餐场景：30 个用户、3 个员工、20 万条合成历史订单、300 秒三波交易。读取 P95 目标为 1 秒，交易 P95 目标为 10 秒。

| 指标                                  | 最终实测          |
| ------------------------------------- | ----------------- |
| HTTP 请求 / 完整交易                  | 9,727 / 90        |
| 非预期错误 / 失败工作线程             | 0 / 0             |
| 总体读取 P95                          | 124.50 ms         |
| 商家历史 / 对账 P95                   | 76.20 / 610.18 ms |
| 完整交易 P95                          | 5,219.08 ms       |
| 任务积压、业务约束、OOM、异常重启检查 | 通过              |

资源条件为 Windows / Docker Desktop / WSL2 共享开发主机，MySQL 内存上限 2 GiB、memory+swap 上限 4 GiB、InnoDB 缓冲池 512 MiB；Java 768 MiB、Redis 160 MiB、Web 128 MiB。结果对应本机合成数据与模拟资金场景。前两轮未达标。原始本机报告已退役，上表保留最终场景结果与适用条件。
