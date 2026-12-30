# 版本与验收

## 核对正式制品

从 [Releases](https://github.com/WangJinyangX/CampusEats/releases) 选择版本，核对正式标签、源码提交和发布清单。以同版 Release 记录的摘要拉取 Server 与 Web。首次部署按同一标签构建 MySQL 与 Redis，已有环境先核对依赖版本与三卷数据。详见[部署与升级](platform-deployment.md)和[许可及对应源码](licensing.md)。

[Verify CampusEats](https://github.com/WangJinyangX/CampusEats/actions/workflows/verify.yml) 区分 PR 验证、主线制品导出与标签验证。只有主线成功运行导出的制品可以进入[发布流程](../.github/workflows/publish-images.yml)。发布前还须核实同一提交的标签 CI 与安全检查通过，在 master 上手动触发发布工作流。对照 `release-manifest.json` 核实源码提交、运行编号、镜像身份和迁移清单。标签和镜像的实际发布状态以对应 Release 为准。

## v1.3.0 的验收边界

业务复验应在隔离的合成 MySQL/Redis 环境执行：逐态比较数据库和 Micrometer，分别观察两个节点故障接管、重试耗尽、手动恢复、仅剩失败项，以及采集无效后恢复。生产采集与查询示例见[队列指标](operations.md#outbox-指标的读法)。这些测试不向真实顾客发消息，不发生真实支付。隔离演练调整的开关不应成为日常配置。

构建输入与成品要分别核验。宿主的 Maven 全生命周期和容器实际打包使用各自原本为空的独立解析目录；记录文件 SHA 与实际执行的插件目标。广义解析器主动带入的可选插件不等于实际运行的插件，其诊断结果单列，不能用来覆盖构建扫描。两个前端分别记录平台实际安装的开发、可选、运行依赖；同一次 Bake 导出的中间阶段，以配置摘要和复制内容与成品相互核对。MySQL 的无 OS 暂存层按固定 RPM 实物核对，不能用成品报告替代。

Maven 扫描会同时看到用于解析的 POM 描述文件和实际执行的 JAR。发现命中时，分别报告原始命中数、逐条证明不适用的数量和仍待处理的数量。只有关联公告、描述文件字节、实际编译插件、测试类路径，以及最终应用内每个已打包库均与本次候选核对后，才能判定一条仅命中描述文件的告警不适用。新的或无法对应的命中会阻止交付。这个结论不自动适用于其他构建或 npm 工具，也不等于扫描原始结果为零。

同提交的 GitHub 检查和 Release 是结果入口。公开验证附件仅含固定字段回执；新部署包的安全目录仅包含镜像结论、精简的应用 SBOM 和与本次运行绑定的证据摘要。原始包清单、扫描明细和日志不作为公开附件。受控原件绑定运行编号、尝试号、源码提交和各文件 SHA；经核实的项目维护者可通过对应运行的密文附件验证。公开资料不包含私钥、令牌、业务数据或本机配置。任一阶段未产生匹配原件，或实际输入仍有未解决的已知告警，都不计正式通过。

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

## v1.2.4 实际交付验收

本次正式交付对应标签 `v1.2.4`、源码提交 `ca31f9a5deea3415c41c802a1a0333c9d36a3bd3`。相关结果见 [主线制品 CI](https://github.com/WangJinyangX/CampusEats/actions/runs/52086099438)、[标签验证](https://github.com/WangJinyangX/CampusEats/actions/runs/52100139911)、[标签安全检查](https://github.com/WangJinyangX/CampusEats/actions/runs/52100139907)及[同一 CI 制品的应用镜像推广](https://github.com/WangJinyangX/CampusEats/actions/runs/52116387076)。

- **正式入口：** [v1.2.4 Release](https://github.com/WangJinyangX/CampusEats/releases/tag/v1.2.4) 的两份附件均已实际匿名取回，完整长度、SHA-256 和对应源码成员已核对。Server、Web 使用该 Release 对应的不可变 GHCR 摘要；MySQL、Redis 使用同一标签的公开构建配方，而非假设存在数据库 GHCR 镜像。
- **独立首次安装：** 实际从公开标签及匿名拉取的两应用镜像启动四个服务，真实 MySQL 8.4.13.1 / Flyway V25、Redis 7.4.12 就绪。三个 Playwright 代表业务场景全部通过（0 失败、0 跳过、0 不稳定），包括配送交接与退款对账、合单配送及自取、图片存储。支付、通知为模拟场景，使用隔离合成数据。
- **持久化与回退：** 实际同卷重启后，合成数据库原列/主键/逐行摘要、上传文件及 Redis AOF 均保持一致。另使用独立旧数据恢复副本实际验证旧版→新版→旧版的逻辑及物理恢复和回退。
- **日常保护升级：** 本地非生产日常部署已在暂缓后台任务的受控模式中完成真实候选升版、独立前后恢复验证、健康及只读业务冒烟；原业务数据、原列主键/逐行摘要、上传文件保留，原正常任务设置和真实数据卷未改变。本轮受控验收未在真实数据上执行既有待处理任务，也不代表验证真实微信资金、外部通知或云端运行。正常后台任务功能已在全新合成隔离环境另行验证；上述真实日常迁移验收仅包括禁任务受控运行，不等同于真实日常正常任务运行验收。

上述结果不将历史告警处置或缺少的中间构建报告计为全部原始告警归零，也不将隔离合成验收等同于真实交易。后续纯文档更新不改变此正式标签及制品。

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


### 容器集成测试的运行与验收

Maven/JUnit 仍从原入口运行测试。25 个需要容器的业务类对应原有 245 个用例，基于 Node 24.24.0 和 `scripts/test-fixtures/package-lock.json` 创建各自独立的合成服务；Java 端的测试断言、数据库和业务身份不因启动工具替换而删减。本地运行前，先选择已核验的 Node 24.24.0，在 PowerShell 执行 `$env:CAMPUSEATS_FIXTURE_NODE = node -p process.execPath`，或在 Bash 执行 `export CAMPUSEATS_FIXTURE_NODE="$(node -p process.execPath)"`。该变量须为真实可执行文件的绝对路径，启动与退役使用同一文件。夹具依赖与原生安装钩子见[隔离测试安装说明](../scripts/node-verified-install/README.md)；需要复现正式 Linux 安装流程时，使用同版本 [Verify CampusEats](../.github/workflows/verify.yml) 中的测试适配器安装步骤。

Redis 故障用例还需要一个隔离的 Toxiproxy。它从 Shopify 的 `v2.13.0` 原码用 Go 1.27.5 构建，名称为 `campuseats-fixture/toxiproxy:2.13.0-go1.27.5-r2`，不是 Shopify 发布的镜像，不推送到公共仓库，也不属于日常环境。在干净的 Linux/amd64 测试机上，按 [Verify 工作流](../.github/workflows/verify.yml) 的 “Build the disposable fault proxy” 步骤准备。它校验[准确的官源材料](../scripts/test-fixtures/toxiproxy-source.json)，运行上游竞态测试，核两个真实二进制和本机导出的镜像，最后把构建记录中的镜像 ID 写入 `CAMPUSEATS_FIXTURE_PROXY_CONFIG`。没有匹配的 ID 时，Redis 故障用例会明确失败，而不是拉取旧镜像。原始依赖告警、维护版实际扫描及业务验收分开记录；构建成功不能代替这些检查。

该测试镜像用本仓[维护版本清单](../scripts/test-fixtures/toxiproxy-maintained.mod)构建，不是官方的版本化 Go 二进制。服务端和 CLI、上游竞态测试使用同一清单；镜像内另有依赖的许可证和声明。原始模块归档、宽解析的模块、实际链接的模块分别核对。

- 普通 Spring 类沿用各自原数据库、合成账号、MySQL 限额与 Redis 端口。集群协调类保留原八个业务断言；额外演练启动中取消、服务健康检查失败后正确退役，不连接日常环境。
- Flyway 历史迁移测试独占 MySQL 8.4，使用原合成 root 身份和 768 MiB 上限；退款回调及图片存储各使用一个普通账号 MySQL，不新增内存限额、不创建 Redis。
- 商城业务的两处原故障场景仍实际暂停并恢复 Redis；操作仅接受本测试对应的实例 ID，核对前后状态。Redis 拆分恢复场景则使用独立网络上的两个有认证 Redis 实例和原摘要的 Toxiproxy，通过原 Java 客户端设置两条链路，分别验证延迟、断连和恢复。
- Linux 验收逐类对照原 64 个测试类的收集清单、原集群八个方法、每类专属数据库和容器数量。根据实际 owner、容器 ID、Ryuk ID 及专属网络 ID 再次确认退役。该结果不能替代候选全阶段原始依赖/镜像报告、npm 工具自身的检查或正式发布核验；受控原件不附在公开摘要中。
