# CampusEats · 校园多校区点餐平台

[![CI](https://github.com/WangJinyangX/CampusEats/actions/workflows/verify.yml/badge.svg?branch=master)](https://github.com/WangJinyangX/CampusEats/actions/workflows/verify.yml)
[![Release](https://img.shields.io/github/v/release/WangJinyangX/CampusEats)](https://github.com/WangJinyangX/CampusEats/releases/latest)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

CampusEats 是面向高校食堂与校园商户的多校区点餐应用。学生可以在不同校区、不同店铺选餐，统一购物车结算，再由各店独立安排备餐、配送或到店自取，按订单和商品处理售后退款。店铺和平台通过分角色工作台管理商品、履约、异常和账务。

**推荐体验 [v1.2.3 正式版](https://github.com/WangJinyangX/CampusEats/releases/tag/v1.2.3)**：公开 Server/Web 镜像已完成匿名拉取、独立空卷安装和合成业务验收。默认使用模拟支付、退款及本机演示，不发生真实扣款。

[启动正式版](#前置条件) · [首次点餐](#首次使用) · [角色与权限](#可以完成什么) · [架构与源码](#架构与源码入口) · [验证记录](#验收与维护)

## 一次付款，两家店如何分别履约和退款

一名学生在北校区订配送，在南校区选到店自取。提交前北店配送费上调 1 元，系统提示重新核对报价。两家店分别应付 **36.84 元** 和 **20.69 元**，学生确认后一次模拟支付 **57.53 元**。

<img src="docs/images/v1.2.3-orders.png" width="330" alt="学生订单页，南校自取单已退 9.94 元，北校配送单分三次退清 36.84 元">

| 同一笔合单 | 北校配送店 · CE-1-5 | 南校自取店 · CE-1-6 |
| --- | --- | --- |
| 履约 | 配送员接单、取餐、确认送达 | 店员核对学生出示的取餐码，完成自取 |
| 按商品退款 | 先退 7.93 元和 7.92 元，最后退 20.99 元，含剩余费用 | 两份餐退一份，按优惠分摊后的实付退 9.94 元 |
| 结果 | 累计退款达到本店原实付金额 | 北店后续退款不影响此单 |

**店长工作台**　南校店单独核销，商品实付 19.87 元，另收包装费 0.82 元。

![南校店长在订单履约工作台查看已完成的自取单和两份餐品](docs/images/v1.2.3-pickup.png)

<details>
<summary>查看跨校区报价明细、配送员送达记录和演示条件</summary>

<img src="docs/images/v1.2.3-quote.png" width="330" alt="合并报价显示配送费上调、店铺券与平台券分摊，合计从 56.53 元变为 57.53 元">

![北校配送员查看已完成的配送单及商品数量](docs/images/v1.2.3-delivery.png)

以上四张图来自 v1.2.3 正式镜像在独立空卷环境中的同一笔合成订单。通过 [Playwright 场景](frontend/admin/tests/mixed-fulfillment.spec.ts)准备校区、店铺、配额及优惠，使用真实页面操作加购、付款、履约和退款，并重新打开订单页核对结果。支付与退款走模拟渠道，未接入真实微信支付或物流服务。

</details>

## 可以完成什么

| 角色 | 核心流程 |
| --- | --- |
| 点餐用户 | 跨校区、跨店选餐，按店选择配送/自取，合并报价、模拟付款、查看履约、评价和按商品退款 |
| 店长 | 管理本店商品、库存、营业时间、优惠和取餐点，处理本店订单、售后与经营核对 |
| 店铺运营员 | 接单备餐、配送安排、自取码核销及权限范围内的售后 |
| 配送员 | 在所属校区接收任务、取餐和送达，随履约阶段收敛订单访问范围 |
| 平台管理员 | 管理校区、店铺、员工与体验账号，处理履约异常、售后介入、审计及账务核对 |

合单不合并商家的实际经营责任。系统逐店计算商品、包装、配送和优惠，保留分别履约及售后能力；跨店联合优惠由参与商家承担，平台不抽佣。[业务规则与权限边界](docs/platform-architecture.md)

<details>
<summary>查看 v1.2.0 历史菜单与跨店购物车</summary>

下图为 v1.2.0 前端在独立环境中的真实合成数据操作：首页可切换校区和店铺；购物车可同时勾选两家店的商品（图中小计 32 元），进入结算后再按店计算费用和优惠。

<p>
  <img src="docs/images/v1.2.0-h5-menu.png" alt="点餐首页按校区和店铺选择餐品，查看库存与单价" width="300">
  <img src="docs/images/v1.2.0-h5-cart.png" alt="跨校区购物车勾选两家店的三件商品，商品小计 32 元" width="300">
</p>

</details>

## 架构与源码入口

```mermaid
flowchart LR
    U[用户 H5 / 员工工作台] --> W[Web：Nginx]
    W --> J[Java：认证、订单、结算与履约]
    J --> M[(MySQL：业务、账务与持久消息)]
    J --> R[(Redis：缓存、限流与协调)]
    J --> F[上传卷：本地文件]
```

Java 21 / Spring Boot 4.1、MySQL 8.4、Redis 7.4；员工端为 Vue 3、Pinia、Element Plus 和 Vite，用户端使用 uni-app 构建 H5 与微信小程序。实时提示使用 WebSocket，业务状态、店铺与校区权限由服务端和数据库维护。

| 目录 | 职责 |
| --- | --- |
| [campuseats-server/](campuseats-server/) | Spring 业务模块、HTTP 接口、Flyway 数据迁移和服务专属 Dockerfile |
| [campuseats-api/](campuseats-api/) · [campuseats-common/](campuseats-common/) | Java 接口类型与共享工具 |
| [frontend/admin/](frontend/admin/) · [frontend/client/](frontend/client/) | 员工工作台与用户 H5/小程序 |
| [frontend/contracts/](frontend/contracts/) | OpenAPI 契约、生成类型及共享模型 |
| [deploy/](deploy/) · [scripts/](scripts/) | 共享镜像、部署覆盖、验证、升级与恢复入口 |

深入阅读：[平台架构](docs/platform-architecture.md) · [开发与源码调用链](docs/development.md) · [容器部署结构](deploy/README.md)

## 前置条件

需要 Git、PowerShell 7、Docker 和 Compose（Linux 容器，`linux/amd64`）。推荐的预构建应用镜像路线无需在宿主安装 Java、Maven 或 Node.js。首次构建 MySQL、Redis 配套镜像需要访问 Docker Hub、Alpine 和 Oracle 下载源。

以下仅演示全新隔离环境，端口 `28104`，Compose 项目名 `campuseats-ghcr-demo`。已有数据请按[部署与恢复](docs/platform-deployment.md)中的原部署方式升级，不重新初始化配置或业务卷。

## 配置

在新的 PowerShell 7 会话中克隆准确的正式标签：

```powershell
git clone --depth 1 --branch v1.2.3 https://github.com/WangJinyangX/CampusEats.git
if ($LASTEXITCODE -ne 0) { throw '无法取得正式版本源码。' }
Set-Location CampusEats
```

按 [v1.2.3 标签内的 GHCR 配置步骤](https://github.com/WangJinyangX/CampusEats/blob/v1.2.3/docs/platform-deployment.md#ghcr-start) 生成独立且受保护的 `.local/ghcr-demo/demo.env`，从 [v1.2.3 Release](https://github.com/WangJinyangX/CampusEats/releases/tag/v1.2.3) 复制 Server、Web 各自完整的 `sha256:` 镜像摘要。脚本为数据库、Redis、管理员签名和初始口令分别生成随机值。默认演示为 `APP_MODE=demo`、`MOCK_PAYMENT_ENABLED=true`、回环监听，不需要真实支付或云端凭据。

v1.2.3 的两个正式应用镜像（以对应 Release 的完整摘要为准）：

- `ghcr.io/wangjinyangx/campuseats-server@sha256:4d88a798151e6b718fc36289c90970dae1314aec3f59d0362d8ccb0c1e284c23`
- `ghcr.io/wangjinyangx/campuseats-web@sha256:ec8e00005f8c53635c7dfae4dde4b545d28e07356d2584d4e18335cecca48a3c`

不要在宿主设置覆盖所选环境文件的同名配置；如果该演示环境已有配置，沿用原项目名及原口令，不重新生成。

## 启动

### 拉取预构建应用镜像

在项目根目录执行，正式 Server 与 Web 按摘要匿名拉取，MySQL 与 Redis 按同版配方本地构建：

```powershell
$composeArgs = @('compose', '--env-file', '.local/ghcr-demo/demo.env', '-p', 'campuseats-ghcr-demo')
docker @composeArgs config --quiet
if ($LASTEXITCODE -ne 0) { throw '配置检查失败。' }
docker @composeArgs build --pull mysql redis
if ($LASTEXITCODE -ne 0) { throw '配套镜像构建失败。' }
docker @composeArgs pull server web
if ($LASTEXITCODE -ne 0) { throw '应用镜像拉取失败。' }
docker @composeArgs up -d --no-build --wait --wait-timeout 300
if ($LASTEXITCODE -ne 0) { throw '服务未全部就绪。' }
```

四服务健康后打开：

- 用户端：[http://127.0.0.1:28104/](http://127.0.0.1:28104/)
- 员工工作台：[http://127.0.0.1:28104/admin/](http://127.0.0.1:28104/admin/)

### 状态、日志与暂停

```powershell
docker @composeArgs ps
docker @composeArgs logs --tail 100 server web
pwsh -NoProfile -File ./scripts/smoke.ps1 -BaseUrl http://127.0.0.1:28104
docker @composeArgs stop --timeout 60
```

后续直接启动现有容器可沿用原配置与项目名执行 `docker @composeArgs start`，不要对预构建镜像环境运行会重新构建应用的 `start.ps1`。停止不会删除业务数据。[日常启停与排障](docs/operations.md#日常启停与排障)

## 首次使用

1. 以 `admin` 登录工作台，使用独立配置中的 `DEMO_ADMIN_PASSWORD`。确认默认店铺营业配置允许接单。
2. 用户端选择演示用户，在默认店铺选餐并加购，在购物车选择本店、合并结算，选择自取、计算报价、提交订单并模拟付款。
3. 工作台使用 `manager1`（初始口令与改密要求见[演示账号](docs/operations.md#演示账号)）接单、备餐完成并核销用户订单页的 8 位取餐码，确认订单完成。

跨店配送/自取、售后、独立体验账号及其他角色参见[业务与权限说明](docs/platform-architecture.md)和[演示账号](docs/operations.md#演示账号)。

## 验收与维护

| v1.2.3 已核实范围 | 结果 |
| --- | --- |
| 构建与测试 | 正式来源主线、标签 CI 与安全检查通过；主线 377 项 Java 测试、四服务系统包与 Java 依赖五项扫描、浏览器流程与独立恢复检查通过 |
| 公共交付 | Server/Web 两个 `linux/amd64` 镜像和两个 Release 附件已匿名获取并核对身份；全新空卷安装四服务健康 |
| 合成业务 | 宿主浏览器 3/3、正常合成业务 11/11；覆盖权限、跨校区订单、模拟支付、自取、部分退款与评价 |
| 数据与恢复 | 独立环境核对 69 表数据、合成上传文件与独立恢复；原有环境升级保留业务卷、Flyway V25 及数据完整性 |
| 发布后直接启动 | 2026-12-24 两轮现有日常四服务直接启动、健康与只读页面/接口检查通过，随后恢复停机；MySQL 逻辑内容与上传摘要一致，Redis 原逻辑状态恢复 |

这些是对应时间和制品的验收结果，不是当前容器在线状态，也不意味着生产容量或真实微信付款已验证。[完整版本验收](docs/verification/current.md)

按上面的命令取得的 **v1.2.3 标签仍带旧恢复脚本**，可能在备份内留下上传副本，加密或解密失败时也可能留下临时明文。首次备份、解密或独立复验前，先按[取得修正后的恢复工具](docs/operations.md#取得修正后的恢复工具)切到已验证的主线提交。保留正式镜像、原配置和数据卷，无需重建服务。

正式版本的应用源码与两个镜像以 [v1.2.3 标签及 Release](https://github.com/WangJinyangX/CampusEats/releases/tag/v1.2.3) 为准。后续主线修正 Alpine `apk-tools` 对应源码获取与校验，未替换原 Release、正式镜像或另行发版；正式版历史与当前主线的区别见[后续交付记录](docs/verification/current.md#发布后的主线交付维护未另行发布)。Actions 的临时制品保留期不影响公开 GHCR 与正式 Release 附件。

## 开发与其他部署方式

需要改代码时按实际源码版本开发，不把当前 master 当成 v1.2.3 已发布制品：

- [源码 Docker 构建、独立环境配置及升级恢复](docs/platform-deployment.md#source-start)
- [Java、Maven 和双客户端宿主开发](docs/development.md#host-source)
- [CI 与测试入口](CONTRIBUTING.md)
- [微信小程序开发](docs/development.md#微信小程序)
- [生产接入与真实微信、腾讯云能力的验收边界](docs/production-readiness.md)

MySQL、Redis、上传分别使用持久卷。升级前独立验证备份和恢复，沿用原卷及配置。当前演示不包含真实微信身份、资金、外部通知、腾讯云服务、小程序真机或云端生产多实例验收。

## 版本、参与与许可

[文档导航](docs/README.md) · [变更记录](CHANGELOG.md) · [Releases](https://github.com/WangJinyangX/CampusEats/releases) · [Tags](https://github.com/WangJinyangX/CampusEats/tags)

欢迎通过 [Issues](https://github.com/WangJinyangX/CampusEats/issues) 提交脱敏问题，按[贡献指南](CONTRIBUTING.md)开发，并通过[安全政策](SECURITY.md)报告安全问题。

项目自有源码、文档及素材采用 [MIT License](LICENSE)。第三方依赖与基础镜像分别适用自身许可，[许可、SBOM 与对应源码说明](docs/licensing.md) 提供获取入口。
