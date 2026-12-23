# 部署配置导航

本目录集中保存部署配置和运维模板；运行命令仍从项目根目录执行。

| 文件                               | 用途                                                                                                                                                                    |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `docker/web.Dockerfile`                   | 构建工作台、用户H5与Nginx镜像                                                                                                                                           |
| `docker/mysql.Dockerfile`                 | 固定 MySQL 8.4.13.1，安装经 SHA-256、RPM 签名和依赖预检的 Oracle Linux BaseOS 更新（包括 glibc、libxml2、gnutls、sqlite-libs、shadow-utils）；对应源包由 CI 核验 |
| `docker/redis.Dockerfile`                 | 保留官方 Redis 7.4.12 二进制、入口及许可，在固定 Alpine 3.24 基础镜像上安装修复后的 zlib 与 OpenSSL 库 |
| `docker/nginx.conf`、`docker/proxy-headers.conf` | 页面路由、API代理与可信代理头                                                                                                                                           |
| [后端专属 Maven 构建配置](../campuseats-server/maven-settings.xml)               | 后端源码镜像的Maven镜像源配置                                                                                                                                           |
| `dish.svg`                         | 默认演示餐品图片                                                                                                                                                        |
| `ops-config.example.json`          | 运维接入模板；复制到 `.local/ops-config.json` 后配置副本目录和告警地址                                                                                                  |
| [`production/`](production/)       | 生产环境变量与云接入模板、可信代理配置，以及 Prometheus/Grafana/Alertmanager 模板；使用 `compose/compose.production.yaml`，见[生产部署](../docs/production-deployment.md) |

[source-materials/](source-materials/alpine/apk-tools-3.0.15/README.md) 保留主线交付校验使用的固定上游对应源码及其独立许可，不属于应用运行配置，也不进入应用镜像构建上下文。

根目录仅保留默认容器入口 `compose.yaml`；`pom.xml`、`.env.example` 与 Git／编辑器配置继续使用各工具约定位置。服务器专属 [Dockerfile](../campuseats-server/Dockerfile) 和 Maven 构建配置随服务；共享 Web、MySQL、Redis 构建与 Nginx 模板统一位于 [docker/](docker/)，生产和集群场景位于 [compose/](compose/)。构建 context 始终为仓库根目录；生产场景命令显式使用 `--project-directory .` 来保持配置、挂载与运行项目的根目录。前端 `package.json`、锁文件、Vite／TypeScript配置以及后端应用配置继续留在所属模块，便于工具默认发现和独立构建。

本机 `.env`、运维实际配置和凭据保存在受 Git 忽略的目录。部署与验证材料见[当前版本记录](../docs/verification/current.md)；自动备份与恢复集状态、临时材料回收及配置、工具、业务数据保留规则统一见[恢复材料保留规则](../docs/platform-deployment.md#恢复材料保留规则)。

部署步骤见[项目首页](../README.md)，升级保护见[升级与恢复](../docs/platform-deployment.md)，运维模板字段见[日常维护](../docs/operations.md#可配置的一次性运维入口)。
