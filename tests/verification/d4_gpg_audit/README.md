# RC7 GnuPG 环境变体的外部审核与交付

仅适用已批准 §11 的 `rc7-gpg-v1`。执行平台仍为原 `0.4.0rc7`、46文件和基线 `8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53`。旧顶层工具、平台、发布与原件均未改。各入口缺省只输出准备信息，无任务读写或网络。此目录中的测试夹具明确不是实际环境或未来Run事实。

## 审计

将四个运行模块 `audit_d4_database.py`、`audit_d4_rc7_gpg.py`、`bindings.py`、`retirement_guard.py` 和 `prior-failure-retention.json` 原字节部署于指定guest根的 `operator/gpg-audit-v1/`。审计使用宿主已有Python/psycopg/cryptography，执行 `python3 -I -B`；仅连接 `quality_d4_rc7_gpg_v1` 的既有运行角色，只读repeatable-read，连接5秒、锁5秒、语句10秒。不触发API、Docker、安装、项目代码或业务请求。

`audit_d4_rc7_gpg.py` 的显式参数：

- `--phase first-project`：严格4 Run/1 Scope，InvenTree顺序pytest/OpenAPI/flow/绑定原flow复测。
- `--phase both-projects`：严格7 Run/2 Scope，在上述四项后加Paperless三入口。
- `--selection-file`：仅新根 `normal-final-selection/rc7-gpg-v1/` 下原件；`--selection-sha256`绑定该文件。schema为 `d4-rc7-gpg-final-selection/v1`，其余字段沿旧selection：platform_version/baseline_sha256/projects；每project仅workspace_id/scope_id/runs，每Run仅run_id/entry/baseline_run_id。没有实际ID前不得填造文件。
- `--environment-binding`及`--environment-binding-sha256`：只读新准备批次的 `environment-preparations/rc7-gpg-v1/<batch>/environment-binding.json`。
- `--old-failure-record`：固定 `operator/gpg-audit-v1/prior-failure-retention.json`；`--old-failure-sha256 b935a33b5ff0f7eeb9d50921cc4dde308a3a5a09ca290dd9f0ff15db2df374a2`。只读固定旧两个Paperless Run的六份原件，不访问其他旧Scope或重跑旧业务。
- `--execute`：有显式真实绑定后才执行。缺项即拒绝，不寻找旧profile或替换镜像。

审计读取：完整原RC7 release/baseline，新control settings/db运行凭据及receipt公钥、新registry、两原源码全树与六YAML、两角色新Supervisor receipt/journal、原intake/store；各路径由保护binding与固定variant限定。准备来源读取仅引用到的 `system-dependencies/paperless-gpg-v1/` 原件：完整签名索引、原deb、两个完整inventory、安装/签名验证原日志等；该**外部准备原件**有128 MiB单文件读取界限，以容纳原完整Packages。其他文件读取界限不变，平台HTTP/schema/证据/报告上限没有改变。

逐文件重算两源码与六YAML、只允许Paperless环境引用v1→v2；重算原133及全部已装Python分布、所有site/interpreter/parser文件、Python symlink和版本不变；按原InRelease SHA256/大小表核完整Packages，再核三份deb及系统清单差异。原gpgv状态/回执保全不冒称独立仓库验签。JUnit额外核指定原节点、exit0/exited、1passed、0failure/error/skip/xfail、无解析/声明矛盾且与正式Observation一致；completed本身不足以满足测试出口。

结果写新 `database-audits/rc7-gpg-v1/<phase>/<batch>/result.json`。完整有效结果包含17项/Run、12项公共检查；实际是否满足以本批原结果为准，不预填80/131成功，不沿用旧74/122成绩。人时为null。旧失败保全仅核其原字节及历史审计，不声称重新实时核验旧库。

## 公开收集

另外部署 `collect_d4_rc7_gpg.py` 至同一固定目录。宿主工作区执行本文件，提供 `--audit-result`与`--audit-sha256`、一个或多个 `--result-path`、`--execute`。只接受新 `acceptance/rc7-gpg-v1/{inventree,paperless}/<batch>/result.json`；原成功批次声明的全部包须恰好覆盖该4/7 Run审核，任何必要ZIP被拒则停止交付，保留原件。

沿原已批准v2的有限schema元数据识别、具体凭据拒绝、精确kind/task/source的4 MiB例外、普通成员2 MiB、ZIP总16 MiB/采集总64 MiB、原字节与相对链接核对。仅通过已有固定SSH CLI只读公开文件，不读DB/私钥、调用API或启动项目。

Debian系统包不塞入冻结报告的 `locally_built`。原report/context/ZIP原字节保留；外层交付加入原准备manifest/输入/批准/比较原件和新生成的 `environment/environment-provenance.json` 来源投影，明确它是外部环境补充，来源为 `upstream Debian binary package`，与原本地wheel来源分列。生成投影不是原报告原件。输出在宿主 `runtime/d4/rc7-gpg-final-public/` 新批次。回收与离线摘要核对不是新Run、独立质量/安全复核或新的DB提交证明。

## 收尾保护

`retirement_guard.validate_audit()`供既有受信正常生命周期编排核对完整4/7 Run审计，拒绝错误/未清理Run、缺JUnit/预算/签名/原字节检查的记录。实际新服务完整身份尚未提供，两phase绑定均为空，`retirement_guard.py --execute`在任务I/O前拒绝。它没有发信号、重复shutdown、强制删除或通用容器选择入口；后续只能在真实身份出现后，另绑定既有正常mTLS关闭与OS/事务门禁，不把审核通过或ACK当作停止。

## 验证范围

`test_gpg_tools.py`为本地纯/受控原件检查，无网络、容器、PG或项目执行。`fixtures/`中六份旧故障文件、批准和YAML是已回收公开字节的测试副本；合成registry/image/签名回执均明确只用于边界验证。真实系统来源另有离线原件重算记录，不能与本批纯组件相加冒充D4迁移完成。
