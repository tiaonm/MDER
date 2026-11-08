## 11 Paperless 原生 GnuPG 运行依赖缺口（2026-10-24，待确认）

第10节已完成有限导出修正，InvenTree 三入口及绑定 flow 复测均已实际运行，四 Run 的数据库/签名/原字节审计为74/74；该事实不代表第二项目完成。Paperless 原三入口批次在第二个入口停止：pytest Run `28f094bb-0d90-48ee-a72e-881b70473b71` 的原始 JUnit 是1条 testcase、errors=1、failures=0，**不是测试通过**；OpenAPI Run `b314c105-2b1d-45e6-afa3-e9cd19226a02` 在第一条 `manage.py migrate --noinput` 退出1，回执为 `SUPERVISOR_INITIALIZATION_FAILED`。两 Run 的 cleanup 均已确认；schema/契约操作/标签流程均未执行。

[原日志白名单诊断](../runtime/d4/environment/20261024T094810Z-read-fixed-rc7-paperless-initialization-failure-44389389/stdout.txt)确认缺失程序为 `gpg`；原 stderr 为5633字节，SHA256 `e33a64451afec8434c0d73e959c67f0f8fb75b022004fcb7dcc3fb81f1a1e5f8`。已取得的[原批次及pytest证据包](../runtime/d4/rc7-final-public/20261024T094850Z-normal-fd5901d9/)内 JUnit 也同时命中 `No such file or directory: 'gpg'` 和 `Unable to run gpg`。原项目 `src/documents/views.py:192` 导入 `paperless.db.GnuPG`，`src/paperless/db.py:11` 在类定义时调用 `gnupg.GPG(...)`；原 Dockerfile 的运行包清单已列 `gnupg`。当前仅安装原 Python 依赖的镜像没有满足这条原生系统运行依赖，不能改项目源码或跳过导入/检查求通过。

建议只做以下有限环境修正，确认前不执行安装、构建、换镜像或业务重跑：

1. **只补系统 `gpg` 包及发行版解析出的必需依赖。** 基于现有 Paperless 镜像 `sha256:364480d769f9b8eb1b0cd93d1429c085cdec3047a39215bcecc264054a30c5af` 派生新镜像，只用其原 Debian 发行版官方源，禁用 recommends；先冻结包名/精确版本、已签名仓库元数据和各 deb SHA256，再按该有限清单安装。若解析要求删除/升级原包、改变 Python 包或使用非原发行版来源，停止并提出差异。不顺带加入 OCR、Redis、Celery、NLTK 下载或其他可选能力；本次不测加密/解密功能。
2. **来源单列并核对原依赖。** 保存完整命令、构建日志、新镜像摘要、系统包前后清单；原133个 Python 包及其文件/版本、原5包本地wheel来源链均须与旧镜像一致。新增项标记为 Debian 上游运行包，不能写成 PyPI wheel 或平台自建功能。预检查仅验证 `gpg` 可执行及版本，不运行目标业务；目标实际执行继续在原非root、断网、cap-drop ALL、无控制秘密的隔离域。
3. **平台仍用同一RC7原基线，不改源码、锁或oracle。** 46文件及基线 `8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53` 保持。单独新建环境清单/registry/settings，Paperless startup YAML仅将环境引用从v1改为新v2，另外五份YAML与全部路径/身份/预期/预算/readiness/期限保持；保存六文件新输入基线及唯一差异。旧镜像、原三YAML、原两Run、失败日志/回执/JUnit及原基线全部保留。
4. **新环境重新证明完整迁移。** 先完成当前失败批次的只读账本/签名/锁/证据核对与原管理服务正常关闭，再建新独立DB/Scopes/运行根。在上述同一冻结RC7及原平台基线下，从头运行 InvenTree 三入口+绑定flow复测，再运行 Paperless 三入口；不沿用旧通过数。外部审计须同时核对这次唯一环境差异及旧失败留存，不放宽原生OAS3.0.3/闭包或JUnit判据。若出现下一处真实缺口，保留原事实并先提出，不自动扩包或改预期。

本节是新的环境候选，实施0；需要确认是因为第9节明确规定应用镜像和六YAML不变。本次不修改平台，不以RC8掩盖环境变化，也不把失败批次计作D4出口。当前D4仍未完成，实际人时待用户登记。
