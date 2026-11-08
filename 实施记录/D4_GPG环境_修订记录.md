# D4 GPG环境修订记录（实施中）

本次仅实施[D4实施选择第11节](D4_实施选择.md)已批候选：Paperless原环境补系统gpg及原Debian官方必需依赖，原Python包、源码/锁/oracle不变。平台不变，仍为冻结RC7/46文件/原基线 `8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53`。新环境批次为 `rc7-gpg-v1`，使用新DB/Scope/运行根；原失败与原发布全部保留。人时未登记，不推算。

## 批准与开工现场

批准原件 `runtime/d4/approvals/paperless-gpg-v1/confirmation.json` SHA256 `6caa5882f11dd1eaba86d5840b1c36bfb522e5509da8c6499fa70597fd20f124`；批准前原候选SHA256 `a9e4554948ef74d2d66b232e352f918fdffb2edd38ff1a77aad89c3df94c88e4`。批准不等于安装或测试完成。

[开工只读现场核对](../runtime/d4/environment/20261024T111326Z-verify-fixed-rc7-closed-management-state-3d2525cf/stdout.txt)确认上轮四个管理容器/句柄已退休、18553/18554无监听、原RC7完整map相等；原PG与历史stopped-only临时Control保留。

[原镜像系统探针](../runtime/d4/environment/20261024T111442Z-probe-fixed-original-gpg-system-base-bbcff966/stdout.txt)只在原 `sha256:364480d769f9b8eb1b0cd93d1429c085cdec3047a39215bcecc264054a30c5af` 镜像的断网、非root、只读、cap-drop ALL容器内读取系统元数据，不挂项目或秘密。真实系统为Debian12/bookworm、Python3.12.15，原APT两个URI为deb.debian.org/debian与debian-security（bookworm/updates/security），原archive-keyring SHA256 `506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017`，gpg缺失。探针自然exit0后按原PID身份精确非强制清理，cleanup=true。VM数据盘当时可用约41.2 GB，不以C盘缓存构建。

## 准备边界与证据链

仅从原bookworm官方源请求gpg、禁用recommends，APT先模拟；任何原包升级或删除都拒绝。临时准备容器下载并保留原签名InRelease、原keyring摘要、gpgv原校验回执、完整解压Packages及其在InRelease内的SHA256/size，再与实际deb的版本/架构/大小/SHA逐项绑定；冻结有限包清单后才从这些原字节断网dpkg派生新镜像。APT认证遵循[Debian官方说明](https://www.debian.org/doc/manuals/debian-handbook/sect.package-authentication.el.html)的签名Release→Packages→deb链；[apt-get官方手册](https://manpages.debian.org/bookworm/apt/apt-get.8.en.html)对应download-only和no-install-recommends。这里保全原工具校验回执，不称独立供应链复核。

前后inventory覆盖完整site-packages、其余/usr/local解释器/标准库文件、Python符号链接、原/opt/d4-parser及原133锁定分布，真实逐map比较；全部已安装分布及原系统包亦保留，新系统包集合必须精确等于输入清单。只预检查gpg --version，不运行应用或加密/解密。Debian来源单列于外部环境来源附件，不塞进平台只接受本地sdist的wheel来源字段，也不改冻结报告或已提交事实。

新六YAML输入中仅Paperless startup environment_ref改为v2，五文件原字节保持；原三类配方路径/预期/身份/预算/readiness/超时不改。新独立库和Scope就绪后仍须两个项目从头共七个Run，pytest必须实际原XML指定节点passed/exit0、errors/failures/skipped=0，不能以completed或接入检查通过代替。

截至本记录创建，尚未安装系统包或执行新业务；D4未完成。后续按实际原件追加，不覆盖提出时状态。


## 实际依赖准备完成（原件时间2026-10-24 11:23 UTC）

一次具名准备任务 `gpg-environment-20261024T112331Z-b5e9588a` 成功，机器耗时 **28.420874秒**；没有运行应用或原项目、没有源码构建。新镜像为 `sha256:3a1497618e316bebdcdb27ed43059fd286500fa07b7ca069d633648349870a59`，父镜像仍为原364…；[环境manifest原件](../runtime/d4/system-dependencies/acquisition-20261024T112521Z-f69a02e5/originals/system-dependencies/paperless-gpg-v1/20261024T112331Z-b5e9588a/environment.json) SHA256 `a8568cad4136b9cc5972758dfaf43165b9da5369a90bb24602ceb39fad58c012`。

只由 `gpg` 请求解析出的以下3包，全部是原Debian bookworm官方二进制包；禁用recommends，没有升级或删除原系统包：

| 新增包 | 精确版本 / 架构 | 原deb SHA256 |
| --- | --- | --- |
| gpg | 2.2.40-1.1+deb12u2 / amd64 | `5bb24757dc7206f42f419cc1309a4496d1e8ef2b1b539e095ad1c173ef6aa65d` |
| gpgconf | 2.2.40-1.1+deb12u2 / amd64 | `ce17a8b76468d3f4d6448efdeb5dab8a2613a9e0eb2c37f0987418a0d3ebd5a0` |
| libassuan0 | 2.5.5-5 / amd64 | `5912430927da16ccc831459679207fdbb9dfc5a206f2bab8d6f36d5a1ab53e25` |

[原包输入](../runtime/d4/system-dependencies/acquisition-20261024T112521Z-f69a02e5/originals/system-dependencies/paperless-gpg-v1/20261024T112331Z-b5e9588a/package-inputs.json)在安装前写定；原gpgv对三份InRelease均exit0，完整Packages与签名SHA256/size逐项相符，再与这3个实际deb的控制元数据/原字节核对。仅在一次性下载域将原官方URI的传输从HTTP改HTTPS，没有增加发行版/源；派生镜像构建使用这些冻结deb，网络none，无pip调用。原标准docker image inspect数组的stdout原字节保存，未改成自定义对象冒充原件。

[原前后Python比较](../runtime/d4/system-dependencies/acquisition-20261024T112521Z-f69a02e5/originals/system-dependencies/paperless-gpg-v1/20261024T112331Z-b5e9588a/python-comparison.json)重算一致：原锁定133分布、实际134已装分布、site-packages **16,692**普通文件、其余/usr/local解释器/标准库 **1,073**普通文件、parser **35**文件及 **15** Python符号链接均未变。原系统包的版本/架构逐行保持，新增集合精确为上述3包。独立非root断网预检查只执行 `gpg --version`，实际`gpg (GnuPG) 2.2.40`、exit0，不测加解密或导入项目。

三个准备容器均有原PID/starttime、真实退出及精确ID消失核对，cleanup确认；此沿用准备器的进程/Docker确认范围，**不声称已独立观测其所有cgroup/子孙进程**，也不是管理服务统一优雅退出验收。原构建命令含Docker build既有中间容器清理参数，未对目标或管理服务使用强制删除。[72个原件回收清单](../runtime/d4/system-dependencies/acquisition-20261024T112521Z-f69a02e5/acquisition.json)总58,251,386字节、archive SHA256 `9f230ce2d0db09ded5c9ed50d46a9546dc9418a429413e86e83e8ffad70f9455`，没有改写。完整索引体积属于外部环境输入，不放入单Run证据，平台/HTTP/schema/报告各原资源限额保持。

静态复核在派发前发现image-inspect数组形状不一致，已修为原stdout数组；派发源码SHA256 `50e074544ed5aa87371381c530cd1b85e025adf4338dcd5a11abad7315890a87`。该复核属于同一实施会话的自查，不是外部独立质量/供应链复核。

本步骤只证明受控环境准备完成，不能转算为pytest、OpenAPI、业务流程或D4迁移通过。两个项目七个新Run尚待独立DB/Scope准备后从头执行；原上轮6Run和失败证据保持，人时仍待登记。


## 新独立环境与正式执行起点

新库 `quality_d4_rc7_gpg_v1`、随机Workspace/Scopes及新运行根已准备；7阶段实际结果位于[本批准备记录](../runtime/d4/normal-sequence/rc7-gpg-v1-foundation-20261024T112948Z-fe708e16/)，原30项真实预检满足。新pending registry SHA256 `18d1cfd31efafab8eebe76400b7b1c686835c38a89c24a7bdaef536160acac6e`；原profile SHA256 `e43f9f41c78989e23cb59a4b2e75d0d8273bb12cd90dd1c944816c8642eb1577`。原六YAML输入基线 `50b8e0e8f89234c7f5506e1cdbdfde4f385f6c9513812f19d75b6671614585cc`，仅Paperless environment_ref一行变动。

第一次ready准备在容器创建前失败（FileNotFoundError），[原失败](../runtime/d4/normal-sequence/rc7-gpg-v1-ready-20261024T113026Z-3ec59d4a/prepare-ready-result.json)保留。只读确认新输出父目录`ROOT/environment-preparations`不存在、三份only-settings副本及四份gpg来源引用已存在、没有create-dispatch；原代码创建二级输出时漏了parents=True。原catch未保存FNF路径/原栈，不能声称从原trace读到源码行。对缺父目录的真实临时目录负例复现后，新外部`operate_ready_v2.py`只修受控父目录创建、限ready/publish两阶段，并把后续异常traceback留在私有driver.stderr；平台、输入、参数及已部署25源原字节不改。新任务目录重新准备成功，不复用原失败的partial输出；原失败不是业务Run。

[新ready两阶段实际记录](../runtime/d4/normal-sequence/rc7-gpg-v1-ready-v2-20261024T113502Z-46b81eb8/)均successful/own-cleanup true。环境manifest SHA256 `c9ea6276df3a7fc0f72061be4020950efa273f9fd031daf0a81564dbe6769203`，最终binding SHA256 `2fb3b9b500d1f509f8ad317640474eb703a19181fd36ddd4f238805eeb8ebd4c`。[18个公开原件](../runtime/d4/gpg-ready-public/20261024T113653Z-ba9d043e/acquisition.json)原字节回收，没有读取运行settings或私钥；原profile绑定准备时的pending摘要，ready摘要不同是后续事实，不能改旧profile求一致。

[同版已部署审计器的native文件校准](../runtime/d4/environment/20261024T113722Z-precalibrate-fixed-gpg-ready-original-files-56353653/stdout.txt)真实核对私有settings原SHA、binding和完整gpg来源通过，数据库/API/Docker调用均0、远端写0、私有值未导出。校准只证明文件解释链，不是业务出口。外部六审计源已在新`operator/gpg-audit-v1`独占部署，原工具保留；它将要求第一4Run/80具名检查和最终7Run/131具名检查的真实结果，缺任何必要原件都拒，不将这些数字预填成功。

两台pending准备服务经原CID/原PID起始时间、事务/数据库/文件前后图、cgroup与监听门禁后各一次正常mTLS shutdown退休；[原结果摘要](../runtime/d4/environment/20261024T114114Z-retire-fixed-gpg-pending-pair-818850f2/stdout.txt)cleanup true、shutdown2、signals0。结果原SHA `ba463ab78c9afadd61c53698f104c03424450dfcfcf0efc66a1e3f4c4d45c310`。一次本机短入口构造超过Windows命令长度，在进程/SSH派发前失败；改保存独立短入口后才首次实际派发，不是重复shutdown。新bootstrap按原自然exit0及完整原身份退休，stop/signals0。

[正式新Control/InvenTree Supervisor启动原件](../runtime/d4/environment/20261024T114235Z-start-gpg-v1-first-ready-pair-7f43341a/stdout.txt)确认已退休准备服务的ID/name/PID消失、端口空闲后才启动两角色。只使用原aa管理镜像及既有权限/挂载；没有增加CAP或变更VM。正式首项目三入口任务 `project-checks-rc7-gpg-v1-inventree-20261024T114242Z-4cf99e0a` 已唯一派发，首新Run `45a4c575-6d08-42e3-a309-ba6e9e173fe5`、Scope `54a046a3-fa37-4113-a55b-cbbdbd5605f5`。截至本阶段，pytest回执finished/error=null/cleanup true，OpenAPI正在初始化；**尚未把接入完成当作JUnit passed或D4完成**，后续仍须原XML、完整Audit及真实收尾。

实际人时已向用户询问，收到前不从会话/机器时间推算，当前值仍null。下列组件全部属于本地纯/原件静态检查，不与七Run正式业务结果相加。

| 外部组件批次 | 具名项数 / 性质 | 原结果 |
| --- | --- | --- |
| 新准备与foundation接线 | 19 / 本地纯，零跳过 | [原结果](../runtime/d4/components/20261024T112913Z-gpg-v1-foundation-final-eb91480d/result.json) |
| 新审核/采集/收尾guard | 17 / 本地纯，零跳过 | [原结果](../runtime/d4/components/20261024T113251Z-gpg-audit-collector-3e3b258a/result.json) |
| ready父目录修复 | 5 / 本地纯，含真实临时目录缺父目录负例 | [原结果](../runtime/d4/components/20261024T113414Z-gpg-ready-v2-repair-83e715e9/result.json) |
| pending退休绑定 | 5 / 本地纯，零跳过 | [原结果](../runtime/d4/components/20261024T113958Z-gpg-pending-retirement-a24310ef/result.json) |
| 正式启动/项目派发/安全观测 | 7 / 本地纯，零跳过 | [原结果](../runtime/d4/components/20261024T114218Z-gpg-execution-wrappers-9ac56170/result.json) |

## 首项目四 Run 的实际结果与收尾阶段差异

新环境的 InvenTree 三入口和绑定复测均已完成；[公开原件回收](../runtime/d4/rc7-gpg-final-public/20261024T115427Z-normal-06394f9d/)保留21个原件和4个原报告ZIP，没有重写报告。四Run依次为 pytest `45a4c575-6d08-42e3-a309-ba6e9e173fe5`、OpenAPI `8c7f4708-e34a-46d0-9331-dc74774c7a30`、flow `5ebb6c36-8e65-49c1-b053-8710f0758425`、绑定前一flow的复测 `51e98ff3-b393-4782-8442-7a551dbd065b`。原JUnit指定节点1 passed、0 failure/error/skip；完整原生schema为2,379,012字节、3.0.3；flow三步与复测三步均观察一致，复测3项未变化。

原数据库/签名/原字节/OS停止/账本/锁审计为 **80/80**，结果原SHA256 `3ef55ceb8fa65cf7e2fef26ed7b8b9f28a5a3369aae1154b8bbcef0c328f6a04`。这是四Run及新环境来源的事实核对，不是独立专业判定，也不代表第二项目完成。[本地报告交付复核](../runtime/d4/report-qa/gpg-first-20261024T115913Z-a587c33b/result.json)为94/94，包含原ZIP、证据摘要、相对链接、模板/元数据、原JUnit、契约和复测关系；其计数不与产品检查相加。首次本地复核因复核器对规范化JSON的编码口径错误而失败，旧记录保留，修正复核器后重验同一批原字节。

首项目Supervisor经一次正常mTLS shutdown后已真实停止、非强制移除、句柄归档。原外部操作器SHA256 `8ae51809a07b890127ea920a00226e0c220fe35c198ba88a4ced4869b25c3c6e` 在上述动作后的最后一次额外门禁收到固定错误 `old RC7 DB has active/open/prepared transactions`，未生成成功result，总收尾标记仍在。原失败、shutdown意图/ACK、物理停止事实及退休后的数据库/文件核对均保留；未保存当时具体计数，不能据后续零计数反推最初是哪类事务或哪台服务导致。

随后只读核对原CID/名称已消失、原PID身份不活跃、18554无监听，原Control仍为原PID/starttime；[十次有限事务计数观察](../runtime/d4/environment/20261024T120649Z-observe-owned-gpg-transaction-counts-8ec9c3bc/stdout.txt)均为零。原物理停止记录保存了cgroup终止事实，但没有保存当时路径字符串；本次从仍活动Control的实际宿主路径得出的同级路径只列为辅助观察，不冒称原路径的独立重观测。

按[统一核清规格§6](../框架设计/未知与残留核清.md#6-只读报告与服务退休)，下一步仅重核固定原件、原对象现状及原15秒数据库/文件门禁，续办同挂载边界的固定总标记归档，并追加独立完成事实；不重复shutdown、remove、signal或业务执行，不把原失败改成原操作器成功。Paperless尚未启动，D4出口仍未完成。

人时补录结果：用户于本轮回复“我忘记了”，因此D4实际人时为**未知**，不填0、不继续伪作待确认估值，也不由机器或会话时间倒推。机器运行及等待仍各按原件记录；此处不补造历史人日。

## 固定元数据续办完成与第二项目启动

[本案固定续办](../runtime/d4/environment/20261024T121208Z-finalize-gpg-first-retirement-metadata-only-be21aad4/stdout.txt)已成功，追加事实SHA256 `a15a07af573280e2f2f7575b1e182481f8031b2fa0f9b36df54206e90742528d`。生产者为新的外部finalizer `4a6ea7d957a8aa1af370332fd952611c1ed59874765bb48c1e47a388b9dc98a9`，仍明确原8ae操作器未成功；七份固定原件、80项原审计、原Control完整身份、已退休Supervisor现状及原15秒数据库/文件门禁均重核后，仅续办固定总标记的同挂载原子归档。新增shutdown/remove/signal/业务动作均0，原失败及历史cgroup路径缺口保留。新生产者与消费者的真实schema/路径/双源摘要及无覆盖归档有[11项检查](../runtime/d4/components/20261024T121116Z-gpg-first-metadata-final-71d9838a/result.json)，不同于业务验收。

原Control保持；[新Paperless Supervisor启动](../runtime/d4/environment/20261024T121216Z-start-gpg-v1-second-after-metadata-finalization-de2a3e5f/stdout.txt)核新追加事实后才执行。第二项目三入口任务为 `project-checks-rc7-gpg-v1-paperless-20261024T121223Z-7a2bcade`；沿同一RC7、原基线、原oracle和新环境binding，未加入PG/Redis/Celery/compose。新pytest Run `66a376a4-a034-4577-a4af-8c974013a96f` 的[原JUnit只读核对](../runtime/d4/environment/20261024T121414Z-read-fixed-new-paperless-original-junit-a1d7bd2a/stdout.txt)为指定节点1 passed、failure/error/skip均0、exit0。首次只读观察器漏写原类名的`src.`前缀而拒绝；原观察失败保留，新v2只修观察器预期，未改平台、oracle或XML。

用户根据旧失败提出多服务/不适用的分类建议。本次原两错误已从原日志和XML确认是缺gpg，不能把未证实的PG/Redis依赖改写成原根因；新结果亦不得覆盖旧失败。完整生产多服务形态与当前最小切片分开，[B-013](../规划/backlog.md#b-013-多服务目标运行时)登记未来需求，本轮不实现。缺少schema端点与初始化错误在语义上不同，但本轮不会临时加入`not_applicable`或改冻结四判定；原生端点是否存在仍以实际schema/HTTP原件核定。

## 本轮七 Run、最终报告与管理收尾完成

Paperless三入口均实际完成并cleaned：pytest `66a376a4-a034-4577-a4af-8c974013a96f`、OpenAPI `7b9bc2ba-d87b-4ecb-bec7-2990f1a38e86`、flow `3d68a363-097e-476a-9fd5-37c86e5e2428`。其原生schema端点本次真实返回完整 **598,477字节 / OAS3.0.3**，所选操作登记/选择/支持/执行均1；不是“没有schema”或`not_applicable`。标签流程六步均观察一致，原pytest指定节点1 passed、0 error/failure/skip。契约所选响应仅约束object形状，没有字段语义约束，不能将其外推为业务正确或全API通过。

与本轮首项目四Run合计**7个新Run / 7份报告**；原检查按单位分列为2条JUnit记录、2个所选契约操作、9步初跑流程及3步复测，不互加为能力覆盖。首项目绑定复测的3项均未变，第二项目没有额外绑定复测，符合原确认的七Run出口，不临时扩大。两项目的原源码、锁、oracle、每项目三YAML及同一冻结平台46文件均重核；环境差异仍只有已批的Paperless环境引用及系统gpg三包，没有新增多服务编排、改变平台基线或升RC8。

[最终131项原审计](../runtime/d4/rc7-gpg-final-public/20261024T121650Z-normal-a093b7c6/originals/environment/database-audits/rc7-gpg-v1/both-projects/20261024T121559Z-54d9e17c/result.json)为17项×7Run+12项全局，全部满足，原SHA256 `9e5eb41b0f3868b01dd0a4666fb84e837cdaf1931e377b3f0b7cebbabd757761`；包含原节点真正passed的严格核验、签名/原字节、原目标/Scope/来源、五层账本、锁及旧失败保留。具名表见[D4验收记录](D4_验收记录.md)。[27原件/7原ZIP回收清单](../runtime/d4/rc7-gpg-final-public/20261024T121650Z-normal-a093b7c6/originals/acquisition.json)排除项0、无原件重写，回收归档SHA256 `6e2bf28ca97bf7e82354a2cd7d45107f9835600273cb40f5b4489a63ba5b94f4`。

[本地最终交付QA](../runtime/d4/report-qa/gpg-final-20261024T122222Z-47f710ac/result.json)新验 **155/155**，原SHA256 `b1187b79362610f1ffbed429b5135a427b550f34305822072f6d5f997d5e0696`；核27原件、7原ZIP、121载荷与7manifest、128个包内相对链接、两个原JUnit、两个完整原schema及原解析器重编译、按原单位分列的观察与原配方、同Scope复测、模板v3/生成时间及覆盖分母。原四份首项目ZIP及全部平台字节未变；不复用94项旧成绩。QA与审计属于本轮自查，不构成独立质量/安全复核。

最终管理操作器独立锁源 `02fd1d5e09cce3ed58dcdb154ffe3e0b17a5b0dd312316474e8c638aedc2d2ca`，以真实七Run、两Scope及131项原件作前置；[9项本地绑定验证](../runtime/d4/components/20261024T121909Z-gpg-final-pair-bound-75e7622c/result.json)含真实审计正例和缺节点/来源、错基线、多Run等反例。未使用的最终模板已在shutdown前保存实际原PID的`/proc/.../cgroup`原文、完整原容器身份、绝对/相对路径及SHA，再由停止事实引用；未修改已用首操作器或补造其缺失字段。

[实际最终mTLS收尾](../runtime/d4/environment/20261024T121956Z-retire-gpg-final-ready-pair-mtls-only-7f060162/stdout.txt)为Control和Paperless Supervisor各一次正常shutdown，共2次，signals0、force=false；各原PID/starttime、原cgroup、监听与daemon状态核真实停止后，精确ID/名称消失、非强制移除并归档句柄。每阶段仍原15秒数据库/文件门禁：无活跃/开放/预备事务，无未结预算/锁/unknown，前后完整图深等、可信写入树无临时半写、staging为空；声明的历史Run scratch只保留原字节摘要，不冒称可信平台提交。总标记同挂载原子归档。原成功result SHA256 `737aaf6872f3290fa6fbf367a5ed00d97b310bd13697a8a0ccc549376bf4b059`；[22公开收尾原件](../runtime/d4/management-public/20261024T122159Z-2f3eb75e/acquisition.json)总2,872,229字节，清单SHA256 `3e0e36d958936594f2d2bad411b487b84746f33d444cf831af58b2a28bc41228`。回收读取固定公开JSON，未获取settings/凭据/inspect原文或发任何服务动作。

管理服务本轮已退场，PG与历史stopped-only临时Control及原责任记录仍保留，未做全局prune。正常mTLS退出不证明B-012的统一TERM/INT handler及应用优雅排空已交付；原result亦明确`graceful_application_exit_proven=false`。本次完成的是D4已确认的最小迁移检查点，不代表P阶段、完整项目/多服务/全API/安全检测通过。

机器时间单列：新首三入口批次426.317896秒、首流程绑定复测158.083480秒、第二项目三入口174.602690秒；三批总759.004066秒，不含准备、批次间等待、历史失败、外部审计和收尾。gpg准备28.420874秒、最终原审计4.875817秒各自另记。**用户无法回忆实际人时，仍为未知**，不据此折算人日。[最终报告索引](D4_报告索引.md)为本轮交付导航，历史阶段索引保持原语境。

最终QA的原`human_hours=null`准确保留缺值，但其末尾“pending user confirmation”文字未反映用户“我忘记了”的新回复；[追加澄清](../runtime/d4/report-qa/gpg-final-20261024T122222Z-47f710ac/human-hours-clarification.json) SHA256 `445a771dcf75755c4bb9bbd02ec05668cfc22245f65bc07361509c665a7be14c`绑定原QA `b118…`，明确未知原因，不改原QA、不重跑155项或把缺值当0。

本轮手册只更新3处：开工入口补D4回读索引、1.3以真实父目录/真实产消互认替换旧坑并保留D1 UTF-8测试引用、3.3明确无法回忆时保留未知；全文仍60行，不新增产品能力或重写手册。
