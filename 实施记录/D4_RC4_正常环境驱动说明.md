# D4 RC4 正常环境外部驱动（尚未实际准备）

平台已经按 [RC4 原生组件批次](../runtime/d4/components/component-rc4-20261023T023936Z-e1e8bc75/acquisition-20261023T024004Z-3365a5cf/acquisition-verification.json)冻结，45 文件原基线 SHA `9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390`。该批351项平台、27项当时 operator 夹具及真实 Mounts 原件形状均满足，零跳过；**本页新增正常驱动不在那一批成绩内**。

`verification/operate_d4_normal_rc4.py` 是平台外 operator 工具，只允许固定 Kali/D4 根、固定 RC4 原基线、已核两镜像及原三类 YAML。它不执行项目/pytest/业务 HTTP，不停止旧服务，不代替管理复核。原未决运行先完成获批准核清和旧服务真实退休；正常服务启动时仍受原 exact handle/retirement 守卫约束。

省略 `--execute` 没有任务读取或操作。实际调用须显式传 `--baseline-sha256` 上述原值；单次只派发一个阶段，返回 `dispatch_only=true / phase_completed=false`，**SSH/driver PID 和退出0仅是派发回执**。必须先检查输出中的精确 `operator-jobs/<job>/result.json`：阶段 successful、所有命令exit0、实际 operator 容器/PID结束和无 force 清理确认后，才能进入下一阶段。业务/平台服务的运行责任另在正常 service handles 内，不能把 operator cleanup 当作它们已停止。

| 顺序 / phase | 行为与出口 |
| --- | --- |
| 1 `prepare-profile` | 核原 pending 原SHA，独占创建新的 `registries/pending-rc4-v1.json`。用本批空 `profile-root` 映射容器内 ROOT，实际 ROOT 不挂；只读叠加原两个 DB 凭据文件、owner/source/config/release/原baseline。PKI先只写新 staging；host核40个预期新文件闭集，逐独占copy到实际新 rc4 私有/runtime 路径，最后发布公共 `profile-preparation.rc4.json`。staging含私钥，禁止整体公开回收。 |
| 2 `create-fresh-db` | 只用原集群/admin角色一次性 `CREATE DATABASE quality_d4_rc4 OWNER d4_admin`，`psycopg.sql.Identifier`，连接/SQL时限5/10秒；库已存在即拒绝，不drop/修复旧库/改角色。 |
| 3 `migrate` | 对新库调用已核 normal setup，全量冻结迁移；原其他库/历史不变，保留 setup-events。 |
| 4 `bootstrap` | 原 exact bootstrap role，只对新库/foundation；额外核实际容器 exited/Pid0/ExitCode0，不能只取Docker start ACK。保留stopped句柄及原started/OS观察。 |
| 5 `start-pending` | 新Control及InvenTree Supervisor，仍两项目 prepared=false；逐完整句柄和实际PID核 running，不自动停旧服务或重启stopped句柄。 |
| 6 `preflight` | 真实30项PG/mTLS/Scope/未prepared负例，含Supervisor四项；必须30项实际满足、零未执行。只读执行目录/源配置，单独新输出目录可写，不挂Docker socket。 |
| 7 `prepare-ready` | 显式 `--preflight-result <实际30项result.json>`；核版本/原baseline/原Control设置SHA及所有30项。原5wheel精确副本、两label修复图/inspect、两原recipe、原builder baseline均按SHA复用；只挂3个only-settings暂存目录，无私钥/DB凭据/whole ROOT/新增capability；不安装、构建或执行项目。 |
| 8 `publish-ready` | 显式 `--preparation-job <成功且已确认operator清理的prepare-ready job名>`。核manifest/全部原输入/ready registry及两图SHA，三份设置仅允许registry路径/SHA变化，再独占创建实际 `settings.ready-v1.json`，不覆盖原文件或自动切服务。 |

用项目根已准备Python调用，例如（实际命令有副作用，先去掉 `--execute` 可看准备说明）：

```powershell
& .\env\d2\Scripts\python.exe -X utf8 -B .\verification\operate_d4_normal_rc4.py prepare-profile --baseline-sha256 9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390 --execute
```

其余阶段沿同一命令替换 phase；第7、8阶段增加表内明确的原件引用。guest需已由root部署冻结release/原baseline及 `operator/runtime-rc4/` 下所引用工具；本驱动不安装依赖或上传产品release。

成功后 pending→ready 的正常服务关闭/真实退休/新设置重建，以及两个真实项目三入口和绑定复测，继续走原有 exact setup/run接口，由root明确安排；不得重bootstrap或换foundation/generation。所有实际Run仍须同一RC4完整平台/原baseline，不能以本工具或功能完成作D4出口。

目前只完成[本地8项纯夹具与嵌入Python语法检查](../runtime/d4/components/normal-operator-local-20261023T025418Z-88f4c07a/result.json)，具名结果在同批 `stderr.txt`；交叉只读审查已核具体mount/输入shape，并补齐preflight所需两张Supervisor公共证书的精确只读挂载（不带其private key/receipt key），另加缺证书及外Scope证书负例。没有执行本页任何Kali正常准备阶段，仍须以新批实际结果确认，不能将本地检查标成真实PG/mTLS/环境准备通过。
