# D4 RC3 运行工具说明

本页补充[已批准的单例未知复核选择](D4_已创建未启动_未知复核补充选择.md)，保留原 [RC2 运行说明](D4_运行说明.md)。当前已完成外部工具及隔离 Linux 组件检查，尚未由本工具迁移、启动或退休业务/管理服务；旧 Supervisor 退休仍须先有最终管理事实提交。

正常执行使用同一个 `releases/platform-0.4.0rc3` 和它的**原基线**，第一项目三入口、绑定复测和第二项目三入口均须在该最终版实际重跑。原 RC2 release、数据库、原件和 unknown 历史保留，不能移写旧成绩。

最终冻结为 45 文件，[原基线](../runtime/d4/baselines/platform-0.4.0rc3.json) SHA256 `392bed8ac03e2ae6e40cab78299f5d4a936b8b26776e0b5d8541b6ebe8950722`。环境准备的 `--execution-baseline-sha256` 显式使用此值；不得重生成基线替换它。

## 正常 RC3 profile

仅指定 Kali 的 `/srv/quality-platform-d4-6a76cca0b89a`。三个准备工具省略 `--execute` 都只输出说明；不查询就绪，不启动业务。

| 工具 | RC3 参数与行为 |
| --- | --- |
| `prepare_d4_profile.py` | `--profile-revision rc3 --root ROOT --platform-root ROOT/releases/platform-0.4.0rc3 --baseline-path ROOT/baselines/platform-0.4.0rc3.json --registry-path 新pending注册文件`。生成独立 Scope、证书和 `profile-preparation.rc3.json`；私有、runs、intake、journal、store、docker-config 均在各自 `rc3/` 子目录。保留现有集群角色密码，仅新库名为 `quality_d4_rc3`；绝不覆盖旧文件。 |
| `setup_d4_linux.py migrate` | `--root ROOT --settings RC3原Control-settings --admin-settings ROOT/preparation-secrets/rc3/db-admin.json`。只迁移已经由受信 operator 精确创建的新库；不新增创建数据库入口。原 RC2 的追加 0005 由管理 operator 仅按其冻结 SHA 单独应用，不经此正常全迁移入口。 |
| `prepare_d4_environments.py` | `--profile-revision rc3 --execution-baseline-sha256 最终原基线SHA --control-settings RC3原Control-settings`；其余沿用原 builder baseline、五项 `--wheel-sha NAME=SHA`、两项目 recipe/image/标准 inspect 参数。完整核原 source/三 YAML、最终 release 全文件及 SHA，另写新 ready registry、新 suffix settings 和 manifest；不改原 RC2/RC3 settings。 |

RC3 环境只接受已核标签修复镜像：InvenTree `sha256:d853e2da72b65e6068e5f58562d93d377b451678e68def3b7e8bb1df3d8a0ce7`；Paperless `sha256:364480d769f9b8eb1b0cd93d1429c085cdec3047a39215bcecc264054a30c5af`。拒绝 image 中任何执行保留 `quality-platform.d4.*` 标签。原安装来源、五包构建和平台准备 RC1 绑定仍原样保留，执行 RC3 另列；不把依赖图重制当成项目重跑。

正常端口仍为 `18553/18554`。旧服务必须先真实结束并按原句柄退休，才可复用端口和角色；已有 stopped 句柄不会自动重启，未决 retirement 标记会阻断重建。`setup start/bootstrap` 及正常迁移会拒绝 RC3 版本文字搭配 RC2 的 release、DB 或运行目录。

## 原 RC2 Supervisor 的唯一退休例外

管理实例单独使用 `18555/18556`，由管理专用工具准备；不得用正常 setup 启动它，也不得提供业务 register/run/action/bootstrap。root 先完成最终核清事务，并经原 mTLS 正常关闭旧 Control；保留其 stopped 句柄，暂不退休，供下一步只读守卫核验。

唯一新动作如下，**实际命令必须等最终核清提交后**在具有已批准宿主 PID/cgroup 视图的受信 operator 内执行；不得增加 capability、挂载整个 ROOT 或把权限交给 Worker/SUT：

```sh
python -B "$TOOLS/setup_d4_linux.py" retire-approved-supervisor \
  --root /srv/quality-platform-d4-6a76cca0b89a \
  --role supervisor-inventree \
  --management-profile /srv/quality-platform-d4-6a76cca0b89a/management-recovery/rc3-v1/control-settings.json \
  --management-client-settings '<原InvenTree operator的管理六字段配置>' \
  --execute
```

六字段只允许固定 `https://127.0.0.1:18555`、原 Scope 和原 operator 证书/密钥/CA 文件引用。工具只向 `/management/report` 发送固定 Run UUID，核最终 RC3/原 RC2 release、受保护 case SHA、原签名公钥、`digest(envelope)`、固定 Run/operation/unknown、从未启动及零新增业务 Action；并要求管理 Control 实际核过签名、原四文件、独立 proof、最终 DB 终态/Observation、锁消失和预算结算。签名证明、ACK、文件放置或调用者布尔值都不足以授权退休。

随后精确核旧 Control `2d3ad23f…5588c7` 已 stopped/Pid0 且原进程不活动；旧 Supervisor 必须完整等于批准 ID `71cf5791…fd4f44e`、Created/image/name/labels，原 PID/starttime 必须为 `132343/1051018`。捕获实际 cgroup v2 的完整 ID 绑定后耐久记录派发，仅 `docker kill --signal SIGTERM 完整ID`；最多等 15 秒，核 Docker exited/Pid0、原进程身份不活动及原 cgroup 层级无活动进程。确认后才无 `-f/-v` 移除，核完整 ID 和名称均不存在，再同卷原子归档原句柄。旧 journal 不改，不把本例写成原 `/shutdown` 已批准。

任何超时、归属变化、未退出、读不到 OS/cgroup 或归档不明都保留原句柄和/或耐久退休标记；不发 SIGKILL、不强制删除、不自动重试信号或重建。普通 `stop/retire` 也不能绕过这一个固定旧 Supervisor 的管理入口。本例不适用于其他 Supervisor、Worker/SUT 或 VM 原有服务。

## 当前验证与限制

[Linux 原件及完整核对](../runtime/d4/components/component-rc3-20261022T190232Z-eec04b2a/acquisition-20261022T190513Z-876c88ec/acquisition-verification.json)记录：先核真实旧 manifest/journal/container/image 的原生 Linux spec，再运行 12 模块 348/348、零跳过；同批外部工具 7+14 项通过，含实际临时文件原子归档。45 平台文件与本机逐字节一致；137 个原件逐 SHA 回收，归档 SHA `c4953ecf41e3ea54a56ceac614783c0efee10b0834674bdea448f5549063e4db`。组件容器正常退出、原 PID 结束/Pid0 后无 force 移除，cleanup 已确认。

此前[本地 21 项及完整日志](../runtime/d4/components/rc3-operator-tools-20261022T184826Z-717dab47/result.json)保留，对应当时源码；随后已按实际签名 `never_started` 对象结构加固并在上述 Linux 批复验。首次 Windows 沙箱 18 pass / 1 项 WinError 5 重命名受限另记，未采用 copy/overwrite 降级。Linux 启动首次审批超时且未启动进程，唯一获准重试后成功，没有重复派发批次。

这些是组件及公开原件形状检查；没有对旧 Supervisor 实做 cgroup 收尾、mTLS 管理提交、SIGTERM、服务退休或新项目 Run 验证。本页不登记完成、人时或 D4 验收成绩，实际结果由后续新批原件记录。
