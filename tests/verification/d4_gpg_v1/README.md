# RC7 的 gpg-v1 外部环境准备

这些工具不属于冻结平台。执行版始终是 `0.4.0rc7`、46 文件、原基线 `8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53`。环境批次是 `rc7-gpg-v1`，新库是 `quality_d4_rc7_gpg_v1`；原 RC7 环境和失败原件保留。

所有入口不带 `--execute` 时不执行任务。以下命令是准备说明，尚未在 VM 执行；每一步显式执行，不自动串联或重试。可信运行域、精确挂载及生命周期由主操作器管理。

| 文件 | 用途 |
| --- | --- |
| `gpg_binding.py` | 纯绑定/原件摘要校验；新镜像缺失时拒绝，完全不查 daemon 或自动安装。 |
| `prepare_inputs.py` | 发布新六 YAML、输入基线及 prepared=false registry；只允许 Paperless startup 环境引用 v1→v2，其他五件原字节不变。 |
| `prepare_profile.py` | 准备独立证书、凭据引用、随机 Workspace/Scope 及 pending settings，不建库、不起服务。 |
| `create_database.py` | 在原固定 PG 集群中只创建新库；已存在则拒绝，不删除或修复。 |
| `prepare_d4_profile.py` | 原固定 profile 生成器的独立副本，仅允许新环境 revision，平台版本仍为原 RC7。 |
| `setup_d4_linux.py` | 原固定生命周期工具副本；本轮仅暴露 migrate/bootstrap/start；没有 stop/信号回退入口。 |
| `check_d4_control_preflight.py` | 原 30 项真实负例预检副本，固定新 DB/roots，仍要求两个项目 prepared=false。 |
| `prepare_ready.py` | 校验真实预检及新系统镜像来源，调用环境准备器；不安装包、起服务或运行项目。 |
| `prepare_d4_environments.py` | 原环境生成器独立副本，保留原五 wheel/源/超时/限制；仅换批准的 Paperless 镜像。输出新 ready registry/settings 与公开 environment-binding。 |
| `original-tools.json` | 四个顶层原工具的原字节 SHA；原工具未覆盖。 |
| `input-baseline.json` | 六文件新输入基线，SHA `50b8e0e8f89234c7f5506e1cdbdfde4f385f6c9513812f19d75b6671614585cc`。 |

固定 guest 工具目录为 `ROOT/operator/normal-runtime-rc7-gpg-v1`，其中 `ROOT=/srv/quality-platform-d4-6a76cca0b89a`。部署时，将本目录工具、`input-baseline.json` 放在该目录；六份 `verification/projects/d4-gpg-v1/<项目>/<文件>` 原字节放到该目录的 `project-inputs/<项目>/<文件>`。审批原件保持在 `ROOT/approvals/paperless-gpg-v1/`。

先依次执行工具目录内的 `prepare_inputs.py --execute`、`prepare_profile.py --execute`、`create_database.py --execute`。这三步不启动项目。执行器使用 Linux Python 3.12，始终加 `-B`；独立 Python 环境必须已具有原可信管理依赖，不临时下载。

后续受控准备命令：

```text
setup_d4_linux.py migrate --root ROOT --settings ROOT/control-secrets/rc7-gpg-v1/settings.json --admin-settings ROOT/preparation-secrets/rc7-gpg-v1/db-admin.json --execute
setup_d4_linux.py bootstrap --root ROOT --settings ROOT/control-secrets/rc7-gpg-v1/settings.json --platform-image sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea --execute
```

启动 pending 管理服务须使用新 settings 和完整自有 handle 守卫，由主操作器单独执行；本目录不自动起服务。预检命令固定 `--platform-version 0.4.0rc7 --baseline-sha256 <上述原基线> --root ROOT --control-settings ROOT/control-secrets/rc7-gpg-v1/settings.json --supervisor-settings ROOT/supervisor-secrets/rc7-gpg-v1/inventree/settings.json --output-root ROOT/control-preflight/rc7-gpg-v1 --execute`。

`prepare_ready.py` 的执行参数为 `--preflight-result <真实结果路径> --preflight-result-sha256 <原字节SHA> --gpg-image-input <真实environment.json路径> --gpg-image-input-sha256 <原字节SHA> --execute`。系统环境原件只能来自 `ROOT/system-dependencies/paperless-gpg-v1/<批次>/environment.json`，新镜像摘要必须已实际产生；不填占位值，不复用旧镜像。

ready 准备需要精确只读挂载：本批公开 profile manifest、两份输入基线、§11 审批/原文、原 builder baseline/五个 wheel、两份原 recipe、InvenTree 原 image-inspect、新 Paperless 系统环境及其四个引用原件、两源树和新六 YAML；三个私有 settings 原文件只读，新 settings 父目录使用受控空副本别名后再独占发布。不得挂整个 ROOT，也不挂 Grant 私钥、目标凭据或 Docker socket。新环境输出只写 `ROOT/environment-preparations/rc7-gpg-v1/<批次>/`，ready settings 是新私有目录内的 `settings.ready-v1.json`。

最终公开绑定为上述输出批次的 `environment-binding.json`，schema 为 `d4-gpg-v1-environment-binding/v1`；原件路径与 SHA 均指向真实准备产物。它是准备记录，不是项目运行成功或 D4 通过证明。新镜像实际摘要/来源文件、本轮预检、DB/Scope 和真实运行结果尚未产生时不得补写。
