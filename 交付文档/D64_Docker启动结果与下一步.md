# D64 Docker启动结果与下一步

2026-11-01；M。G-EXEC/G-EVIDENCE/G-ADAPT，仅恢复工程环境。

## 结果

**Linux引擎已运行；S2未运行。** 实际D盘主程序启动一次，后端日志明确来自 `D:/Docker/Desktop/resources/com.docker.backend.exe`。真实服务返回linux/29.9.2，新宿主子进程独立回读相同引擎身份，前台Docker窗口显示Engine running。

这次查到：真实宿主安装登记和快捷方式本来就指向D盘；受限环境看到的是另一套LOCALAPPDATA/注册表视图，不能据此采用C盘默认路径。另修正了M入口把“同名进程、路径未知”当作已准确启动的错误。

已新增[真实宿主核验启动入口](../tools/ops/Start-DockerDesktop-Verified.ps1)，准确安装/SHA不符或宿主登记不可读就停，不再猜C盘。工具版本 `docker-desktop-host-entry/2`，实际SHA：

`657dd24f0aa6fdd8f048fbf94dc60c8f47db6e546c26c1215a00b6b40eeed831`

[备份清单](../runtime/d64/docker-host-path-20261101-041115bdd0/host-backup/backup-manifest.json)、[完整记录](../实施记录/D64_Docker宿主启动修复验收记录.md)、[实际结果](../runtime/d64/docker-host-path-20261101-041115bdd0/observed-result.json)、[结果绑定](../规划/冻结计划/D64_Docker_host_repair_result_binding_v1.json)。

没有重装或改注册表/配置/快捷方式/ACL；没有删除镜像、WSL或项目历史。镜像清单两次相同，原WSL登记和磁盘路径保留。运行磁盘正常写入，不声称活动磁盘字节全部未变。工具初版失败与受限环境被Windows提前阻止的负例原件均保留，不冒充全部无失败。

上次“彻底解决”的说法过头：当时只证实当次启动和前端权限，没有覆盖两种启动上下文及系统重启。本次已补准确宿主启动、真实后端和新子进程回读，但仍未做操作系统重启或Docker升级后的回归，不承诺永久无故障。

## 下一步与需要准备什么

当前保持引擎运行，不用再手动开Docker，也不用现在准备新项目、密钥或新服务器。

若继续，请明确确认：**沿D60原绑定和计量口径，仅执行一次新S2：8项监督、资源预检、固定依赖取件、一次构建归档和ABI；Docker最多24条，失败即停不重试，保留旧材料和失败原件，不运行100/80、不启动平台或目标、不调用模型。**

这是下一轮建议，尚未执行或自动续用旧授权/剩余额度。资源预检若不满足，先报准确容量方案，不删历史或改WSL内存。E2A作者提案和D51/A1、A2、容量任务仍独立待批。
