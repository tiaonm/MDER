# D64 Docker宿主启动修复验收记录

日期：2026-11-01，Asia/Shanghai。M窗口；实际根 `C:/Users/hegua/Documents/ChatGPT/测试/`。
目标：G-EXEC/G-EVIDENCE/G-ADAPT；解除既有工程环境的启动前置，不增加安全检查能力。
范围与批准见[任务卡](D64_Docker宿主启动修复任务卡.md)及[原始用户要求](../runtime/d64/docker-host-path-20261101-041115bdd0/user-request.txt)。

## 1 结论和对上次说法的纠正

**当前已通过准确的真实宿主入口启动D盘Docker Desktop及Linux引擎；新宿主子进程回读和前台界面观察均确认运行。S2没有运行。**

上次若称“彻底解决”，表述过头。10月29日原记录证明当次D盘后端可启动、版本命令可用，随后修了前端目录读取/执行权限并观察到界面运行；没有证明受限与真实宿主两种上下文、所有启动入口、系统重启和后续升级均可靠。本次不覆盖或改写那些原件，不把旧成绩当本次证据。

## 2 查到的原因：不是D盘程序缺失或真实登记指错

1. 准确安装在 `D:/Docker/Desktop/`，主程序和后端均为 `4.96.3.244472`；CLI为29.9.2。C盘报错所指的默认后端确实不存在。
2. 真实宿主的HKCU卸载登记 `SOFTWARE/Microsoft/Windows/CurrentVersion/Uninstall/Docker Desktop` 在32/64视图均指向D盘；桌面和开始菜单的两个快捷方式也已指D。登记在本轮修改前就是正确的，10月29日备份也如此。
3. 受限执行环境观察到LOCALAPPDATA被重定向至 `Packages/sandbox.…/AC`，且读不到上述宿主HKCU安装登记。它不是启动Docker所需的同一真实用户视图。新记录区分两种环境，不再根据该视图的“未找到”猜写宿主注册表。
4. 经批准，在真实宿主上下文运行同一个已绑定主程序，2026-11-01T06:28:03Z的实际启动日志明确记录 `launching D:\Docker\Desktop\resources\com.docker.backend.exe`，随后出现Linux服务回执。
5. D63另有M准备入口错误：仅凭同名进程、Path=null便跳过真正启动。它只被动等了180秒，不能证明当时准确启动过D盘实例。新入口不再将进程名当作就绪。

**工程根因判断：启动上下文不对、宿主登记视图不一致，导致默认C盘路径被采用；M旧入口又缺准确身份/就绪门。** 这是以上实际视图、文件身份、日志和启动对照支持的判断；未反编译Docker内部寻找路径函数，不声称已证明其每一条内部回退分支。

Microsoft说明AppContainer可隔离文件和注册表访问，Docker说明Windows安装模式与用户权限的差异；本轮以实际宿主登记和回执为准，而非仅凭文档推断。[Microsoft AppContainer isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation)、[Docker Windows permissions](https://docs.docker.com/desktop/setup/install/windows-permission-requirements/)。

## 3 修改前备份、实际修复及回退

[备份清单](../runtime/d64/docker-host-path-20261101-041115bdd0/host-backup/backup-manifest.json)包含真实HKCU安装登记导出、安装配置、用户设置、两个快捷方式和启动前日志。另记录WSL注册身份及两份D盘VHDX的路径、大小、创建时间；没有复制大磁盘或迁移数据。[项目身份基线](../runtime/d64/docker-host-path-20261101-041115bdd0/before-identities.json)登记1036个已知保护文件，动态手册和路线原字节已先备份。

实际新增[明确宿主启动入口](../tools/ops/Start-DockerDesktop-Verified.ps1)，版本 `docker-desktop-host-entry/2`，11498字节，SHA256：

`657dd24f0aa6fdd8f048fbf94dc60c8f47db6e546c26c1215a00b6b40eeed831`

- 要求真实项目根和本轮专属新输出目录；输出已存在则停止，不覆盖旧记录。
- 核真实宿主LOCALAPPDATA、HKCU准确安装位置及主程序/后端原字节SHA；读不到或不符就停，不猜C盘，不另造登记。
- 只连接已有的本地 `desktop-linux` 命名管道；准确主程序只启动一次，记录PID、原始输出和日志。
- 管道稳定后读取真实Linux版本及最小引擎/清单投影；每次入口最多8条具名只读Docker命令。本轮启动和独立观察各实际6条，无容器执行。
- 不改执行策略、ACL、隔离、安装设置、快捷方式、注册表、镜像或数据目录，不安装任何东西。已安装程序升级改变SHA后须重新核绑定，不静默跟随新版本。

**本轮不需要修改真实宿主配置。** 修复落在启动上下文和可核的入口，而不是把D盘后端复制到C盘、造C盘链接或重装Docker。回退仅为停止使用这个新入口；保留它和本轮日志以便复核。不应盲目导入旧注册表或覆盖配置，亦不为“回退”终止全局后端/删除磁盘。

## 4 本次真实结果

证据根：`runtime/d64/docker-host-path-20261101-041115bdd0/`，原始日志和进程退出码各自保存。

| 观察 | 本次事实 |
| --- | --- |
| 准确Desktop启动 | 1次，主程序PID28716；日志明确D盘后端；后端PID23012及7696，宿主会话3 |
| 启动监督进程 | PID34928，观察退出码0，约10297ms；其[真实结果](../runtime/d64/docker-host-path-20261101-041115bdd0/start-v2/result.json)为accepted=true |
| Linux引擎 | OS=linux，Server29.9.2，内核6.18.54.1-microsoft-standard-WSL2，数据根 `/var/lib/docker` |
| 引擎身份 | `122e73fd-ea6b-4c86-bebc-d6a353be94d8` |
| 独立新宿主观察 | PID16360，退出码0，约4984ms；没有再次启动Desktop，[回读](../runtime/d64/docker-host-path-20261101-041115bdd0/fresh-observer/result.json)的引擎ID、版本、镜像ID/tag集合与首次相同 |
| 界面 | 激活准确D盘前端窗口后，实际观察到 **Engine running**；[原生截图](../runtime/d64/docker-host-path-20261101-041115bdd0/docker-engine-running.png)与[窗口身份](../runtime/d64/docker-host-path-20261101-041115bdd0/GUI-observation.json)留存 |
| 只读Docker命令 | 两次各6条，共12条；只是环境健康/清单回读，不是S2或项目检查 |
| 检查、容器与模型 | S2/H8/公共100/E1 80/项目检查/模型调用均0；未创建容器，未启动平台或目标 |

Docker信息投影的Images=56；`image ls`的清单为19行/19个唯一ID。二者口径不同，不混作一个数量。两次清单一致；容器和卷清单均为空。这不证明历史上每一个无标签镜像都已逐项独立清点。

Desktop/后端按用户要求保持运行，不应将其存活写成清理失败，也不冒称它们已经退出。旧会话2中路径不可核的同名进程未广泛终止；本次未审计全机所有旧资源，不以可见列表代替全机清理。

启动器stdout/stderr的原句柄可能随运行中的Desktop继续写入；原路径不删除、不强行封闭进程。本轮结果绑定采用新建的原字节时点快照，并明确排除这两份活动日志的未来字节；其他已退出监督进程及命令的日志直接绑定原件，不把仍活动的文件伪称永久冻结。

## 5 数据和历史保留的证据边界

- 真实安装登记前后导出的原字节相同；4项配置/快捷方式的前后SHA均相同。[宿主保留记录](../runtime/d64/docker-host-path-20261101-041115bdd0/host-after-preservation.json)保留原始投影。
- `docker-desktop`仍为原WSL2登记及GUID，BasePath仍 `D:/Docker/wsl/main`。
- `D:/Docker/wsl/disk/docker_data.vhdx`仍8613003264字节；`D:/Docker/wsl/main/ext4.vhdx`仍100663296字节，路径和创建时间文本均相同。引擎运行会正常写磁盘，没有对活动VHDX做全量内容SHA，不宣称所有磁盘字节不变。
- 原PowerShell记录的两个SameCreationTime=false是时间类型投影比较问题；不覆盖该原件。[独立JSON文本复核](../runtime/d64/docker-host-path-20261101-041115bdd0/preservation-literal-review.json)按原ISO文本比较，两项创建时间实际上均一致。
- 没有reset、prune、镜像/卷删除、WSL注销、数据重建、迁移、卸载、升级或项目历史删除。1036个已知保护文件最终核对见[收尾保护记录](../runtime/d64/docker-host-path-20261101-041115bdd0/preservation-end.json)；动态两文件修改另列，旧字节保留。未核范围不补“全部通过”。

## 6 失败原件及未验证范围

1. 新入口v1的干净PowerShell环境缺Get-FileHash，在Desktop启动前退出1；[原源码](../runtime/d64/docker-host-path-20261101-041115bdd0/revisions/host-entry-v1-original.ps1)、[stderr](../runtime/d64/docker-host-path-20261101-041115bdd0/host-entry.stderr.log)及[退出回执](../runtime/d64/docker-host-path-20261101-041115bdd0/host-entry-exit.json)完整保留。单独修为.NET流式SHA后的v2启动及观察各通过；不称首轮无失败。
2. 受限环境负向调用被Windows AuthorizationManager在脚本执行前阻止。其原分类not_as_expected、原始错误和退出1保留；不计作脚本内部拒绝门通过，不放宽ExecutionPolicy或换主体重试该受阻诊断。它与此前已获准完成的真实宿主启动分别记事实。
3. GUI首张被其他窗口遮挡，未作为Docker就绪证据；仅采用激活正确窗口后的原生截图。没有独立人工复核。
4. 未做系统注销/重启、升级后回归、所有用户/入口矩阵；不能据此承诺永久不复发。未运行S2，依赖取件、worker构建/归档、ABI及100/80的未验状态不变。

人工人日未知；机器时长仅引用各进程，不倒推人工工作量。没有模型、外发源码或新项目测试开销。

## 7 下一步

当前Docker前置已恢复，无需用户重新安装、迁移或再手动启动。若继续环境线，由用户**另行批准同D60原绑定的一次新S2/新Run**：H8、资源预检、固定依赖取件、一次构建归档、ABI，Docker最多24条、失败即停不重试、旧历史和失败原件保留；不继承本轮12条健康命令或旧Run余量，不运行100/80、平台、目标或模型。

本轮不自动执行以上工作。D62的E2A33文件/36方法作者提案独立待批，不能因Docker已恢复自动开始E2；D51/A1、A2和容量门不变。结果交接见[D64结果与下一步](../交付文档/D64_Docker启动结果与下一步.md)。
