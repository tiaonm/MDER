# D25 rc3：查看本批结果与补齐NodeGoat来源

本次三项授权验收已完成，见[实际记录](D25_三项授权验收_20261029.md)。下面是用户操作，不是让你重新做这三项；本轮未替你执行新NodeGoat导入或新增引擎检查。

## 1 直接打开现有平台

本批结束保留平台运行，**不需要重新Prepare、下载OSV或安装两个样本的依赖**。

1. 用Chrome/Edge打开[安全项目页](http://127.0.0.1:18769/security)，按Ctrl+F5。
2. 顶部应为`0.16.0rc3`；导入说明为`security-intake-policy/v2`。已存旧快照显示“策略v1（历史范围）”，这是保留事实，不是升级失败。
3. 若平台已被你正常停止，在PowerShell执行：

```powershell
Set-Location -LiteralPath 'C:\Users\hegua\Documents\ChatGPT\测试'
& 'C:\Users\hegua\Documents\ChatGPT\测试\tools\security_stage3.ps1' -Action Start
```

预期`ok:true`，HTTP地址为`http://127.0.0.1:18769`。若失败保留完整输出，不重建数据库或删除运行目录。正常运行时不需要执行Start。

## 2 查看已完成的两项PyGoat任务

点击左侧原PyGoat快照`ss-b844c3a01af25dd99a4519ab35f753fd`：

- `st-1c21956dc8ff5380876aa1eb6bce60e4`：回归，`completed`，32条组件记录/246条公告观察，覆盖仍为部分；第8行未锁定版本不能被写成已检查。
- `st-7e675fecaab85384b7f0c88a936ba7f1`：运行中取消，`cancelled`、退出确认、资源释放且证据保留；没有成功分析结果。

可从任务下载原始输出、日志和退出回执；旧正常结果及NodeGoat旧失败/rc2结果仍在。任务清理表示进程与运行占用已释放，不表示删除工作文件。

## 3 由你新建NodeGoat策略v2快照

旧NodeGoat快照故意保留93/12及原摘要；不可能同时“不改旧快照”又让旧快照自动多4个文件。需要从原固定源码新建一份来源。

固定来源仍为NodeGoat **v1.4**，已准备位置：

```text
C:\Users\hegua\Documents\SecuritySamples\stage2-20261029-124207-b1afa15f\NodeGoat-v1.4
```

这是之前固定的[OWASP NodeGoat源码](https://github.com/OWASP/NodeGoat)，提交`9e35cae25f5c6226c30c7d9b03987005affb2888`；无需重新下载。若目录不在，反馈完整路径与错误，不随便改用当前主分支或修改旧源文件。

1. 页面“导入项目目录”中，名称填`NodeGoat v1.4 · 策略v2`（便于和旧记录区分）；来源版本填`v1.4 / 9e35cae25f5c6226c30c7d9b03987005affb2888`。
2. 若页面提示仍保留旧策略未完成请求，先点“结束本页恢复，保留服务器原件”。它只结束本页恢复，不删除服务器旧文件；不修改原请求范围。
3. 点“选择源码目录”，选择上面的**NodeGoat-v1.4目录本身**，不要选整套SecuritySamples父目录、平台目录或安装了依赖的副本。
4. 点“准备导入预览”。按现有固定文件集合，**预期97个纳入/8项排除**、策略v2、标记识别环境目录0个。本轮没有实际执行该导入，不提前登记为通过。
5. 展开排除清单，以下4个配置源码不应再因`env`名出现：`config/env/all.js`、`config/env/development.js`、`config/env/production.js`、`config/env/test.js`。实际凭据、`.env`、依赖缓存仍不纳入；不要自行关闭过滤。
6. 数量和范围吻合后，点击“确认来源并分批上传”。正常返回新的`ss-...`快照ID，不复用旧ID；只登记来源与计划，不自动执行OSV。
7. 在新快照详情的“纳入文件”中查上述4份文件，下载来源清单确认；旧93/12记录和旧任务仍应保留。若数量不符或上传失败，停止在该步，给我完整提示与新清单，不改原件凑预期。

新97文件快照没有继承旧93文件快照的执行结论；新快照暂时无任务是正常的。无需为了此确认自行运行npm install、启动NodeGoat或重复查询公告。

## 4 给我的反馈及下一阶段

发新NodeGoat的`ss-...-source-manifest.json`及页面纳入/排除数字即可；失败则发步骤号、完整提示，不发凭据或数据库备份。我据此核对范围，再按你的指令进入阶段4：接Semgrep CE **1.179.0**和具名首包规则，继续支持Python/JavaScript源码检查并保存原始结果/来源/覆盖缺口。

现有PyGoat v2.0.1与NodeGoat v1.4源码原样保留，不需要另找项目、安装依赖、下载新镜像或准备测试账号。阶段4代码交付时再给固定工具/规则来源、执行位置、完整命令和预期；AI不自行运行，本轮三项授权不扩展到后续阶段。

不用平台时，在项目根目录PowerShell执行：

```powershell
& 'C:\Users\hegua\Documents\ChatGPT\测试\tools\security_stage3.ps1' -Action Stop
```

预期`ok:true`，HTTP和数据库正常停止，数据原件保留。有活动/未知任务责任时停止会拒绝，不手工删标记或强杀。
