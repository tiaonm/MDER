# D7 受控SQLi实验工具

独立外部实验工具，不是RC7原生安全Run。仅用于批准的指定Kali中新建独享靶场；不接受已有URL，不访问公网目标，不修改RC7、模板v4或历史证据。

SSH只解析`env:D7_SSH_KEY`、`env:D7_KNOWN_HOSTS`，实际私钥不进入工具输入/容器/证据/日志；根目录运行，固定主机指纹和root既有授权账户，不创建用户或权限。密钥缺失不回退到密码、其他身份或忽略主机核验。

实现范围与验收以`实施记录/D7_实施选择.md`为准。冻结工具完整文件基线与profile后，先V正例，再N、F绑定复测、I外部控制缺证；所有失败保留。证据根为`original/inputs`、`original/http`、`original/sql`，另有`result.json`、`manifest.json`、`report.md`；未经独立复核。
