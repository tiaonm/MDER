# 离线 JSON 可移植性门

`scan_public_zip(path)` 有界只读本地 ZIP；`scan_archive_bytes(raw: bytes)` 直接读入已获取的实际 ZIP 字节，二者共用内核。工具不解包到磁盘、不执行内容、不联网、不删除字段、不替换字符串。

输出包含实际受检 ZIP 的 `archive_sha256`、`findings`、`coverage` 和 `portability_passed`。调用方必须将门结果与最终交付 ZIP 的实际摘要核对；扫描后追加、替换任何成员均须重新扫描。通过此门不等于获准导出，`export_authorized` 始终为 `false`，原秘密形态门仍须独立执行。

所有 `.json` 成员必须是合法 JSON，重复键也阻断。任何其他扩展名的成员（包括 `.raw`、`.stdout`、`.log`）只要正文是一个完整 JSON 文档，便同样扫描全部嵌套对象、数组、字符串值及键；字符串或键内完整 JSON 会继续解析。JSON 转义、UTF-8/16/32 编码由 JSON 解析器处理。命令行文本中的带引号参数及任意偏移同样检查。

阻断宿主路径形态包括 Windows 驱动器、UNC、`/home/`、`/Users/`、`/mnt/<drive>/`、`/var/lib/docker/`、`/var/lib/containerd/`、`/run/desktop/` 及指向它们的 `file://`。普通 HTTP(S) URL、摘要文本、包内相对路径及容器 `/usr/local`、`/work`、`/tmp` 默认不据此阻断。路径判定是形态检查，不声称证明路径实际属于哪台机器；命中须处理后重新扫描。

命中只输出 `member`、`json_pointer`、`kind` 等位置，不输出原值。键本身命中时，指针指向父对象，并附 `key_index`；命中键或 JSON 编码键下面的指针会退至安全祖先，附 `pointer_redacted`。JSON 字符串内的指针以外层字符串为起点，并附 `embedded_json_depth`。

覆盖统计明确记录文件数、必需及实际 JSON 文档数、非 JSON 数、无效 JSON 数、字符串与键计数、元数据检查数和不透明嵌套 ZIP 数。非 JSON 正文中的任意文本、base64、URL 百分号及其他任意编码不声称解码覆盖；嵌套 ZIP 一律阻断，不静默漏扫。归档成员数量、压缩前后大小、路径、重复／大小写冲突、文件／目录冲突、符号链接、加密、前后缀、局部头、额外元数据及时间／解析深度均设边界；不支持的结构直接拒绝。

从项目根目录运行：

```powershell
& .\env\d2\Scripts\python.exe -X utf8 -B -m unittest verification.test_delivery_json_paths -v
```
