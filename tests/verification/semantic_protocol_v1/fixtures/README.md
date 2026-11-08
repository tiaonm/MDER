# D69公共契约资料

全部为M原创良性工程材料，或专属用例明确只读引用的M既有B1固定fixture；不包含客户项目、秘密、保留集或目标应用。新材料仅用于本项目内部工程验收，保留源身份，不因此重新授予旧第三方制品许可。

- `wire-positive.jsonl`：12个规范原字节对象，每项一个LF。`vectors.json`固定offset/length/SHA及schema ID；预期只为结构有效，不是授权或安全结论。
- `wire-negative.bin`：24段准确反例原件，故意包含非法UTF-8、截断、重复键等；按`vectors.json`字节范围读取，不尝试把整个BIN当JSON。每项错误码由D68准据预先指定。
- `benign_sources.json`：12段原创Python/JavaScript，源字节总675；以原UTF-8 hex/字节数/SHA保存BOM/CRLF和Unicode，不把正则、模拟树或源码名称作为分析结论。它们没有被解析、运行或作为E2语言能力成绩。

样例字节使用独立标准库作者编码，不调用被测codec/validator生成golden；没有自动修齐预期以求通过。96方法与向量子例分开计数；旧公共100、E1 80、E2 36不混入。

本轮仅编写，不发现或运行方法。任何运行、schema验证、自检、安装或服务操作均未发生。完整制品身份以D69摘要和交接为准，实际工程验收须用户下一次具名批准。
