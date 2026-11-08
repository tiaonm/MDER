# B2固定schema材料

`definitions.json`单份Draft2020-12子集，含40个根定义及封闭support；`index.json`固定根ID、定义位置/摘要及bundle原字节身份。`versions.py`固定index原字节SHA。两份JSON使用`se-canonical-json/1`字节形态，无BOM和末尾LF；本轮由独立标准库材料作者编码写出，没有调用包内codec/validator或作schema自检。

只解析有限本地`#/$defs/…`；五个固定B1 URN引用准确委托旧B1 schema验证器（ObjectRef/ArtifactRef/ContentRef/SourceSpan/DiagnosticAnchor），不是网络资源。拒绝所有其它远程/未知引用，不修改B1 root registry。

支持oneOf封闭分型、严格类型/范围、required/additionalProperties、集合唯一与`x-set-order`、`x-format`(UTC/path/exact-version)。集合必须已按规范字节排序，不能静默排序程序语句；禁止bool作为整数。有限浮点用精确位串，NaN/Inf和JSON浮点禁止；巨大整数使用受限十进制字符串。

schema结构不证明当前审批/许可/commit、算法正确或实际资源隔离；仍须对应上下文验证器与真实M运行证据。本次schema未执行验收，实际摘要见D69交接。
