# 有限凭据字面量脱敏不是完整秘密检测；未匹配不能宣称原文不含敏感信息。
"""Shared local-only literal masking; not a complete secret detector."""
import re
CREDENTIAL=re.compile(r'''(?im)(?:["']?)(?:password|passwd|secret(?:_key)?|api[_-]?key|access[_-]?token|authorization)(?:["']?)\s*[:=]\s*(?:[brfu]{0,2})?(["'])([^\r\n"']{3,512})\1''')
# 只替换匹配凭据的值，保留原文对应UTF-8字节范围；返回脱敏文本与原件mask映射。
# 脱敏后文本长度会变，不能用其字符位置反推原件位置。
def redact(text,start_byte):
    masks=[];pieces=[];at=0
    for match in CREDENTIAL.finditer(text):
        a,b=match.span(2);pieces.extend((text[at:a],'<redacted>'));at=b
        masks.append({'kind':'credential_literal','start_byte':start_byte+len(text[:a].encode('utf8')),'end_byte':start_byte+len(text[:b].encode('utf8'))})
    pieces.append(text[at:]);return ''.join(pieces),masks
