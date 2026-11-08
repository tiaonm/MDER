"""D127追加JUnit写出器：沿旧判据保留通过/失败/未执行节点，只修UTF-8编码声明。"""
from pathlib import Path
import json
import xml.etree.ElementTree as ET


def junit(path, name, cases):
    """保持D120同签名及计数语义，独占新增路径，不重写任何旧失败XML。"""
    unrun = {'not_run', 'blocked_resource', 'blocked_budget'}
    suite = ET.Element('testsuite', name=name, tests=str(len(cases)),
        failures=str(sum(not row['ok'] and row.get('state') not in unrun for row in cases)),
        skipped=str(sum(row.get('state') in unrun for row in cases)))
    for row in cases:
        item = ET.SubElement(suite, 'testcase', name=row['name'])
        if row.get('state') in unrun:
            ET.SubElement(item, 'skipped').text = row['state']
        elif not row['ok']:
            ET.SubElement(item, 'failure').text = json.dumps(row.get('details'), ensure_ascii=False)
    # utf8不是XML规范中UTF-8的正式编码标签；中文失败原字节必须能被标准解析器回读。
    raw = ET.tostring(suite, encoding='utf-8', xml_declaration=True)
    with Path(path).open('xb') as stream:
        stream.write(raw)
