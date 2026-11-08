"""显式获准辅助配置的纯XML事实投影；不读文件、加载类、访问网络或生成来源身份。"""
from dataclasses import dataclass, field
from hashlib import sha256
import re
from xml.parsers import expat


MAX_CONFIG_BYTES = 65536
MAX_XML_DEPTH = 16
MAX_XML_NODES = 1024
MAX_XML_CLASSES = 64
MAX_CLASS_TEXT = 256
_CLASS_NAME = re.compile(r'[A-Za-z_][A-Za-z_0-9]{0,127}\Z')
_SHA256 = re.compile(r'[0-9a-f]{64}\Z')


class ConfigInputError(ValueError):
    """只公开固定原因；XML正文、类选择文本及底层解析异常不进入错误信息。"""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class AuxiliaryConfig:
    """M显式传入的准确原字节，不是路径授权、wire DTO或自动发现入口。"""
    logical_path: str
    content: bytes = field(repr=False)
    sha256: str

    def __post_init__(self):
        path = self.logical_path
        try:
            size = len(path.encode('utf-8')) if type(path) is str else 0
        except UnicodeEncodeError:
            raise ConfigInputError('config_logical_path_invalid') from None
        if (type(path) is not str or not path or size > 512
                or any(char in path for char in ('\\', ':', '\x00'))
                or any(ord(char) < 32 or ord(char) == 127 for char in path)
                or any(part in ('', '.', '..') for part in path.split('/'))):
            raise ConfigInputError('config_logical_path_invalid')
        if type(self.content) is not bytes:
            raise ConfigInputError('config_content_type')
        if not self.content or len(self.content) > MAX_CONFIG_BYTES:
            raise ConfigInputError('config_size_limit')
        if type(self.sha256) is not str or _SHA256.fullmatch(self.sha256) is None:
            raise ConfigInputError('config_sha256_invalid')
        if sha256(self.content).hexdigest() != self.sha256:
            raise ConfigInputError('config_identity_mismatch')


@dataclass(frozen=True)
class XmlClassReference:
    """配置中直接attack/class文本及其原件行范围；不等于Python类已绑定。"""
    name: str
    start_line: int
    end_line: int
    attack_index: int


@dataclass(frozen=True)
class XmlClassSelection:
    logical_path: str
    sha256: str
    content_bytes: int
    selections: tuple[XmlClassReference, ...]

    @property
    def classes(self):
        return tuple(reference.name for reference in self.selections)


def parse_xml_fact(config, budget):
    """提取有限直接选择集，不执行ElementTree.parse、模块导入或目标代码。

    采用无实体/外部解析的有界事件流；不信任approval附带的classes声明。
    仅接受无命名空间的attacks/attack/class形状，其他说明字段只作XML结构
    读取后丢弃。类文本必须是有限简单标识符，类解析/构造仍由调用方另证。
    """
    if type(config) is not AuxiliaryConfig:
        raise ConfigInputError('config_input_type')
    # 冻结dataclass也可能被非普通调用绕改；解析入口重新核原字节身份及上限。
    config.__post_init__()
    poll = getattr(budget, 'poll', None)
    if not callable(poll):
        raise ConfigInputError('config_budget_required')
    parser = expat.ParserCreate(namespace_separator='}')
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    stack, selections, seen = [], [], set()
    node_count = 0
    attack_index = 0
    current_attack = None
    current_class = None

    def reject(reason):
        raise ConfigInputError(reason)

    def doctype(*_args):
        reject('xml_doctype_forbidden')

    def entity(*_args):
        reject('xml_entity_declaration_forbidden')

    def external(*_args):
        reject('xml_external_reference_forbidden')

    def instruction(*_args):
        reject('xml_processing_instruction_forbidden')

    def start(name, attributes):
        nonlocal node_count, attack_index, current_attack, current_class
        poll()
        node_count += 1
        if node_count > MAX_XML_NODES:
            reject('xml_node_limit')
        if len(stack) >= MAX_XML_DEPTH:
            reject('xml_depth_limit')
        if '}' in name or ':' in name or any('}' in key or ':' in key for key in attributes):
            reject('xml_namespace_or_include_forbidden')
        if current_class is not None:
            reject('xml_class_structure')
        stack.append(name)
        if len(stack) == 1 and name != 'attacks':
            reject('xml_root_unsupported')
        if name == 'attack':
            if stack != ['attacks', 'attack']:
                reject('xml_attack_structure')
            attack_index += 1
            current_attack = {'index': attack_index, 'class_seen': False}
        if name == 'class':
            if stack != ['attacks', 'attack', 'class'] or current_attack is None:
                reject('xml_class_structure')
            if current_attack['class_seen']:
                reject('xml_class_duplicate')
            current_attack['class_seen'] = True
            current_class = {'start': parser.CurrentLineNumber, 'pieces': [], 'characters': 0}

    def text(value):
        poll()
        if current_class is None:
            return
        current_class['characters'] += len(value)
        if current_class['characters'] > MAX_CLASS_TEXT:
            reject('xml_class_text_limit')
        current_class['pieces'].append(value)

    def end(name):
        nonlocal current_attack, current_class
        poll()
        if name == 'class' and current_class is not None:
            selected = ''.join(current_class['pieces']).strip()
            if _CLASS_NAME.fullmatch(selected) is None:
                reject('xml_class_identifier_invalid')
            if selected in seen:
                reject('xml_class_duplicate')
            if len(selections) >= MAX_XML_CLASSES:
                reject('xml_class_population')
            seen.add(selected)
            selections.append(XmlClassReference(selected, current_class['start'],
                                                parser.CurrentLineNumber, current_attack['index']))
            current_class = None
        if name == 'attack' and stack == ['attacks', 'attack']:
            if current_attack is None or not current_attack['class_seen']:
                reject('xml_class_missing')
            current_attack = None
        stack.pop()

    parser.StartDoctypeDeclHandler = doctype
    parser.EntityDeclHandler = entity
    parser.ExternalEntityRefHandler = external
    parser.SkippedEntityHandler = entity
    parser.ProcessingInstructionHandler = instruction
    parser.StartElementHandler = start
    parser.CharacterDataHandler = text
    parser.EndElementHandler = end
    try:
        # 小块轮询保留原预算/取消语义；解析只处理已核字节，不沿logical_path打开文件。
        for offset in range(0, len(config.content), 4096):
            poll()
            parser.Parse(config.content[offset:offset + 4096], False)
        parser.Parse(b'', True)
    except expat.ExpatError:
        raise ConfigInputError('xml_parse_failed') from None
    if not selections:
        raise ConfigInputError('xml_no_classes')
    return XmlClassSelection(config.logical_path, config.sha256, len(config.content), tuple(selections))
