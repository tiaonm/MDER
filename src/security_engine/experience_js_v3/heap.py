"""D157框架数据对象的有限堆；所有者来源不等于JavaScript可达引用。

仅保存私有Value，不执行目标对象、getter、回调或序列化协议。数据bag按实际app
分配身份，别名共享字段；分支快照/合流和请求入口弱化避免按分析顺序假造确定值。
读取值与may可达引用分开，防止app/closure与常量合流成unknown后丢失真实逃逸。
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import math

from ..experience_js.values import Value, UNKNOWN, UNDEFINED, join as join_value, unknown, token


BAG_KIND = 'framework_bag'
FIELD_PROVENANCE = 'framework_bag_field'
RESERVED_KEYS = frozenset({'__proto__', 'prototype', 'constructor', '__defineGetter__',
    '__defineSetter__', '__lookupGetter__', '__lookupSetter__'})
MAX_CLONE_NODES = 65536


@dataclass(frozen=True)
class FieldSnapshot:
    value: Value
    possible: tuple
    uncertain: bool = False


@dataclass(frozen=True)
class BagSnapshot:
    identity: str
    owner: str
    fields: tuple = ()
    unknown: bool = False
    loose_values: tuple = ()


@dataclass(frozen=True)
class HeapSnapshot:
    bags: tuple = ()
    poisoned_apps: tuple = ()


@dataclass
class _Bag:
    owner: str
    fields: dict
    unknown: bool = False
    loose_values: tuple = ()


def _clone(value, counter=None, depth=0):
    """只复制封闭基础类型/旧Value，绝不调用不可信对象的__deepcopy__/pickle钩子。"""
    counter = [0] if counter is None else counter
    counter[0] += 1
    if counter[0] > MAX_CLONE_NODES or depth > 64:
        raise ValueError('js_bag_value_budget')
    if type(value) is Value:
        if type(value.kind) is not str or len(value.kind) > 64:
            raise ValueError('js_bag_value_shape')
        return Value(value.kind, _clone(value.data, counter, depth + 1),
                     _clone(value.sources, counter, depth + 1), _clone(value.trace, counter, depth + 1))
    if value is None or type(value) in {bool, int, float}:
        if type(value) is float and not math.isfinite(value):
            raise ValueError('js_bag_value_shape')
        return value
    if type(value) is str:
        if len(value) > 262144:
            raise ValueError('js_bag_string_budget')
        return value
    if type(value) is tuple:
        return tuple(_clone(item, counter, depth + 1) for item in value)
    if type(value) is list:
        return [_clone(item, counter, depth + 1) for item in value]
    if type(value) is dict and all(type(key) is str for key in value):
        return {key: _clone(item, counter, depth + 1) for key, item in value.items()}
    raise ValueError('js_bag_value_shape')


def _identity(owner):
    raw = json.dumps(['express-app-locals', owner], ensure_ascii=False,
                     separators=(',', ':'), allow_nan=False).encode('utf-8')
    return 'js-framework-bag:' + sha256(raw).hexdigest()


def _owner(app):
    if (type(app) is not Value or app.kind != 'app' or type(app.data) is not str or
            not app.data or len(app.data) > 1024 or any(0xD800 <= ord(char) <= 0xDFFF for char in app.data)):
        return None
    return app.data


def safe_key(key):
    """只接受静态普通字段；动态/原型/访问器相关字段由流核另记原位缺口。"""
    return (type(key) is str and len(key) <= 256 and key not in RESERVED_KEYS and
            not any(ord(char) < 32 or 0xD800 <= ord(char) <= 0xDFFF for char in key))


class BagHeap:
    """有限且可快照的每次分析私有堆；未知逃逸不能通过再次for_app洗回已知。"""
    def __init__(self, *, max_bags=128, max_fields=128, max_total_fields=2048, max_alternatives=16):
        for value, upper in ((max_bags, 128), (max_fields, 128),
                             (max_total_fields, 2048), (max_alternatives, 16)):
            if type(value) is not int or not 1 <= value <= upper:
                raise ValueError('js_bag_limit_shape')
        self.max_bags, self.max_fields = max_bags, max_fields
        self.max_total_fields, self.max_alternatives = max_total_fields, max_alternatives
        self._bags, self._poisoned = {}, set()

    def _values(self, values, counter=None):
        """保留真实may引用的规范序；不使用地址，也不把owner元数据变成Value。"""
        unique = {}
        counter = [0] if counter is None else counter
        for value in values:
            if type(value) is not Value:
                raise ValueError('js_bag_value_shape')
            copied = _clone(value, counter)
            unique[token(copied)] = copied
            if len(unique) > self.max_alternatives:
                raise ValueError('js_bag_alternative_budget')
        return tuple(unique[key] for key in sorted(unique))

    def _bag(self, value):
        if type(value) is not Value or value.kind != BAG_KIND or type(value.data) is not str:
            return None
        return self._bags.get(value.data)

    def _roots(self, values):
        """真可达根独立于单槽may数量；封闭复制并规范去重，不借当前槽晚绑定旧别名。"""
        unique, counter = {}, [0]
        for value in values:
            if type(value) is not Value:
                raise ValueError('js_bag_value_shape')
            copied = _clone(value, counter)
            unique[token(copied)] = copied
        return tuple(unique[key] for key in sorted(unique))

    def for_app(self, app):
        owner = _owner(app)
        if owner is None or owner in self._poisoned:
            return UNKNOWN
        identity = _identity(owner)
        if identity not in self._bags:
            if len(self._bags) >= self.max_bags:
                raise ValueError('js_bag_object_budget')
            self._bags[identity] = _Bag(owner, {})
        # trace只给来源解释；identity不随读取位置或同app的trace副本变化。
        return Value(BAG_KIND, identity, trace=app.trace)

    def read(self, bag, key):
        state = self._bag(bag)
        if state is None:
            return UNKNOWN
        def unresolved(values, roots=None):
            value = unknown(*values)
            # 读取时固化may根：后续strong write不应删除已经读入旧alias的真实引用。
            # kind仍unknown；第四项只供可达性，不授予app能力、不依赖当前槽重查。
            captured = self._roots(values if roots is None else roots)
            return Value('unknown', (FIELD_PROVENANCE, bag.data,
                         key if type(key) is str else None, captured),
                         value.sources, value.trace)
        if not safe_key(key):
            return unresolved(self.reachable(bag))
        if state.unknown:
            # 不透明操作可能在任意槽间搬运真实值；字段别名的来源也不能只看旧同名槽。
            return unresolved(self.reachable(bag))
        cell = state.fields.get(key)
        if cell is None:
            # 没写不证明字段不存在：框架默认/原型与运行时来源均未在此获证。
            return unresolved(())
        if cell.uncertain or cell.value.kind == 'unknown':
            # app/常量等may合流读值也是unknown；仍附槽位来源让字段别名逃逸能追may根。
            return unresolved((cell.value, *cell.possible, *state.loose_values),
                              (*cell.possible, *state.loose_values))
        return _clone(cell.value)

    def field_reachable(self, bag, key):
        """未知字段读别名的may根；unknown bag可在字段间搬运，不能只看旧同名槽。"""
        state = self._bag(bag)
        if state is None:
            return ()
        if state.unknown or not safe_key(key):
            return self.reachable(bag)
        cell = state.fields.get(key)
        return tuple(_clone(value) for value in cell.possible) if cell else ()

    def write(self, bag, key, value):
        """确定静态写只覆盖本字段；未知bag/危险key不会靠一次写恢复完整身份。"""
        state = self._bag(bag)
        if state is None:
            return False
        possible = self._values((value,))
        if not safe_key(key):
            state.loose_values = self._values((*state.loose_values, *possible))
            state.unknown = True
            return False
        if key not in state.fields:
            if len(state.fields) >= self.max_fields or sum(len(item.fields) for item in self._bags.values()) >= self.max_total_fields:
                raise ValueError('js_bag_field_budget')
        if state.unknown:
            previous = state.fields.get(key)
            merged = self._values((*previous.possible, *possible)) if previous else possible
            state.fields[key] = FieldSnapshot(unknown(*(previous.possible if previous else ()), value), merged, True)
            return False
        state.fields[key] = FieldSnapshot(possible[0], possible)
        return True

    def reachable(self, bag):
        """返回真字段may根；上层沿对象/数组/closure/bag递归，不沿owner来源元数据。"""
        state = self._bag(bag)
        if state is None:
            return ()
        roots = [*state.loose_values]
        for key in sorted(state.fields):
            roots.extend(state.fields[key].possible)
        # 可达根数可能多于单字段may数，仍受字段/节点总预算；按token去重。
        return self._roots(roots)

    def invalidate(self, bag):
        state = self._bag(bag)
        roots = self.reachable(bag)
        if state is not None:
            state.unknown = True
        return roots

    def poison_for_app(self, app):
        """app.locals被替换/未知结构改变后，旧别名的may引用保留但不重新授bag身份。"""
        owner = _owner(app)
        if owner is None:
            return ()
        if owner not in self._poisoned and len(self._poisoned) >= self.max_bags:
            raise ValueError('js_bag_object_budget')
        identity = _identity(owner)
        old = Value(BAG_KIND, identity)
        roots = self.invalidate(old)
        self._poisoned.add(owner)
        return roots

    def snapshot(self):
        counter, rows = [0], []
        for identity, state in sorted(self._bags.items()):
            cells = tuple((key, FieldSnapshot(_clone(cell.value, counter),
                tuple(_clone(value, counter) for value in cell.possible), cell.uncertain))
                for key, cell in sorted(state.fields.items()))
            rows.append(BagSnapshot(identity, state.owner, cells, state.unknown,
                                   tuple(_clone(value, counter) for value in state.loose_values)))
        return HeapSnapshot(tuple(rows), tuple(sorted(self._poisoned)))

    def restore(self, snapshot):
        """恢复也做独立复制与身份预算检查，后续路径写不能改掉已保存快照。"""
        if (type(snapshot) is not HeapSnapshot or type(snapshot.bags) is not tuple
                or type(snapshot.poisoned_apps) is not tuple or len(snapshot.bags) > self.max_bags
                or len(snapshot.poisoned_apps) > self.max_bags):
            raise ValueError('js_bag_snapshot_shape')
        bags, counter, population = {}, [0], 0
        for row in snapshot.bags:
            if (type(row) is not BagSnapshot or type(row.identity) is not str or row.identity in bags or
                    _owner(Value('app', row.owner)) is None or _identity(row.owner) != row.identity or
                    type(row.unknown) is not bool or type(row.fields) is not tuple
                    or type(row.loose_values) is not tuple or len(row.fields) > self.max_fields):
                raise ValueError('js_bag_snapshot_identity')
            fields = {}
            for key, cell in row.fields:
                if (not safe_key(key) or key in fields or type(cell) is not FieldSnapshot
                        or type(cell.uncertain) is not bool or type(cell.possible) is not tuple
                        or not cell.possible):
                    raise ValueError('js_bag_snapshot_field')
                possible = self._values(cell.possible, counter)
                fields[key] = FieldSnapshot(_clone(cell.value, counter), possible, cell.uncertain)
            population += len(fields)
            if population > self.max_total_fields:
                raise ValueError('js_bag_field_budget')
            bags[row.identity] = _Bag(row.owner, fields, row.unknown,
                                      self._values(row.loose_values, counter))
        if any(_owner(Value('app', owner)) is None for owner in snapshot.poisoned_apps):
            raise ValueError('js_bag_snapshot_poison')
        self._bags, self._poisoned = bags, set(snapshot.poisoned_apps)

    def request_snapshot(self):
        """每请求入口弱化字段读值，但保may引用；当前请求自己的确定写仍能确定读。"""
        saved = self.snapshot()
        rows = []
        for row in saved.bags:
            cells = tuple((key, FieldSnapshot(unknown(cell.value, *cell.possible), cell.possible, True))
                          for key, cell in row.fields)
            rows.append(BagSnapshot(row.identity, row.owner, cells, row.unknown, row.loose_values))
        return HeapSnapshot(tuple(rows), saved.poisoned_apps)

    def join(self, snapshots):
        """确定性may合流；不选择最后被分析分支，不丢合流前的app/closure可达根。"""
        collected = []
        for snapshot in snapshots:
            if len(collected) >= 32:
                raise ValueError('js_bag_join_budget')
            collected.append(snapshot)
        snapshots = tuple(collected)
        if not snapshots:
            return HeapSnapshot()
        states = []
        for snapshot in snapshots:
            clone = BagHeap(max_bags=self.max_bags, max_fields=self.max_fields,
                            max_total_fields=self.max_total_fields, max_alternatives=self.max_alternatives)
            clone.restore(snapshot)
            states.append(clone)
        identities = set().union(*(set(state._bags) for state in states))
        if len(identities) > self.max_bags:
            raise ValueError('js_bag_object_budget')
        merged = BagHeap(max_bags=self.max_bags, max_fields=self.max_fields,
                         max_total_fields=self.max_total_fields, max_alternatives=self.max_alternatives)
        merged._poisoned = set().union(*(state._poisoned for state in states))
        for identity in sorted(identities):
            present = [state._bags[identity] for state in states if identity in state._bags]
            owner = present[0].owner
            if any(row.owner != owner for row in present):
                raise ValueError('js_bag_snapshot_identity')
            target = _Bag(owner, {}, any(row.unknown for row in present))
            target.loose_values = merged._values(value for row in present for value in row.loose_values)
            keys = set().union(*(set(row.fields) for row in present))
            for key in sorted(keys):
                values, possible, uncertain = [], [], False
                for state in states:
                    cell = state._bags.get(identity)
                    field = cell.fields.get(key) if cell else None
                    if field is None:
                        values.append(UNKNOWN)
                        uncertain = True
                    else:
                        values.append(state.read(Value(BAG_KIND, identity), key))
                        possible.extend(field.possible)
                        uncertain = uncertain or field.uncertain
                ordered = merged._values(values)
                value = ordered[0]
                for other in ordered[1:]:
                    value = join_value(value, other)
                target.fields[key] = FieldSnapshot(value, merged._values(possible), uncertain)
            merged._bags[identity] = target
        # 统一复核总cell/clone预算，不让合流绕过单路径限额。
        snapshot = merged.snapshot()
        check = BagHeap(max_bags=self.max_bags, max_fields=self.max_fields,
                        max_total_fields=self.max_total_fields, max_alternatives=self.max_alternatives)
        check.restore(snapshot)
        return snapshot

    def context_token(self):
        """真实E上下文用的确定性堆摘要；包含may引用/poison，不使用内存地址。"""
        saved = self.snapshot()
        rows = [[row.identity, row.owner, row.unknown,
                 [[key, token(cell.value), [token(value) for value in cell.possible], cell.uncertain]
                  for key, cell in row.fields], [token(value) for value in row.loose_values]]
                for row in saved.bags]
        raw = json.dumps({'component': 'framework-data-bag/0.3.0-rc1', 'bags': rows,
            'poisoned_apps': list(saved.poisoned_apps),
            'limits': [self.max_bags, self.max_fields, self.max_total_fields, self.max_alternatives]},
            ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
        return 'js-bag-context:' + sha256(raw).hexdigest()
