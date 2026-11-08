"""复用E纯函数边界：参数槽位、上下文、返回摘要及摘要应用。

这里不调用或绕过E正式lower()的CPython3.12.16门，不运行E worker或目标。
M现有只读抽象解释器提供body回调，E的真实IR/Domain/Summary处理边界；
私有原字节作用域不是平台注册快照或读取授权，不能变成公共Job成绩。
"""
from dataclasses import dataclass, fields, is_dataclass, replace
from hashlib import sha256
from pathlib import Path
import ast
import json
import math
import sys

import engine_protocol as ep
from security_engine.source import prepare_owned
from security_engine.semantics.ir import (Origin, Parameter, Function, SemanticUnit, Program,
    SourcePermit, Expr, Statement, EvidenceStep, stable_id)
from security_engine.semantics.domain import Atom, Value as EValue, State, ANY
from security_engine.semantics.calls import CallRequest
from security_engine.semantics.limits import Budget, Bounds, BudgetStop
from security_engine.semantics.models import Registry
from security_engine.semantics.solver import FunctionResult
from security_engine.semantics.summaries import (Engine, Summary, ContextInput,
    bind_arguments, bind_argument_steps)
from security_engine.semantics import versions as ev


BRIDGE_ID = 'm-e-function-summary/0.1.0-rc1'
_ROOT = Path(__file__).resolve().parents[4]
_E_FILES = ('__init__.py', 'versions.py', 'limits.py', 'source.py',
    'semantics/__init__.py', 'semantics/versions.py', 'semantics/ir.py',
    'semantics/domain.py', 'semantics/limits.py', 'semantics/calls.py',
    'semantics/cfg.py', 'semantics/bindings.py', 'semantics/models.py',
    'semantics/solver.py', 'semantics/transfer.py', 'semantics/summaries.py')
_B1_FILES = ('__init__.py', 'versions.py', 'errors.py', 'canonical.py', 'bindings.py',
    'schema_registry.py', 'references.py', 'sources.py', 'jobs.py', 'coverage.py',
    'artifacts.py', 'facts.py', 'cancellation.py', 'events.py',
    'schemas/index.json', 'schemas/definitions.json')


def dependency_paths():
    """供M配方身份逐件绑定的固定白名单，不由用户输入扩大读取目录。"""
    return tuple(sorted(['src/security_engine/'+name for name in _E_FILES] +
                        ['src/engine_protocol/'+name for name in _B1_FILES]))


def dependency_manifest():
    """闭合固定代码/模式集合，不从输入导入插件；供配方实现摘要绑定实际依赖。"""
    rows = []
    for path in dependency_paths():
        raw = (_ROOT / path).read_bytes()
        rows.append({'path': path, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()})
    return {'schema': 'm-e-function-boundary-dependencies/1', 'bridge_id': BRIDGE_ID,
        'E_component': ev.COMPONENT_ID, 'E_version': ev.COMPONENT_VERSION,
        'E_ir': ev.IR_VERSION, 'E_flow': ev.FLOW_VERSION,
        'B1_package': ep.PACKAGE_VERSION, 'B1_wire': ep.PROTOCOL_VERSION,
        'host_python': '.'.join(map(str, sys.version_info[:3])),
        'native_acceptance': False, 'formal_frontend_called': False,
        'members': sorted(rows, key=lambda row: row['path'])}


@dataclass(frozen=True)
class BodyResult:
    """M静态回调结果，不是Python源码函数的调用结果；未知效果必须显式partial。"""
    value: object
    returns_normally: bool = True
    may_throw: bool = False
    processing_state: str = 'complete'
    reasons: tuple = ()
    return_points: tuple = ()


@dataclass(frozen=True)
class BridgeOutcome:
    """摘要应用后的值才交回M；实际E摘要另留为私有见证，不伪造公共工件。"""
    value: object
    returns_normally: bool
    may_throw: bool
    processing_state: str
    gaps: tuple
    evidence: tuple
    summary_ref: str | None = None
    summary: Summary | None = None
    callback_ran: bool = False
    binding_valid: bool = False


def _stable(value, depth=0):
    """给M抽象值编码类型标识，不使用含内存地址的repr或可执行序列化器。"""
    if depth > 64:
        raise ValueError('e_bridge_value_depth')
    if value is None or type(value) in (str, bool, int):
        return [type(value).__name__, value]
    if type(value) is float and math.isfinite(value):
        return ['float', value]
    if type(value) is bytes:
        return ['bytes', value.hex()]
    if type(value) in (tuple, list):
        return [type(value).__name__, [_stable(x, depth+1) for x in value]]
    if type(value) is dict and all(type(k) is str for k in value):
        return ['dict', [[k, _stable(v, depth+1)] for k, v in sorted(value.items())]]
    if is_dataclass(value) and not isinstance(value, type):
        return ['dataclass', type(value).__module__, type(value).__qualname__,
            [[f.name, _stable(getattr(value, f.name), depth+1)] for f in fields(value)]]
    raise ValueError('e_bridge_value_shape')


def _token(value):
    raw = json.dumps(_stable(value), ensure_ascii=False, sort_keys=True,
                     separators=(',', ':'), allow_nan=False).encode('utf8')
    return 'm-value.' + sha256(raw).hexdigest()


class SummaryBridge:
    """每原文件一份有界E边界实例；不缓存跨文件/跨运行的M返回值或授权。"""
    def __init__(self, raw, path, function_nodes, *, constant_factory, unknown_factory):
        if type(raw) is not bytes or len(raw) > 256*1024:
            raise ValueError('e_bridge_source_limit')
        ep.validate_path(path)
        if not callable(constant_factory) or not callable(unknown_factory):
            raise ValueError('e_bridge_value_factories')
        self.raw, self.path, self.sha = raw, path, sha256(raw).hexdigest()
        self.constant, self.unknown = constant_factory, unknown_factory
        self.pool, self.frames, self.receipts = {}, [], []
        self.calls = 0
        text = raw.decode('utf-8-sig')
        # 入参只能是该原件的顶层真实函数；调用者传同坐标的替代AST也不得借源身份。
        real_nodes = {ast.dump(node, include_attributes=True) for node in ast.parse(text).body
                      if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))}
        self.offsets, offset = [], 3 if raw.startswith(b'\xef\xbb\xbf') else 0
        for line in text.splitlines(keepends=True):
            self.offsets.append(offset); offset += len(line.encode('utf8'))
        # 这是获准内存字节的私有投影标识，不伪装已有Project/Snapshot或签发ReadGrant。
        binding = {'workspace_id': 'w.d151.owned-memory',
            'project_id': 'p.'+sha256(path.encode('utf8')).hexdigest(), 'snapshot_id': 's.'+self.sha}
        manifest = {**binding, 'files': [{'path': path, 'language_hint': 'python',
            'content_ref': {'schema': 'se.content_ref/1', 'protocol_version': ep.PROTOCOL_VERSION,
                **binding, 'content_id': 'c.'+self.sha, 'bytes': len(raw), 'sha256': self.sha}}]}
        self.source = prepare_owned(manifest, path, raw)
        self.permit = SourcePermit(tuple(sorted(binding.items())),
            frozenset(((path, self.sha, 'python'),)), BRIDGE_ID)
        self.budget = Budget(Bounds(wall_ms=5000, file_bytes=262144,
            files=128, inventory_bytes=4*1024*1024, parse_work_bytes=4*1024*1024))
        self.module_id = stable_id('module', path, self.sha, BRIDGE_ID)
        self.nodes, self.functions, self.returns = {}, {}, {}
        for node in function_nodes:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                raise ValueError('e_bridge_function_node')
            if ast.dump(node,include_attributes=True) not in real_nodes:
                raise ValueError('e_bridge_function_source_mismatch')
            function = self._function(node)
            if function.id in self.nodes:
                raise ValueError('e_bridge_duplicate_function')
            self.nodes[function.id] = node; self.functions[id(node)] = function
        module = Function(self.module_id, path, '<module>', 'python', None,
                          Origin('file', path, self.sha), (), (), kind='module')
        unit = SemanticUnit(self.source, self.module_id, (module, *self.functions.values()), (), (), (),
            'partial', 'M-owned-function-boundary-metadata/not-E-lowering-or-native')
        self.engine = Engine(Program((unit,)), self.permit, self.budget, Registry())
        for function in self.engine.program.functions:
            self.budget.function(function.id)

    def _point(self, node, role):
        """使用原字节UTF-8列；BOM/CRLF不因构造E边界而被重写。"""
        start = self.offsets[node.lineno-1]+node.col_offset
        end = self.offsets[node.end_lineno-1]+node.end_col_offset
        return {'role': role, 'path': self.path, 'source_sha256': self.sha,
            'start_byte': start, 'end_byte': end, 'start_line': node.lineno, 'end_line': node.end_lineno}

    def _origin(self, point):
        """从M的原字节引用构造并验证B1原位，拒绝同路径不同摘要及错位。"""
        if type(point) is not dict or point.get('path') != self.path or point.get('source_sha256') != self.sha:
            raise ValueError('e_bridge_point_identity')
        lo, hi = point.get('start_byte'), point.get('end_byte')
        if type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= len(self.raw):
            raise ValueError('e_bridge_point_range')
        a, b = self.source.prepared.point(lo), self.source.prepared.point(hi)
        if point.get('start_line') != a[0] or point.get('end_line') != b[0]:
            raise ValueError('e_bridge_point_line')
        span = {'schema':'se.source_span/1', 'protocol_version':ep.PROTOCOL_VERSION,
            **dict(self.source.prepared.binding), 'path':self.path, 'file_sha256':self.sha,
            'start_byte':lo, 'end_byte':hi, 'start_line':a[0], 'end_line':b[0],
            'start_column_byte':a[1], 'end_column_byte':b[1]}
        ep.validate_prepared_span(span, self.source.prepared)
        return Origin('span', self.path, self.sha, tuple(sorted(span.items())))

    def _function(self, node):
        origin = self._origin(self._point(node, 'local_function_boundary'))
        fid = stable_id('fn', self.path, self.sha, origin.coordinates, node.name)
        parameters = []
        args = [*node.args.posonlyargs, *node.args.args]
        defaults = [None]*(len(args)-len(node.args.defaults))+list(node.args.defaults)
        items = [(n, 'positional_only' if i<len(node.args.posonlyargs) else 'positional', d)
                 for i,(n,d) in enumerate(zip(args, defaults))]
        if node.args.vararg:items.append((node.args.vararg,'vararg',None))
        items += [(n, 'keyword_only', d) for n,d in zip(node.args.kwonlyargs,node.args.kw_defaults)]
        if node.args.kwarg:items.append((node.args.kwarg,'kwarg',None))
        for arg, kind, default in items:
            default_expr = None
            if default is not None:
                atom = None
                if isinstance(default,ast.Constant) and type(default.value) in (str, bytes, bool, int, float, type(None)):
                    value = default.value
                    name = 'null' if value is None else type(value).__name__
                    atom = (name,value)
                default_expr = Expr(stable_id('default',fid,arg.arg), 'literal' if atom else 'unknown',
                    self._origin(self._point(default,'local_default')), atom=atom)
            parameters.append(Parameter(arg.arg,kind,self._origin(self._point(arg,'local_function_parameter')),default_expr))
        returns = []
        pending = list(reversed(node.body))
        while pending:
            part = pending.pop()
            if isinstance(part,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):continue
            if isinstance(part,ast.Return):returns.append(part)
            pending.extend(reversed(list(ast.iter_child_nodes(part))))
        self.returns[fid] = returns
        body = tuple(Statement(stable_id('return',fid,n.lineno,n.col_offset), 'return',
            self._origin(self._point(n,'local_function_return')),
            (Expr(stable_id('callback-return',fid,n.lineno,n.col_offset), 'unknown',
                self._origin(self._point(n,'local_function_return')), name='body_computed_by_M_static_callback'),))for n in returns)
        has_yield = any(isinstance(part,(ast.Yield,ast.YieldFrom)) for part in ast.walk(node))
        kind = ('async_generator' if has_yield else 'async') if isinstance(node,ast.AsyncFunctionDef) else (
            'generator' if has_yield else 'decorated' if node.decorator_list else 'function')
        return Function(fid,self.path,node.name,'python',self.module_id,origin,tuple(parameters),body,kind=kind)

    def _encode(self, value):
        token = _token(value);self.pool[token] = value
        kind = getattr(value,'kind','opaque');value_type = getattr(value,'value_type','unknown')
        # token用于边界值身份，不是把字面量标成请求来源；解码后仍由M Value.kind决定污点。
        return EValue(sources=frozenset((token,)), constants=frozenset((Atom('m-value',token),)),
                      types=frozenset((str(value_type),'m-kind:'+str(kind))))

    def _decode(self, value):
        if value.unknowns or value.constants is None or len(value.constants) != 1:
            return self._unknown_from_applied(value,'e_summary_value_partial')
        atom = next(iter(value.constants))
        if atom.kind == 'm-value':
            original = self.pool.get(atom.value)
            if original is None or _token(original) != atom.value:
                raise ValueError('e_bridge_value_changed')
            return original
        if atom.kind in ('null','bool','str','bytes','int','float'):
            return self.constant(atom.value)
        return self.unknown('e_summary_value_unrepresentable')

    def _unknown_from_applied(self, value, reason):
        """丢精度不丢原来源：只从实际E结果携带的已核token取证，不借body精确返回。"""
        tokens=set(value.sources)&self.pool.keys()
        tokens.update(atom.value for atom in value.constants or () if atom.kind=='m-value')
        sources=[]
        for token in sorted(tokens):
            original=self.pool.get(token)
            if original is None or _token(original)!=token:
                raise ValueError('e_bridge_value_changed')
            for point in getattr(original,'sources',()):
                if point not in sources:sources.append(point)
        unknown=self.unknown(reason)
        if sources:
            # M工厂必须提供可保源的未知域；不能静默删除风险来源冒充干净值。
            if not is_dataclass(unknown)or 'sources'not in{f.name for f in fields(unknown)}:
                raise ValueError('e_bridge_unknown_sources')
            unknown=replace(unknown,sources=tuple(sources))
        return unknown

    def _failure(self, reason, evidence=(), *, callback_ran=False,binding_valid=False):
        return BridgeOutcome(self.unknown(reason),True,True,'partial',(reason,),tuple(evidence),
                             callback_ran=callback_ran,binding_valid=binding_valid)

    def _decorate(self, value, points):
        """参数来源装饰只用于请求/已有来源值；常量不因调用参数而变成输入。"""
        sources = getattr(value,'sources',())
        if is_dataclass(value) and (getattr(value,'kind',None)=='request' or sources):
            return replace(value,sources=tuple(sources)+tuple(p for p in points if p not in sources))
        return value

    def call(self, function_node, args, labels, argument_points, call_point, callback):
        """调用的是M静态转换回调；从未compile/exec/eval或调用原源码函数。"""
        if not callable(callback):raise ValueError('e_bridge_callback')
        if len(args)!=len(labels)or len(args)!=len(argument_points):
            return self._failure('e_argument_evidence_population')
        function = self.functions.get(id(function_node))
        if function is None:return self._failure('e_function_not_admitted')
        if function.kind!='function':return self._failure('e_suspended_function_unknown')
        # E已经封存的函数不能再跑M回调；否则发布虽被拒，函数体仍会重复消耗预算。
        if function.id in self.budget.sealed:
            return self._failure('e_budget_'+self.budget.sealed[function.id])
        self._origin(call_point)
        if any(fid==function.id for fid,_ in self.frames):
            return self._failure('e_recursive_function_boundary_unknown')
        # 每层参数/返回各一边，保留原解释深度5；不启动另一个放宽SCC求解器。
        if 2*len(self.frames)+3>self.budget.bounds.explanation_depth:
            return self._failure('e_summary_explanation_depth')
        if self.calls>=256:return self._failure('e_summary_call_population')
        self.calls+=1
        callback_ran=binding_valid=False
        try:
            self.budget.poll(force=True)
            encoded = tuple(self._encode(v)for v in args)
            bound,mismatch = bind_arguments(function,encoded,tuple(labels),self.budget.bounds)
            steps = tuple(stable_id('argument',self.path,self.sha,p)for p in argument_points)
            allocated = bind_argument_steps(function,tuple(labels),steps)
            if mismatch or any(v.unknowns for v in bound):
                return self._failure('e_argument_binding_partial')
            binding_valid=True
            by_step = {}
            for step,point,value in zip(steps,argument_points,encoded):
                self.engine.evidence[step]=EvidenceStep(step,function.id,'call_argument',self._origin(point),(),value.sources)
                by_step[step]=point
            chain = tuple(site for _,site in self.frames)+(stable_id('call',self.path,self.sha,call_point),)
            ci = self.engine.context(function.id,bound,State(True),chain,allocated)
            if not isinstance(ci,ContextInput):raise TypeError('E ContextInput required')
            if ci.key==('overflow',):return self._failure('e_summary_context_widened')
            bound_values,evidence,parameter_ids,parameter_points = {},[],{},{}
            for parameter,value,parents in zip(function.parameters,bound,allocated):
                point = dict(parameter.origin.coordinates)
                param_point={'role':'local_function_parameter','path':self.path,'source_sha256':self.sha,
                    **{key:point[key]for key in ('start_byte','end_byte','start_line','end_line')}}
                original=self._decode(value)
                source_points=[{**by_step[parent],'role':'local_function_argument'}for parent in parents]
                decorated=self._decorate(original,[*source_points,param_point])
                bound_values[parameter.name]=decorated
                evidence.extend(source_points);evidence.append(param_point)
                parameter_ids[parameter.name]=stable_id('proof',function.id,ci.key,'parameter:'+parameter.name)
                parameter_points[parameter.name]=param_point
            previous_active=self.engine.active;self.engine.active=(function.id,ci.key)
            self.frames.append((function.id,chain[-1]))
            try:
                callback_ran=True
                body=callback(bound_values)
            finally:self.frames.pop();self.engine.active=previous_active
            self.budget.poll(force=True)
            if type(body)is not BodyResult or type(body.returns_normally)is not bool or type(body.may_throw)is not bool or body.processing_state not in ('complete','partial'):
                raise ValueError('e_bridge_body_result')
            value=self._encode(body.value)
            return_value_sources=getattr(body.value,'sources',())
            parents=set()
            for parameter in function.parameters:
                # 必须保留本参数特有的边界来源标记；相等字面量或两个参数共享请求来源
                # 都不能证明使用了该参数。M当前域丢失此标记时不补一条all-to-all边。
                if parameter_points[parameter.name] in return_value_sources:
                    parents.add(parameter_ids[parameter.name])
            return_nodes={}
            for node in self.returns[function.id]:
                return_nodes[(self._point(node,'return')['start_byte'],self._point(node,'return')['end_byte'])]=node
                if node.value is not None:
                    return_nodes[(self._point(node.value,'return')['start_byte'],self._point(node.value,'return')['end_byte'])]=node
            for point in body.return_points:
                self._origin(point);node=return_nodes.get((point['start_byte'],point['end_byte']))
                if node is None:raise ValueError('e_return_point_not_return')
                origin=self._origin(self._point(node,'local_function_return'))
                statement=next(s for s in function.body if s.origin==origin)
                proof=stable_id('proof',function.id,ci.key,statement.id)
                self.engine.evidence[proof]=EvidenceStep(proof,function.id,'return',origin,tuple(sorted(parents)),value.sources)
                evidence.append(self._point(node,'local_function_return'))
            returned=ci.entry if body.returns_normally else State()
            thrown=ci.entry if body.may_throw else State()
            function_result=FunctionResult(function.id,ci.key,None,(),State(),returned,thrown,value,
                body.processing_state,frozenset(body.reasons),self.budget.publications[function.id])
            key=stable_id('solve',BRIDGE_ID,function.id,ci.key,tuple(labels),self.sha)
            summary=self.engine.close_summary(ci,function_result,key)
            if not isinstance(summary,Summary):raise TypeError('E Summary required')
            old=self.engine.summaries.get((function.id,ci.key))
            if summary!=old:self.budget.publication(function.id,old,summary)
            self.engine.results[(function.id,ci.key)]=function_result
            self.engine.summaries[(function.id,ci.key)]=summary
            request=CallRequest(self.frames[-1][0]if self.frames else self.module_id,(),chain[-1],
                self._origin(call_point),EValue(functions=frozenset((function.id,))),tuple(encoded),tuple(labels),State(True),steps)
            applied=self.engine.apply(request,summary)
            self.budget.poll(force=True)
            # E的状态未知与值未知是独立精度维度；某版本apply只把缺口放到state。
            # 即使typed-token还能恢复精确输入，也不能越过任一partial边界继续报确定关系。
            partial=(summary.processing_state!='complete'or bool(applied.state.unknowns)
                     or bool(applied.value.unknowns))
            state='partial'if partial else'complete'
            gap=('e_summary_partial',)if partial else()
            result_value=(self._unknown_from_applied(applied.value,'e_summary_partial_return')
                          if partial else self._decode(applied.value))
            self.receipts.append({'bridge_id':BRIDGE_ID,'function_id':function.id,'function_name':function.name,
                'summary_ref':applied.summary_refs[0],'context':list(ci.key),'processing_state':state,
                'E_summary_processing_state':summary.processing_state,
                'E_applied_state_unknowns':sorted(applied.state.unknowns),
                'E_applied_value_unknowns':sorted(applied.value.unknowns),
                'parameter_slots':[{ 'name':p.name,'argument_steps':list(slot)}for p,slot in zip(function.parameters,allocated)],
                'return_proof_roots':list(summary.proof_roots),'native_acceptance':False,'formal_frontend_called':False,
                'return_parameter_relations':{root:list(self.engine.evidence[root].parents)for root in summary.proof_roots},
                'api_used':['bind_arguments','bind_argument_steps','Engine.context','Engine.close_summary','Engine.apply']})
            return BridgeOutcome(result_value,applied.returns_normally,applied.may_throw,
                state,gap,tuple(evidence),applied.summary_refs[0],summary,True,True)
        except BudgetStop as exc:
            return self._failure('e_budget_'+exc.reason,callback_ran=callback_ran,binding_valid=binding_valid)

