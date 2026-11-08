# 有限抽象值解释器：只追踪此配方明确建模的请求来源、常量路径与写入关系；unknown不是安全。
# 注释也属于算法字节身份，后续草稿／评估必须使用对应新身份，不继承旧评估徽章。
"""固定注册的有界源码审查插件：只解析字节，不导入或执行目标。

输出始终是有成立条件的复核候选；本插件不是Python解释器或通用污点引擎。
配方不接受可执行回调、任意表达式或外部模块路径。
"""
from copy import deepcopy
from dataclasses import dataclass, field
import ast
import io
import posixpath
import tokenize

from .. import contracts as c

RECIPE_ID='python-request-code-write/0.1.0-rc1'
_RECIPE={'schema':'experience-rule-recipe/1','id':'python-request-code-write','version':'0.1.0-rc1',
    'language':'python','analyzer':'bounded-python-ast-source-write/1',
    'source_models':['django.request-fields','flask.request-fields'],
    'sink_models':['builtins.open.write','pathlib.Path.write_text','pathlib.Path.write_bytes'],
    'code_suffixes':['.py','.pyw'],'write_mode_flags':['w','a','x','+'],
    'limits':{'file_bytes':262144,'ast_nodes':20000},'semantics':'conditional_candidate_only',
    'source_execution':False,'security_confirmation':False}


# 返回深拷贝，调用者改预算或模型列表不能污染下一次获取的注册配方。
def recipe():return deepcopy(_RECIPE)


# 规范字节必须与完整注册配方相等，既不忽略未知字段，也不解释任意配置表达式。
def validate_recipe(value):
    # 只接受已登记的完整DSL；新语义必须另增实现/版本，不能借配置执行代码。
    if type(value)is not dict or c.encoded(value)!=c.encoded(_RECIPE):
        c.fail('RULE_RECIPE','规则不是本版本已登记的闭合配方；未执行其他代码。',409)
    return deepcopy(value)


# 保存抽象种类、已知数据、来源坐标及句柄关闭状态；不是实际Python对象或运行时值。
@dataclass(eq=True)
class Value:
    kind:str='unknown'
    data:object=None
    sources:tuple=()
    closed:bool=False


UNKNOWN=Value()


# 仅接UTF-8原字节，先核256KiB再解析并核2万AST节点；不沿用旧原生解析超时保证。
def _parse(raw):
    # AST构造前先核字节上界；解析后另核节点数，不沿用旧原生5秒口径。
    if type(raw)is not bytes or len(raw)>262144:raise ValueError('source_byte_limit')
    try:
        encoding,_=tokenize.detect_encoding(io.BytesIO(raw).readline)
        if encoding.replace('_','-').lower()not in ('utf-8','utf-8-sig'):raise ValueError('unsupported_encoding')
        text=raw.decode('utf-8-sig');tree=ast.parse(text)
    except (UnicodeError,SyntaxError,RecursionError)as exc:raise ValueError('source_parse_failed')from exc
    if sum(1 for _ in ast.walk(tree))>20000:raise ValueError('ast_node_limit')
    return text,tree


# 收集本作用域会绑定或删除的名称；遇内层定义只记录其名称，不进入其内部作用域。
def _bound_names(node):
    result=set()
    # 局部赋值、导入及嵌套定义均可遮蔽外层API，避免把同名对象误当内建函数。
    def visit(value):
        if isinstance(value,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            result.add(value.name);return
        if isinstance(value,ast.Name)and isinstance(value.ctx,(ast.Store,ast.Del)):result.add(value.id)
        if isinstance(value,ast.Import):result.update(x.asname or x.name.split('.')[0]for x in value.names)
        if isinstance(value,ast.ImportFrom):result.update(x.asname or x.name for x in value.names if x.name!='*')
        for child in ast.iter_child_nodes(value):visit(child)
    for stmt in node.body:visit(stmt)
    return result


# 只建立语法可见的导入别名模型，绝不真正import目标模块；相对模块关系在项目入口另核。
def _api_import(node):
    output={}
    if isinstance(node,ast.Import):
        for a in node.names:
            name=a.name if a.asname else a.name.split('.')[0]
            output[a.asname or a.name.split('.')[0]]=Value('api',name)
    elif isinstance(node,ast.ImportFrom)and node.level==0:
        for a in node.names:
            if a.name!='*':
                api=(node.module+'.'+a.name)if node.module else a.name
                output[a.asname or a.name]=Value('request'if api=='flask.request'else'api',api)
    return output


# 排除继承、装饰器与副作用语句后才识别本地纯缓冲类；不能仅凭write方法名当文件写入。
def _plain_buffer(node):
    """只识别无继承/调用/装饰器、write仅保存self字段的纯本地缓冲对象。"""
    if not isinstance(node,ast.ClassDef)or node.bases or node.keywords or node.decorator_list:return False
    has_write=False
    for item in node.body:
        if isinstance(item,ast.Expr)and isinstance(item.value,ast.Constant)and type(item.value.value)is str:continue
        if not isinstance(item,ast.FunctionDef)or item.name not in ('write','__init__')or item.decorator_list:return False
        if item.args.defaults or item.args.kw_defaults or item.args.vararg or item.args.kwarg:return False
        args=[a.arg for a in item.args.args]
        if not args or args[0]!='self':return False
        has_write=has_write or item.name=='write'
        for stmt in item.body:
            if isinstance(stmt,ast.Pass):continue
            if isinstance(stmt,ast.Return)and(stmt.value is None or isinstance(stmt.value,ast.Constant)):continue
            if isinstance(stmt,ast.Expr)and isinstance(stmt.value,ast.Constant):continue
            if not isinstance(stmt,ast.Assign)or not all(isinstance(t,ast.Attribute)and isinstance(t.value,ast.Name)and t.value.id=='self'for t in stmt.targets):return False
            if not(isinstance(stmt.value,ast.Constant)or isinstance(stmt.value,ast.Name)and stmt.value.id in args):return False
    return has_write


# 只接受无动态默认值且函数体唯一返回已核缓冲类的工厂，未知实现不猜返回类型。
def _buffer_factory(node,env):
    """局部工厂必须只return已核纯本地缓冲类；未见函数体不猜返回类型。"""
    if node.decorator_list or node.args.defaults or any(v is not None for v in node.args.kw_defaults):return False
    body=[s for s in node.body if not(isinstance(s,ast.Expr)and isinstance(s.value,ast.Constant)and type(s.value.value)is str)]
    if len(body)!=1 or not isinstance(body[0],ast.Return):return False
    value=body[0].value
    return isinstance(value,ast.Call)and isinstance(value.func,ast.Name)and env.get(value.func.id,UNKNOWN).kind=='buffer_constructor'and not value.args and not value.keywords


# 单文件一次分析持有独立环境、候选和缺口集合；来源证据始终绑定输入SHA和字节坐标。
class Analyzer:
    # 按原UTF-8字节累计每行偏移，BOM占首3字节；Django导入只提供框架形状线索。
    def __init__(self,raw,path,value,star_bindings=None,binding_evidence=()):
        self.raw,self.path,self.rule=raw,path,value
        self.sha=c.digest(raw);self.candidates=[];self.gaps=[];self.gap_keys=set();self.seen=set()
        self.stars=star_bindings or {};self.bindings=list(binding_evidence)
        self.text,self.tree=_parse(raw)
        self.lines=self.text.splitlines(keepends=True);self.offsets=[];offset=3 if raw.startswith(b'\xef\xbb\xbf')else 0
        for line in self.lines:self.offsets.append(offset);offset+=len(line.encode('utf-8'))
        self.django=any(isinstance(n,(ast.Import,ast.ImportFrom))and(
            isinstance(n,ast.ImportFrom)and(n.module or'').startswith('django')or
            isinstance(n,ast.Import)and any(a.name.startswith('django')for a in n.names))for n in self.tree.body)
    # AST列偏移本来就是UTF-8字节数，不用字符长度替代；范围不含后续无关源码。
    def point(self,node,role):
        # ast的列是UTF-8字节列；BOM只影响首字节基址，CRLF按原字节累计。
        start_line=getattr(node,'lineno',1);end_line=getattr(node,'end_lineno',start_line)
        start_col=getattr(node,'col_offset',0);end_col=getattr(node,'end_col_offset',start_col)
        return {'role':role,'path':self.path,'source_sha256':self.sha,'start_line':start_line,'end_line':end_line,
            'start_byte':self.offsets[start_line-1]+start_col,'end_byte':self.offsets[end_line-1]+end_col}
    # 按完整缺口载荷摘要去重，相同原因但不同位置仍各自保留。
    def gap(self,reason,node=None,**extra):
        point=self.point(node,'gap')if node is not None else {'path':self.path,'source_sha256':self.sha}
        value={'reason':reason,**point,**extra};key=c.digest(c.encoded(value))
        if key not in self.gap_keys:self.gap_keys.add(key);self.gaps.append(value)
    # 复用表达式求值入口，不单独执行常量表达式或调用Python eval。
    def constant(self,node,env):
        return self.expr(node,env)
    # 解释封闭的AST子集；导入、请求字段、路径和句柄只构造抽象值，不触发真实I/O。
    # 未建模变换遇输入关系会留缺口，既不假定已清洗，也不擅自认定传播闭合。
    def expr(self,node,env):
        if node is None:return UNKNOWN
        if isinstance(node,ast.Constant):return Value('constant',node.value)
        if isinstance(node,ast.Name):
            if node.id=='__file__'and node.id not in env:return Value('constant',self.path)
            if node.id in env:return env[node.id]
            if node.id in ('open','str','bytes'):return Value('api','builtins.'+node.id)
            return UNKNOWN
        if isinstance(node,ast.Attribute):
            base=self.expr(node.value,env)
            if base.kind=='api':
                api=base.data+'.'+node.attr
                return Value('request'if api=='flask.request'else'api',api)
            if base.kind=='request'and node.attr in ('GET','POST','args','form','values','json','data','body'):
                return Value('input'if node.attr in ('data','body')else'input_container',None,
                    ({**self.point(node,'request_input'),'source_precision':base.data},))
            if base.kind in ('input','input_container','handle','path','buffer')or base.kind=='request':return Value('method',(base,node.attr))
            return UNKNOWN
        if isinstance(node,ast.Subscript):
            base=self.expr(node.value,env)
            return Value('input',None,base.sources)if base.kind in ('input','input_container')else UNKNOWN
        if isinstance(node,ast.BinOp):
            left=self.expr(node.left,env);right=self.expr(node.right,env)
            if isinstance(node.op,(ast.Add,ast.Div))and left.kind in ('constant','path')and right.kind in ('constant','path')and type(left.data)is str and type(right.data)is str:
                return Value('path'if isinstance(node.op,ast.Div)else'constant',posixpath.join(left.data,right.data)if isinstance(node.op,ast.Div)else left.data+right.data)
            if left.kind=='input'or right.kind=='input':return Value('input',None,left.sources+right.sources)
            return UNKNOWN
        if isinstance(node,ast.JoinedStr):
            values=[self.expr(n.value,env)if isinstance(n,ast.FormattedValue)else self.expr(n,env)for n in node.values]
            if all(v.kind=='constant'and type(v.data)is str for v in values):return Value('constant',''.join(v.data for v in values))
            sources=tuple(s for v in values for s in v.sources)
            return Value('input',None,sources)if sources else UNKNOWN
        if isinstance(node,ast.Call):
            callee=self.expr(node.func,env);args=[self.expr(a,env)for a in node.args]
            kws={k.arg:self.expr(k.value,env)for k in node.keywords if k.arg is not None}
            if callee.kind in ('buffer_constructor','buffer_factory'):return Value('buffer')
            if callee.kind=='api':
                api=callee.data
                if api in ('builtins.str','builtins.bytes')and args:return args[0]if args[0].kind=='input'else UNKNOWN
                if api in ('os.path.join','posixpath.join'):
                    return Value('path',posixpath.join(*(v.data for v in args)))if args and all(v.kind in ('constant','path')and type(v.data)is str for v in args)else UNKNOWN
                if api in ('os.path.dirname','posixpath.dirname')and len(args)==1 and args[0].kind in ('constant','path')and type(args[0].data)is str:return Value('path',posixpath.dirname(args[0].data))
                if api=='pathlib.Path':
                    return Value('path',posixpath.join(*(v.data for v in args)))if args and all(v.kind in ('constant','path')and type(v.data)is str for v in args)else Value('path')
                if api=='builtins.open':
                    target=args[0]if args else kws.get('file',UNKNOWN);mode=args[1]if len(args)>1 else kws.get('mode',Value('constant','r'))
                    return Value('handle',(target,mode,self.point(node,'open_target')))
            if callee.kind=='method':
                base,method=callee.data
                if base.kind=='buffer'and method=='write':return UNKNOWN
                if base.kind=='input_container'and method=='get':return Value('input',None,base.sources)
                if base.kind=='input'and method in ('encode','decode'):return Value('input',None,base.sources)
                if base.kind=='request'and method=='get_json':return Value('input_container',None,(self.point(node,'request_input'),))
                if base.kind=='handle'and method=='close':base.closed=True;return UNKNOWN
                if base.kind=='handle'and method in ('write','writelines'):
                    self.sink(node,base,args[0]if args else kws.get('s',UNKNOWN));return UNKNOWN
                if base.kind=='path'and method in ('write_text','write_bytes'):
                    handle=Value('handle',(base,Value('constant','w'),self.point(node.func.value,'path_target')))
                    self.sink(node,handle,args[0]if args else kws.get('data',UNKNOWN));return UNKNOWN
                if base.kind=='path'and method=='joinpath':
                    return Value('path',posixpath.join(base.data,*(v.data for v in args)))if type(base.data)is str and all(v.kind in ('constant','path')and type(v.data)is str for v in args)else Value('path')
                if base.kind in ('input','input_container'):self.gap('unmodeled_input_method',node)
            if any(a.kind=='input'for a in args):self.gap('unmodeled_transform_or_call',node)
            return UNKNOWN
        return UNKNOWN
    # 仅当输入、可写模式、已知代码后缀路径都闭合且句柄未关才形成条件候选。
    # 来源／打开点／写入点都保留；HTTP路由可达、真实权限及后续执行仍未证明。
    def sink(self,node,handle,content):
        if content.kind=='input_container':self.gap('request_container_content_type_unknown',node);return
        if content.kind!='input':return
        target,mode,opened=handle.data
        if handle.closed:return # 已知关闭句柄会失败，不把不可写路径报成候选。
        if mode.kind!='constant'or type(mode.data)is not str:self.gap('dynamic_write_mode',node);return
        if not any(flag in mode.data for flag in self.rule['write_mode_flags']):return
        if target.kind not in ('constant','path')or type(target.data)is not str:self.gap('unresolved_code_destination',node);return
        if not target.data.lower().endswith(tuple(self.rule['code_suffixes'])):return
        point=self.point(node,'write_sink');key=(point['start_byte'],point['end_byte'])
        if key in self.seen:return
        self.seen.add(key);evidence=[]
        for entry in (*content.sources,opened,point):
            if entry not in evidence:evidence.append(entry)
        self.candidates.append({'rule_id':RECIPE_ID,'path':self.path,'source_sha256':self.sha,
            **{k:point[k]for k in ('start_line','end_line','start_byte','end_byte')},'evidence':evidence,
            'destination':target.data,'classification':'candidate_only','review_required':True,
            'source_precision':'framework_shaped_not_route_confirmed'if any(
                str(e.get('source_precision','')).startswith('django.')for e in evidence)else'import_bound_request_not_route_confirmed',
            'conditions':['确认实际HTTP处理绑定、调用者权限、真实文件可写性和部署隔离。','后续载入/重载/执行未证明，固定路径不构成路径遍历结论。']})
    # 普通名称可更新抽象值；解包保守清未知，复杂目标不猜别名，相关关系另记缺口。
    def assign(self,target,value,env):
        if isinstance(target,ast.Name):env[target.id]=value
        elif isinstance(target,(ast.Tuple,ast.List)):
            for item in target.elts:self.assign(item,UNKNOWN,env)
        elif value.kind in ('input','input_container','handle','path'):self.gap('unsupported_assignment_target',target)
    # 仅对包含已知输入／请求／句柄关系的未支持结构报缺口，避免给无关代码制造虚假风险。
    def related(self,node,env):
        # 普通未相关语句不制造规则缺口；只有输入相关关系才需保留不足。
        for child in ast.walk(node):
            if isinstance(child,ast.Name)and env.get(child.id,UNKNOWN).kind in ('input','input_container','request','handle'):return True
        return False
    # 只认已建模的必然return／raise及双分支终止，用于避免把不可达后续写入算成候选。
    def exits(self,body):
        for stmt in body:
            if isinstance(stmt,(ast.Return,ast.Raise)):return True
            if isinstance(stmt,ast.If):
                if isinstance(stmt.test,ast.Constant):
                    if self.exits(stmt.body if stmt.test.value else stmt.orelse):return True
                elif self.exits(stmt.body)and self.exits(stmt.orelse):return True
            if isinstance(stmt,(ast.With,ast.AsyncWith))and self.exits(stmt.body):return True
        return False
    # 顺序处理有界语句；未知分支分别复制环境，合流时只有两边完全相同的值才继续传播。
    # 循环、try等未建模控制流不穿透旧绑定；with结束关闭抽象句柄，终止后不继续扫描假可达写入。
    def block(self,body,env):
        for node in body:
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                if isinstance(node,ast.ClassDef)and _plain_buffer(node):env[node.name]=Value('buffer_constructor')
                elif isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))and _buffer_factory(node,env):env[node.name]=Value('buffer_factory')
                else:env[node.name]=UNKNOWN
                continue
            if isinstance(node,(ast.Import,ast.ImportFrom)):
                env.update(_api_import(node))
                if isinstance(node,ast.ImportFrom)and any(a.name=='*'for a in node.names):
                    found=self.stars.get(node.lineno)
                    if found is None:
                        if any(isinstance(n,ast.Call)and isinstance(n.func,ast.Attribute)and n.func.attr in ('write','write_text','write_bytes')for n in ast.walk(self.tree)):
                            self.gap('unresolved_star_import',node)
                    else:env.update(found)
            elif isinstance(node,ast.Assign):
                value=self.expr(node.value,env)
                for target in node.targets:self.assign(target,value,env)
            elif isinstance(node,ast.AnnAssign):self.assign(node.target,self.expr(node.value,env),env)
            elif isinstance(node,ast.AugAssign):
                old=self.expr(node.target,env);new=self.expr(node.value,env)
                self.assign(node.target,Value('input',None,old.sources+new.sources)if old.kind=='input'or new.kind=='input'else UNKNOWN,env)
            elif isinstance(node,ast.Expr):self.expr(node.value,env)
            elif isinstance(node,(ast.With,ast.AsyncWith)):
                handles=[]
                for item in node.items:
                    value=self.expr(item.context_expr,env)
                    if item.optional_vars:self.assign(item.optional_vars,value,env)
                    if value.kind=='handle':handles.append(value)
                self.block(node.body,env)
                for handle in handles:handle.closed=True
                if self.exits(node.body):break
            elif isinstance(node,ast.If):
                test=self.expr(node.test,env)
                if test.kind=='constant':self.block(node.body if test.data else node.orelse,env)
                else:
                    left=deepcopy(env);right=deepcopy(env);self.block(node.body,left);self.block(node.orelse,right)
                    for name in left.keys()|right.keys():env[name]=left.get(name,UNKNOWN)if left.get(name,UNKNOWN)==right.get(name,UNKNOWN)else UNKNOWN
                if self.exits([node]):break
            elif isinstance(node,(ast.Return,ast.Raise)):
                self.expr(getattr(node,'value',None),env);break
            elif isinstance(node,(ast.For,ast.AsyncFor,ast.While,ast.Try,ast.Match)):
                if self.related(node,env):self.gap('unsupported_control_flow',node)
                # 不跨越未建模分支/异常处理传播原值，防止关联被猜成已闭合。
                for name in _bound_names(type('Block',(),{'body':[node]})()):env[name]=UNKNOWN
            elif isinstance(node,ast.Delete):
                for target in node.targets:self.assign(target,UNKNOWN,env)
            elif isinstance(node,(ast.Global,ast.Nonlocal)):
                if self.related(self.tree,env):self.gap('unsupported_scope_mutation',node)
        return env
    # 模块及各顶层函数分开建环境，局部绑定先遮蔽全局；内层函数不借外层形参被自动分析。
    def run(self):
        module=self.block(self.tree.body,{})
        for node in self.tree.body:
            if not isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):continue
            env=deepcopy(module)
            for name in _bound_names(node):env[name]=UNKNOWN
            args=[*node.args.posonlyargs,*node.args.args,*node.args.kwonlyargs]
            if node.args.vararg:args.append(node.args.vararg)
            if node.args.kwarg:args.append(node.args.kwarg)
            # 形参结构只给框架形状精度：缺路由/类型原件时不声称实际HTTP可达。
            # 不递归进入内层函数，避免借另一函数的request访问补当前来源。
            shaped=set()
            # 只观察当前函数直接语句的GET／POST形状，不进入嵌套定义借证；该线索不证明实际HTTP处理绑定。
            def inspect(value):
                if isinstance(value,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):return
                if isinstance(value,ast.Attribute)and value.attr in ('GET','POST')and isinstance(value.value,ast.Name):shaped.add(value.value.id)
                for child in ast.iter_child_nodes(value):inspect(child)
            for stmt in node.body:inspect(stmt)
            for arg in args:
                env[arg.arg]=Value('request','django.framework_shaped_parameter')if arg.arg=='request'and(self.django or arg.arg in shaped)else UNKNOWN
            self.block(node.body,env)
            if any(isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))and self.related(n,env)for n in node.body):self.gap('nested_function_context_not_analyzed',node)
        return {'schema':'experience-source-review/1','recipe_id':RECIPE_ID,'recipe_sha256':c.digest(c.encoded(self.rule)),
            'path':self.path,'source_sha256':self.sha,'candidates':self.candidates,'gaps':self.gaps,
            'binding_evidence':self.bindings,'source_execution':False,'security_confirmation':False}


# 不支持语言、编码、语法或预算错误返回具名缺口，不补空“未发现”结果；输入路径仍先规范校验。
def _analyze(source,path,value,stars=None,bindings=()):
    c.relative_path(path)
    if type(source)is not bytes:c.fail('RULE_SOURCE_BYTES','源码应为字节，不接受执行对象。')
    if not path.lower().endswith(('.py','.pyw')):
        return {'schema':'experience-source-review/1','recipe_id':RECIPE_ID,'recipe_sha256':c.digest(c.encoded(value)),
            'path':path,'source_sha256':c.digest(source),'candidates':[],
            'gaps':[{'reason':'unsupported_language','path':path,'source_sha256':c.digest(source)}],
            'binding_evidence':[],'source_execution':False,'security_confirmation':False}
    try:return Analyzer(source,path,value,stars,bindings).run()
    except ValueError as exc:
        return {'schema':'experience-source-review/1','recipe_id':RECIPE_ID,'recipe_sha256':c.digest(c.encoded(value)),
            'path':path,'source_sha256':c.digest(source),'candidates':[],
            'gaps':[{'reason':str(exc),'path':path,'source_sha256':c.digest(source)}],
            'binding_evidence':list(bindings),'source_execution':False,'security_confirmation':False}


# 单文件公开入口先固定配方，调用方不能自带星号导入绑定来补来源。
def analyze(source,path,recipe_value):
    return _analyze(source,path,validate_recipe(recipe_value))


# 同一获准快照限定128文件／4MiB；跨文件关系只来自这些实际字节，不加载外部模块。
def analyze_project(files,recipe_value):
    """消费同一获准快照的字节，解析有界相对star导出；不接受模型注入绑定。"""
    value=validate_recipe(recipe_value)
    if type(files)is not dict or len(files)>128 or any(type(k)is not str or type(v)is not bytes for k,v in files.items())or sum(len(v)for v in files.values())>4*1024*1024:
        c.fail('RULE_PROJECT_LIMIT','规则项目须至多128个文件、总4MiB的已批准字节。',409)
    for name in files:c.relative_path(name)
    parsed={};parse_errors={}
    for name,raw in files.items():
        try:parsed[name]=_parse(raw)[1]
        except ValueError as exc:parse_errors[name]=str(exc)
    cache={};resolving=set()
    # 按相对导入层级在已提供文件集合里寻找模块或__init__.py，不读取文件系统邻居。
    def relative_target(path,node):
        if not node.level:return None
        base=path.split('/')[:-1]
        if node.level>len(base)+1:return None
        base=base[:len(base)-node.level+1]
        parts=base+((node.module or'').split('.')if node.module else[])
        candidate='/'.join(parts)+'.py'
        if candidate in files:return candidate
        candidate='/'.join(parts+['__init__.py'])
        return candidate if candidate in files else None
    # 相对星号导出递归最多4层，循环、动态__all__／__getattr__或未支持语句均拒绝补绑定。
    # 重复赋值使导出未知，证明记录保留模块摘要与依赖导入行，不按名字猜标准库身份。
    def exports(path,depth=0):
        if path in cache:return cache[path]
        if depth>4 or path in resolving or path not in parsed:return None
        resolving.add(path);names={};counts={};proof=[];safe=True
        for stmt in parsed[path].body:
            if isinstance(stmt,(ast.Import,ast.ImportFrom)):
                direct=_api_import(stmt)
                if isinstance(stmt,ast.ImportFrom)and stmt.level and all(a.name!='*'for a in stmt.names):
                    direct={a.asname or a.name:UNKNOWN for a in stmt.names}
                if isinstance(stmt,ast.ImportFrom)and any(a.name=='*'for a in stmt.names):
                    target=relative_target(path,stmt);found=exports(target,depth+1)if target else None
                    if found is None:safe=False;break
                    direct=found[0];proof+=found[1]
                    proof.append({'path':path,'source_sha256':c.digest(files[path]),'import_line':stmt.lineno,
                        'dependency_path':target,'dependency_sha256':c.digest(files[target])})
                for name,v in direct.items():counts[name]=counts.get(name,0)+1;names[name]=v
            elif isinstance(stmt,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                if stmt.name=='__getattr__':safe=False;break
                counts[stmt.name]=counts.get(stmt.name,0)+1;names[stmt.name]=UNKNOWN
            elif isinstance(stmt,(ast.Assign,ast.AnnAssign)):
                targets=stmt.targets if isinstance(stmt,ast.Assign)else[stmt.target]
                for target in targets:
                    if isinstance(target,ast.Name):
                        if target.id=='__all__':safe=False
                        counts[target.id]=counts.get(target.id,0)+1;names[target.id]=UNKNOWN
                    else:safe=False
            elif isinstance(stmt,ast.Expr)and isinstance(stmt.value,ast.Constant)and type(stmt.value.value)is str:pass
            else:safe=False;break
        resolving.remove(path)
        if not safe:cache[path]=None;return None
        output={name:(v if counts[name]==1 else UNKNOWN)for name,v in names.items()if not name.startswith('_')}
        proof.append({'path':path,'source_sha256':c.digest(files[path]),'import_line':None,'static_export_names':sorted(output)})
        cache[path]=(output,proof);return cache[path]
    output=[]
    for path in sorted(files):
        stars={};proof=[]
        for stmt in parsed[path].body if path in parsed else[]:
            if isinstance(stmt,ast.ImportFrom)and any(a.name=='*'for a in stmt.names):
                target=relative_target(path,stmt);found=exports(target)if target else None
                if found is not None:
                    stars[stmt.lineno]=found[0];proof+=found[1]
                    proof.append({'path':path,'source_sha256':c.digest(files[path]),'import_line':stmt.lineno,
                        'dependency_path':target,'dependency_sha256':c.digest(files[target])})
        output.append(_analyze(files[path],path,value,stars,proof))
    return {'schema':'experience-project-review/1','recipe_id':RECIPE_ID,'recipe_sha256':c.digest(c.encoded(value)),
        'files':output,'source_execution':False,'security_confirmation':False,
        'limits':{'files':128,'bytes':4*1024*1024,'file_bytes':262144,'ast_nodes_per_file':20000},
        'coverage_notice':'固定注册Python源码审查插件；不继承旧原生5秒监督，不执行源码或证明部署行为。'}
