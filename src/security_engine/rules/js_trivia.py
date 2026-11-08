# 规则层仅过滤真实CST注释节点，保持源字节、解析入口与原期限预算；展开／访问器等不是可忽略注释。
"""Rule-private CST trivia repair; approved bytes and frozen core stay intact.

Only actual Tree-sitter comment nodes are omitted from semantic child lists.
No source rewriting, fake parser, project evaluation, or native-budget change.
The native parser/read slices and complete deadline path are the fixed core's.
"""
from security_engine.semantics.lowering.javascript import JavaScriptLowerer, parse_native_with_slices
from security_engine.semantics.lowering.common import Builder, require_source
from security_engine.semantics.ir import SemanticError, Function, Parameter
from security_engine.semantics.limits import BudgetStop

VERSION='rule-js-trivia/0.1.0-rc1'


# 轮询预算后只排除comment类型节点，不按文本或标点猜语义。
def semantic_children(node,budget):
    for child in node.named_children:
        budget.poll()
        if child.type!='comment':
            yield child


class RuleJavaScriptLowerer(JavaScriptLowerer):
    def stmt(self, node, depth=0):
        # else_clause是语句包装，不是一个待求值表达式；只按真实CST子节点解包。
        # 语句中的comment同样不能占据return/throw第一个值槽，其他节点仍保留语义。
        if node is not None and node.type in ('else_clause', 'expression_statement', 'return_statement', 'throw_statement'):
            b = self.b
            b.budget.poll(depth=depth)
            children = tuple(semantic_children(node, b.budget))
            if node.type == 'else_clause':
                return self.body(children, depth + 1)
            if node.type == 'expression_statement':
                return (b.stmt('eval', self.loc(node), tuple(self.expr(c, depth+1) for c in children)),)
            args = tuple(self.expr(c, depth+1) for c in children)
            if not args:
                args = (b.expr('literal', self.loc(node), atom=('undefined', None)),)
            return (b.stmt('return' if node.type == 'return_statement' else 'throw', self.loc(node), args),)
        return super().stmt(node, depth)

    # 在支持的对象／调用／数组／括号形态中过滤注释；展开、访问器和动态成员仍生成不透明缺口。
    def expr(self,node,depth=0):
        if node is None or node.type not in ('object','object_pattern','call_expression','new_expression',
                                               'array','array_pattern','formal_parameters','parenthesized_expression'):
            return super().expr(node,depth)
        b,f=self.b,self.field;b.budget.poll(depth=depth)
        kind,o=node.type,self.loc(node);sub=lambda n:self.expr(n,depth+1)
        if kind in ('object','object_pattern'):
            values,labels=[],[]
            for child in semantic_children(node,b.budget):
                if child.type in ('pair','pair_pattern'):
                    key,val=f(child,'key'),f(child,'value')
                    key_expr=(b.expr('literal',self.loc(key),atom=('str',self.text(key)))
                              if key is not None and key.type in ('property_identifier','identifier') else sub(key))
                    values.extend((key_expr,sub(val)));labels.append('pair')
                elif child.type in ('shorthand_property_identifier','shorthand_property_identifier_pattern'):
                    values.extend((b.expr('literal',self.loc(child),atom=('str',self.ident(child))),sub(child)))
                    labels.append('pair')
                else:
                    # Spreads/accessors/computed effects are NOT comments.
                    b.issue('object_accessor_or_spread_unknown',self.loc(child))
                    values.extend((b.expr('unknown',self.loc(child),name='dynamic_field'),sub(child)))
                    labels.append('opaque')
            return b.expr('object',o,values,labels=labels)
        if kind in ('call_expression','new_expression'):
            callee=f(node,'function') if kind=='call_expression' else f(node,'constructor')
            arguments=f(node,'arguments');values,labels=[sub(callee)],[]
            for arg in semantic_children(arguments,b.budget) if arguments is not None else ():
                labels.append('*' if arg.type=='spread_element' else '')
                values.append(sub(arg.named_children[0] if arg.type=='spread_element' else arg))
            optional=f(node,'optional_chain') is not None or (callee is not None and f(callee,'optional_chain') is not None)
            return b.expr('construct' if kind=='new_expression' else 'optional_call' if optional else 'call',o,values,labels=labels)
        children=tuple(semantic_children(node,b.budget))
        if kind=='parenthesized_expression':
            return sub(children[0]) if len(children)==1 else b.expr('opaque',o,name=kind)
        return b.expr('array',o,tuple(sub(c) for c in children))

    # 形参按真实非注释节点处理，无法支持的模式留占位缺口；函数嵌套归属在finally恢复。
    def function(self,node,depth):
        b,f=self.b,self.field;parent,o=b.current,self.loc(node)
        name=self.text(f(node,'name')) or '<anonymous>';fid=b.function_id(name,o)
        params_node=f(node,'parameters') or f(node,'parameter');params=[]
        nodes=(semantic_children(params_node,b.budget) if params_node is not None and params_node.type=='formal_parameters'
               else (params_node,) if params_node is not None else ())
        for arg in nodes:
            value=self.expr(arg,depth+1)
            if value.kind=='name':params.append(Parameter(value.name,'positional',value.origin))
            elif value.kind=='default_pattern' and value.args[0].kind=='name':
                params.append(Parameter(value.args[0].name,'positional',value.origin,value.args[1]))
            elif value.kind=='spread' and value.args and value.args[0].kind=='name':
                params.append(Parameter(value.args[0].name,'rest',value.origin))
            else:
                b.issue('parameter_pattern_unknown',self.loc(arg))
                params.append(Parameter('<pattern-'+str(len(params))+'>','pattern',self.loc(arg)))
        b.current=fid
        try:
            suite=f(node,'body')
            body=(() if suite is None else self.body(suite.named_children,depth+1) if suite.type=='statement_block'
                  else (b.stmt('return',self.loc(suite),(self.expr(suite,depth+1),)),))
            async_=any(c.type=='async' for c in node.children)
            generator='generator' in node.type or any(c.type=='*' for c in node.children)
            kind='async_generator' if async_ and generator else 'async' if async_ else 'generator' if generator else 'function'
            b.functions.append(Function(fid,b.source.path,name,'javascript',parent,o,tuple(params),body,kind))
        finally:b.current=parent
        return fid


# 继续复用固定原生解析切片和文件时钟；全局取消上抛，局部解析／资源失败不标完整。
def lower(source,permit,budget):
    # Same fixed native entry, parser continuation and 5s clock; only the
    # private lowering class above differs. Frozen E1/B1/E2 files are read-only.
    require_source(source,permit,'javascript')
    if not source.path.endswith(('.js','.mjs','.cjs','.jsx')):raise SemanticError('source_kind_unsupported')
    from security_engine.frontends.javascript import load_language
    ts,language=load_language();b=Builder(source,budget,'javascript-esm-commonjs-jsx')
    budget.begin_parse(source);tree=None;parser=ts.Parser(language);interrupted=[]
    def read(offset,_point):
        try:
            budget.poll();return source.data[offset:offset+4096]
        except BudgetStop as error:
            interrupted.append(error);return b''
    try:
        tree=parse_native_with_slices(parser,read,budget,interrupted)
        if interrupted:raise interrupted[0]
        budget.poll(force=True)
        if tree is None:
            b.issue('javascript_tree_missing',b.origin());return b.finish((),'failed')
        if tree.root_node.has_error:
            pending=[(tree.root_node,0)]
            while pending:
                node,depth=pending.pop();budget.poll(depth=depth)
                if node.is_error or node.is_missing:
                    b.issue('javascript_missing' if node.is_missing else 'javascript_parse_error',b.origin(node.start_byte,node.end_byte))
                pending.extend((c,depth+1) for c in reversed(node.children))
            return b.finish((),'failed')
        return b.finish(RuleJavaScriptLowerer(b).body(tree.root_node.named_children))
    except BudgetStop as error:
        if error.reason in ('cancelled','job_deadline'):raise
        budget.file_started=None;b.issue(error.reason,b.origin());return b.finish((),'partial')
    except (MemoryError,RecursionError):
        budget.file_started=None;b.issue('parser_or_lowering_resource',b.origin());return b.finish((),'partial')
    finally:
        tree=None;parser=None;budget.file_started=None
