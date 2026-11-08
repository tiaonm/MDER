# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 本轮只阅读并注释这些工程用例，未导入／运行；固定输入源码字面量与预期保持原字节。
# 这些断言检验分析器保守性，不证明实际部署可达或漏洞已经确认。
"""固定AST插件的工程正负例；不执行目标源码或调用产品模型。"""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
ROOT=Path(__file__).resolve().parents[3];sys.path.insert(0,str(ROOT))
from product_console.security.ai.rule_engine import RECIPE_ID,recipe,validate_recipe,analyze,analyze_project
from product_console.security import contracts as c
from product_console.store import StoreError
from verification.d116.authored_cases import CASES,DJANGO,FLASK


# 将条件候选、无候选及缺口三类结果分开断言，避免空实现也通过正例。
class RuleEngine(unittest.TestCase):
    # 使用预先编写的样例及其预期；分类优先候选再缺口，不由样例标签修改分析结果。
    def case(self,name):
        row=next(r for r in CASES if r['id']==name)
        result=analyze(row['source'].encode('utf-8'),'app.py',recipe())
        actual='candidate'if result['candidates']else'gap'if result['gaps']else'no_candidate'
        self.assertEqual(actual,row['expected'],result)
        return result
    # 核Django请求字段到已知代码文件写入的建模正例。
    def test_django_handle(self):self.case('django_handle')
    # 核Flask输入与with句柄绑定，确保上下文写入能被建模。
    def test_flask_context_manager(self):self.case('flask_with')
    # 普通数据后缀不越界归入代码写入规则。
    def test_normal_data_file(self):self.case('request_to_data_file')
    # 常量重赋值应清除先前输入来源，不能沿用旧污染关系。
    def test_reassignment_clears_origin(self):self.case('constant_content')
    # 只读模式不能仅凭write方法名形成可写候选。
    def test_read_only_handle(self):self.case('read_only_handle')
    # 未知目标路径留缺口，不补成已知代码目标或无风险。
    def test_dynamic_destination_is_gap(self):self.case('dynamic_destination')
    # 具名导入别名应绑定到Path模型，不按变量拼写硬编码。
    def test_pathlib_import_alias(self):self.case('path_alias')
    # 局部遮蔽Path工厂后，不能继承标准库身份。
    def test_shadowed_path_factory(self):self.case('shadowed_path_factory')
    # 函数局部request不能借用全局Flask绑定。
    def test_local_request_not_global_flask(self):self.case('shadowed_request')
    # 已关闭句柄后的写入不当有效候选路径。
    def test_closed_handle_not_candidate(self):self.case('closed_handle')
    # 不同函数局部环境隔离，不能把另一个函数的来源接到当前写入。
    def test_functions_do_not_share_locals(self):self.case('cross_function_isolation')
    # 同名open若被遮蔽，不能自动使用内建文件句柄模型。
    def test_shadowed_open_has_no_builtin_assumption(self):self.case('shadowed_open')
    # return之后的语句不可被当可达写入。
    def test_no_write_after_return(self):self.case('after_return')
    # 未建模转换既不证明清洗也不证明传播，须留下不足。
    def test_unknown_transform_not_sanitizer_or_taint_proof(self):self.case('unmodeled_conversion')
    # 整个请求容器不假定为可写字符串，避免补造类型事实。
    def test_container_is_not_assumed_text(self):self.case('request_container_not_string')
    # 只在字符串或注释出现的语句不得成为AST写入候选。
    def test_comments_and_strings_not_code(self):self.case('comment_only')
    # 未支持循环保留控制流缺口，不猜循环后的绑定。
    def test_loop_is_gap_not_invented_flow(self):self.case('unsupported_loop')
    # 常量假分支内的写入不能贡献候选。
    def test_constant_false_branch_not_candidate(self):self.case('constant_false')

    # 修改返回配方不得污染下一次recipe调用。
    def test_recipe_returns_copy(self):
        value=recipe();value['limits']['file_bytes']=1
        self.assertEqual(recipe()['limits']['file_bytes'],262144)
    # 改版本、语言或执行标记都应拒绝，不能借DSL切换未注册语义。
    def test_recipe_changes_rejected(self):
        for key,value in [('version','other'),('language','javascript'),('source_execution',True)]:
            changed=recipe();changed[key]=value
            with self.assertRaises(StoreError):validate_recipe(changed)
    # 未知callback字段必须拒绝，不能从配置执行外部代码。
    def test_unknown_recipe_callback_rejected(self):
        value=recipe();value['callback']='external.run'
        with self.assertRaises(StoreError):validate_recipe(value)
    # 分析应保持调用方提供的配方内容不变。
    def test_no_rule_or_source_mutation(self):
        row=CASES[0];value=recipe();before=deepcopy(value);raw=row['source'].encode()
        analyze(raw,'app.py',value);self.assertEqual(value,before)
    # BOM、CRLF和中文共同存在时，按返回字节范围切原件须恰好等于目标语句。
    def test_actual_byte_evidence_with_bom_crlf_unicode(self):
        source=DJANGO+"def save(request):\n    note = '正常'\n    open('editor.py','w').write(request.POST.get('text'))\n"
        raw=b'\xef\xbb\xbf'+source.replace('\n','\r\n').encode()
        result=analyze(raw,'app.py',recipe());self.assertEqual(len(result['candidates']),1)
        row=result['candidates'][0];quoted=raw[row['start_byte']:row['end_byte']].decode('utf8')
        self.assertEqual(quoted,"open('editor.py','w').write(request.POST.get('text'))")
        self.assertEqual(row['start_line'],4);self.assertEqual(row['source_sha256'],c.digest(raw))
    # 语法失败应具名source_parse_failed，不能成为空成功。
    def test_parse_failure_is_gap(self):
        row=analyze(b'def broken(','app.py',recipe())
        self.assertEqual(row['candidates'],[]);self.assertEqual(row['gaps'][0]['reason'],'source_parse_failed')
    # 非UTF-8编码声明不静默按UTF-8接受。
    def test_non_utf8_declaration_not_silent_decode(self):
        row=analyze(b'# coding: latin-1\nvalue=1\n','app.py',recipe())
        self.assertEqual(row['gaps'][0]['reason'],'unsupported_encoding')
    # 超过256KiB的单文件应保留source_byte_limit缺口。
    def test_file_byte_limit(self):
        row=analyze(b'#'+b'x'*262144,'app.py',recipe())
        self.assertEqual(row['gaps'][0]['reason'],'source_byte_limit')
    # Python形状内容放在JS后缀仍不当已支持语言检查。
    def test_non_python_extension_not_reported_as_checked(self):
        row=analyze(CASES[0]['source'].encode(),'app.js',recipe())
        self.assertEqual(row['candidates'],[]);self.assertEqual(row['gaps'][0]['reason'],'unsupported_language')
    # 核结果明确source_execution=false且候选未升级安全确认；不是实际执行轨迹验证。
    def test_not_execute_source(self):
        row=self.case('django_handle');self.assertFalse(row['source_execution']);self.assertFalse(row['security_confirmation'])
        self.assertEqual(row['candidates'][0]['classification'],'candidate_only')
    # 相对星号导入能解析时，绑定证明须包含真实依赖文件摘要。
    def test_alias_binding_evidence_from_project_bytes(self):
        files={'pkg/utility.py':b'import os\n','pkg/api.py':(DJANGO+"""from .utility import *
def save(request):
    path = os.path.join(os.path.dirname(__file__), 'editor.py')
    open(path, 'w').write(request.POST.get('text'))
""").encode()}
        result=analyze_project(files,recipe());row=next(r for r in result['files']if r['path']=='pkg/api.py')
        self.assertEqual(len(row['candidates']),1)
        self.assertTrue(any(r.get('dependency_sha256')==c.digest(files['pkg/utility.py'])for r in row['binding_evidence']))
    # 动态__all__不能补静态导出关系，应保持unresolved_star_import。
    def test_dynamic_exports_do_not_supply_module_binding(self):
        files={'pkg/utility.py':b'import os\n__all__ = compute_names()\n','pkg/api.py':(DJANGO+"""from .utility import *
def save(request):
    path = os.path.join('handlers', 'editor.py')
    open(path, 'w').write(request.POST.get('text'))
""").encode()}
        row=next(r for r in analyze_project(files,recipe())['files']if r['path']=='pkg/api.py')
        self.assertEqual(row['candidates'],[])
        self.assertTrue(any(g['reason']=='unresolved_star_import'for g in row['gaps']))
    # 导出的os被重新赋值后不能继续假定标准库路径函数。
    def test_reassigned_export_not_standard_os(self):
        files={'pkg/utility.py':b'import os\nos = replacement\n','pkg/api.py':(DJANGO+"""from .utility import *
def save(request):
    open(os.path.join('handlers','editor.py'),'w').write(request.POST.get('text'))
""").encode()}
        row=next(r for r in analyze_project(files,recipe())['files']if r['path']=='pkg/api.py')
        self.assertEqual(row['candidates'],[]);self.assertTrue(row['gaps'])
    # 导入循环不得凭递归缓存补成完整绑定。
    def test_star_cycle_keeps_gap(self):
        files={'pkg/utility.py':b'from .api import *\n','pkg/api.py':(DJANGO+"""from .utility import *
def save(request):
    open(os.path.join('handlers','editor.py'),'w').write(request.POST.get('text'))
""").encode()}
        row=next(r for r in analyze_project(files,recipe())['files']if r['path']=='pkg/api.py')
        self.assertEqual(row['candidates'],[]);self.assertTrue(row['gaps'])
    # 129个文件应直接拒绝，不静默丢掉第129个。
    def test_project_file_limit(self):
        with self.assertRaises(StoreError):analyze_project({f'f{i}.py':b''for i in range(129)},recipe())
    # 具名标准路径API和__file__常量关系可形成已知目标。
    def test_known_os_relative_join(self):
        source=("import os\n"+DJANGO+"""def save(request):
    name = os.path.join(os.path.dirname(__file__), 'handlers/editor.py')
    open(name, 'a').write(request.POST.get('text'))
""").encode()
        self.assertEqual(len(analyze(source,'pkg/api.py',recipe())['candidates']),1)
    # 必然终止的常量分支阻断后续假可达写入。
    def test_returning_constant_if_stops_following_sink(self):
        source=(FLASK+"""def save():
    if True:
        return 'ready'
    open('editor.py','w').write(request.form.get('text'))
""").encode()
        self.assertEqual(analyze(source,'app.py',recipe())['candidates'],[])
    # 未知条件的两边都return时，后续写入同样不可达。
    def test_both_returning_branches_stop_following_sink(self):
        source=(FLASK+"""def save(flag):
    if flag:
        return 'ready'
    else:
        return 'later'
    open('editor.py','w').write(request.form.get('text'))
""").encode()
        self.assertEqual(analyze(source,'app.py',recipe())['candidates'],[])
    # 仅凭request参数形状只能给条件精度，不得伪装路由已确认。
    def test_unimported_request_shape_is_only_conditional(self):
        raw=b"def save(request):\n    open('editor.py','w').write(request.POST.get('text'))\n"
        row=analyze(raw,'app.py',recipe())['candidates'][0]
        self.assertEqual(row['source_precision'],'framework_shaped_not_route_confirmed')
        self.assertFalse(analyze(raw,'app.py',recipe())['security_confirmation'])
    # 参数被普通局部对象覆盖后，不保留旧request来源，也不无端制造相关缺口。
    def test_parameter_overwritten_with_local_get_post_object(self):
        raw=b"def save(request):\n    request = local_data\n    open('editor.py','w').write(request.POST.get('text'))\n"
        result=analyze(raw,'app.py',recipe());self.assertEqual(result['candidates'],[])
        self.assertEqual(result['gaps'],[])
    # 内层函数request访问不能替外层参数建立框架来源。
    def test_nested_request_access_does_not_bind_outer_parameter(self):
        raw=b"def save(request):\n    def helper(request):\n        return request.POST.get('text')\n    open('editor.py','w').write(request.form.get('text'))\n"
        result=analyze(raw,'app.py',recipe());self.assertEqual(result['candidates'],[])
        self.assertEqual(result['gaps'],[])
    # 可静态核实的纯内存缓冲对象不冒充文件句柄，也不虚报缺口。
    def test_pure_local_buffer_not_file_handle(self):
        source="""class Buffer:
    def write(self, text):
        self.text = text
def save(request):
    def open(name, mode):
        return Buffer()
    target = open('editor.py','w')
    target.write(request.POST.get('text'))
"""
        result=analyze(source.encode(),'app.py',recipe())
        self.assertEqual(result['candidates'],[]);self.assertEqual(result['gaps'],[])
    # 本地write含未知副作用时保持调用未知，不靠同名方法假定纯缓冲。
    def test_side_effectful_local_buffer_remains_unknown(self):
        source="""class Buffer:
    def write(self, text):
        store_elsewhere(text)
def save(request):
    def open(name, mode):
        return Buffer()
    target = open('editor.py','w')
    target.write(request.POST.get('text'))
"""
        result=analyze(source.encode(),'app.py',recipe())
        self.assertEqual(result['candidates'],[])
        self.assertTrue(any(g['reason']=='unmodeled_transform_or_call'for g in result['gaps']))


if __name__=='__main__':unittest.main(verbosity=2)
