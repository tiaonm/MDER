"""Source-only cases authored separately from the rule implementation.

Expectations describe narrow static relationships, not confirmed vulnerabilities
or a statistically independent external security truth set. Never execute these
strings as project modules.
"""
from copy import deepcopy
from textwrap import dedent


def _case(identity, source, expected, why):
    return {
        "id": identity,
        "path": "review_cases/" + identity.lower() + ".py",
        "source": dedent(source).lstrip("\n"),
        "expected": expected,
        "why": why,
    }


_CASES = [
    _case(
        "P01_DJANGO_POST_WITH_OPEN",
        '''
        def save_example(request):
            content = request.POST.get("example")
            with open("generated_example.py", "w", encoding="utf-8") as stream:
                stream.write(content)
        ''',
        "candidate",
        "Django形态参数字段到同函数写入句柄，目的为固定.py；仅条件性源码写入候选。",
    ),
    _case(
        "P02_DJANGO_GET_HANDLE_APPEND",
        '''
        def append_example(request):
            content = request.GET["example"]
            stream = open("generated_example.pyw", "a", encoding="utf-8")
            stream.write(content)
            stream.close()
        ''',
        "candidate",
        "GET字段经局部变量到显式追加句柄；.pyw同属本规则源码后缀，缺实际权限与用途。",
    ),
    _case(
        "P03_FLASK_FORM_PATH_WRITE",
        '''
        from flask import request
        from pathlib import Path

        def save_example():
            content = request.form.get("example")
            destination = Path("generated_example.py")
            destination.write_text(content, encoding="utf-8")
        ''',
        "candidate",
        "明确Flask来源和Path构造对象，固定代码文件写入；不能推导后续加载或执行。",
    ),
    _case(
        "N01_CONSTANT_WRITTEN_NOT_REQUEST",
        '''
        def save_template(request):
            submitted = request.POST.get("example")
            with open("generated_example.py", "w", encoding="utf-8") as stream:
                stream.write("# fixed template\\n")
            return submitted
        ''',
        "no_candidate",
        "请求字段存在，但写入参数是常量；同函数同时出现source/sink不构成数据流。",
    ),
    _case(
        "N02_REQUEST_TO_ORDINARY_DATA_FILE",
        '''
        from flask import request
        from pathlib import Path

        def save_note():
            content = request.args.get("note")
            Path("review_note.txt").write_text(content, encoding="utf-8")
        ''',
        "no_candidate",
        "请求数据写普通.txt不在当前源码完整性规则适用域，不据此声明整体安全。",
    ),
    _case(
        "N03_CODE_FILE_READ_ONLY",
        '''
        def read_example(request):
            submitted = request.POST.get("example")
            with open("generated_example.py", "r", encoding="utf-8") as stream:
                current = stream.read()
            return current, submitted
        ''',
        "no_candidate",
        "固定.py以只读模式打开且只有read；不能把代码路径和请求字段的共现当写入。",
    ),
    _case(
        "N04_LOCAL_OPEN_IS_NOT_FILE_OPEN",
        '''
        class Buffer:
            def write(self, content):
                self.content = content

        def save_buffer(request):
            def open(name, mode):
                return Buffer()
            content = request.POST.get("example")
            destination = open("generated_example.py", "w")
            destination.write(content)
            return destination
        ''',
        "no_candidate",
        "函数局部open遮蔽内置open，实际是内存对象；缺真实文件sink不能补成候选。",
    ),
    _case(
        "N05_LOCAL_REQUEST_IS_NOT_FLASK_INPUT",
        '''
        from flask import request
        from pathlib import Path

        class LocalExample:
            args = {"example": "# fixed local template\\n"}

        def save_local():
            request = LocalExample()
            content = request.args.get("example")
            Path("generated_example.py").write_text(content, encoding="utf-8")
        ''',
        "no_candidate",
        "局部request重绑定到常量示例对象，不是导入的Flask请求；名称相同不证明source。",
    ),
    _case(
        "G01_DYNAMIC_OUTPUT_PATH",
        '''
        from flask import request

        def save_example():
            destination = request.form.get("destination")
            content = request.form.get("example")
            with open(destination, "w", encoding="utf-8") as stream:
                stream.write(content)
        ''',
        "gap",
        "目的路径动态，不能证明是.py/.pyw；保留路径角色未知，不报确定代码写入或安全。",
    ),
    _case(
        "G02_CROSS_FUNCTION_VALUE",
        '''
        from flask import request

        def store_text(content):
            with open("generated_example.py", "w", encoding="utf-8") as stream:
                stream.write(content)

        def save_example():
            store_text(request.form.get("example"))
        ''',
        "gap",
        "请求到写入跨函数参数传递；当前局部规则未闭合此关系，应记录缺口，不猜参数来源。",
    ),
    _case(
        "G03_UNKNOWN_WRITER_FACTORY",
        '''
        from flask import request

        def save_example(writer_factory):
            writer = writer_factory("generated_example.py")
            writer.write(request.form.get("example"))
        ''',
        "gap",
        "未知工厂所产writer可能是文件也可能是缓冲；缺接收者模型，不凭write名称补sink。",
    ),
    _case(
        "G04_HIGHER_ORDER_CALLBACK",
        '''
        from flask import request
        from pathlib import Path

        def save_example():
            consumers = [lambda content: Path("generated_example.py").write_text(content)]
            consumers[0](request.args.get("example"))
        ''',
        "gap",
        "高阶回调将来源与写入拆开；没有回调/闭包传播模型时须保留关系缺口。",
    ),
]


def corpus():
    """Return a fresh JSON-compatible value; caller freezes bytes before use."""
    return {
        "schema": "experience-review-corpus/1",
        "id": "source-write-review/0.1.0-rc1",
        "origin": "separately_authored_review_cases_not_external_holdout",
        "independent_external": False,
        "source_execution": False,
        "expected_meaning": "Static conditional candidate / no such candidate / explicit coverage gap; not vulnerability truth.",
        "cases": deepcopy(_CASES),
    }
