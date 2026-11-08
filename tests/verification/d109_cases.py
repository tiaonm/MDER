"""Ordinary inert source controls, never imported/executed by the analyzer."""


def cases():
    rows = []
    def add(name, text, expected, extension='.py'):
        rows.append({'id': name, 'path': name + extension, 'text': text, 'expected_rules': expected})
    header = 'from flask import request\nimport base64, pickle\ndef handle():\n'
    add('py_b64_preserves', header + '    token = request.cookies.get("token")\n    pickle.loads(base64.b64decode(token))\n', ['native.deserialize'])
    add('py_b64_standard', header + '    token = request.cookies.get("token")\n    pickle.loads(base64.standard_b64decode(token))\n', ['native.deserialize'])
    add('py_b64_urlsafe', header + '    token = request.cookies.get("token")\n    pickle.loads(base64.urlsafe_b64decode(token))\n', ['native.deserialize'])
    add('py_b64_validated_not_sanitized', header + '    token = request.cookies.get("token")\n    pickle.loads(base64.b64decode(token, validate=True))\n', ['native.deserialize'])
    add('py_b64_constant', header + '    pickle.loads(base64.b64decode("b3JkaW5hcnk="))\n', [])
    add('py_b64_overwritten', header + '    token = request.cookies.get("token")\n    token = "b3JkaW5hcnk="\n    pickle.loads(base64.b64decode(token))\n', [])
    add('py_b64_shadow', header + '    base64 = object()\n    pickle.loads(base64.b64decode(request.cookies.get("token")))\n', [])
    js = 'const express = require("express");\nfunction handle(req,res) {\n'
    add('js_function_body', js + '  new Function("item", req.body.text);\n}\n', ['native.code'], '.js')
    add('js_function_parameter', js + '  Function(req.body.field, "return item");\n}\n', ['native.code'], '.js')
    add('js_function_multiple', js + '  Function("item", "other", req.body.text);\n}\n', ['native.code'], '.js')
    add('js_function_constant', js + '  Function("item", "return item");\n}\n', [], '.js')
    add('js_function_shadow', 'const express=require("express");\nfunction handle(req,res,Function) { Function("item",req.body.text); }\n', [], '.js')
    add('js_eval_numeric_safe', js + '  eval(7);\n}\n', [], '.js')
    django = 'from django.http import HttpResponse\nfrom .models import Record\ndef handle(request):\n'
    for label, body, model, expected in (
        ('raw_dynamic', 'Record.objects.raw("SELECT item FROM entries WHERE item=" + request.POST.get("item"))', 'class Record(models.Model):\n    item = models.CharField(max_length=40)\n', ['native.sql']),
        ('raw_bound', 'Record.objects.raw("SELECT item FROM entries WHERE item=%s", [request.POST.get("item")])', 'class Record(models.Model):\n    item = models.CharField(max_length=40)\n', []),
        ('raw_keyword', 'Record.objects.raw(raw_query=request.POST.get("query"))', 'class Record(models.Model):\n    pass\n', ['native.sql']),
        ('raw_custom_manager', 'Record.objects.raw(request.POST.get("query"))', 'class Record(models.Model):\n    objects = custom_manager\n', []),
        ('raw_plain_method', 'Record.objects.raw(request.POST.get("query"))', 'class Record:\n    pass\n', []),
        ('raw_meta', 'Record.objects.raw(request.POST.get("query"))', 'class Record(models.Model):\n    class Meta:\n        proxy = True\n', []),
        ('raw_local_shadow', 'Record = object()\n    Record.objects.raw(request.POST.get("query"))', 'class Record(models.Model):\n    pass\n', []),
        ('raw_global_override', 'Record.objects.raw(request.POST.get("query"))', 'class Record(models.Model):\n    pass\nRecord.objects = custom_manager\n', []),
        ('raw_duplicate_import', 'Record.objects.raw(request.POST.get("query"))', 'class Record(models.Model):\n    pass\n', ['native.sql']),
        ('raw_import_override', 'Record.objects.raw(request.POST.get("query"))', 'class Record(models.Model):\n    pass\n', []),
        ('raw_objects_method', 'Record.objects.raw(request.POST.get("query"))', 'class Record(models.Model):\n    def objects(self):\n        return custom_manager\n', []),
    ):
        base = 'orm_' + label
        add(base + '/models', 'from django.db import models\n' + model, [])
        text = django + '    ' + body + '\n'
        if label == 'raw_duplicate_import': text = text.replace('from .models import Record', 'from django.contrib.auth import login as Record\nfrom .models import Record\nfrom .models import Record')
        if label == 'raw_import_override': text = text.replace('def handle(request):', 'Record.objects = custom_manager\ndef handle(request):')
        add(base + '/views', text, expected)
    return rows
