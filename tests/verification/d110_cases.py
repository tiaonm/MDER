"""Additional inert source structures. Original 86 bytes/oracles stay unchanged."""
def cases():
    rows=[]
    def add(name,text,wanted):rows.append({'id':'d110_'+name,'path':'d110_'+name+'.py','text':text,'expected_rules':wanted})
    def decode(name,imports,body,wanted):
        add(name,'from flask import request\nimport pickle\n'+imports+'\ndef handle():\n    token=request.cookies.get("token")\n'+''.join('    '+s+'\n'for s in body),wanted)
    decode('duplicate_decode','import base64\nimport base64',['pickle.loads(base64.b64decode(token))'],['native.deserialize'])
    decode('duplicate_alias','import base64 as codec\nimport base64 as codec',['pickle.loads(codec.b64decode(token))'],['native.deserialize'])
    decode('duplicate_then_override','import base64\nimport base64',['base64 = object()','pickle.loads(base64.b64decode(token))'],[])
    decode('conflicting_imports','import base64 as codec\nimport json as codec',['pickle.loads(codec.b64decode(token))'],[])
    decode('conditional_imports','if runtime_flag:\n    import base64\nelse:\n    import base64',['pickle.loads(base64.b64decode(token))'],[])
    decode('cookie_branch','import base64\nimport base64',['if token is None:','    token = "b3JkaW5hcnk="','else:','    token = base64.b64decode(token)','    pickle.loads(token)'],['native.deserialize'])
    add('print_before_sink','from flask import request\ndef handle():\n    item=request.args.get("item")\n    print(item)\n    eval(item)\n',['native.code'])
    add('print_result_not_taint','from flask import request\ndef handle():\n    item=request.args.get("item")\n    result=print(item)\n    eval(result)\n',[])
    add('shadow_print','from flask import request\ndef handle():\n    def print(item):\n        return item\n    result=print(request.args.get("item"))\n    eval(result)\n',['native.code'])
    add('delete_duplicate','from flask import request\nimport base64\nimport base64\ndel base64\nimport pickle\ndef handle():\n    pickle.loads(base64.b64decode(request.args.get("item")))\n',[])
    add('builtin_global_override','from flask import request\nprint=None\ndef handle():\n    eval(print(request.args.get("item")))\n',[])
    for label,body,model,wanted in (
        ('filter_print_raw',['name=request.POST.get("name")','if Record.objects.filter(name=name):','    query="SELECT name FROM entries WHERE name=" + name','    print(query)','    Record.objects.raw(query)'],None,['native.sql']),
        ('construct_save_raw',['name=request.POST.get("name")','query="SELECT name FROM entries WHERE name=" + name','row=Record(name="ordinary")','row.save()','print(query)','Record.objects.raw(query)'],None,['native.sql']),
        ('bound_after_precheck',['name=request.POST.get("name")','if Record.objects.filter(name=name):','    print(name)','    Record.objects.raw("SELECT name FROM entries WHERE name=%s",[name])'],None,[]),
        ('shadow_after_precheck',['Record=object()','name=request.POST.get("name")','print(name)','Record.objects.raw(name)'],None,[]),
        ('custom_manager_precheck',['name=request.POST.get("name")','if Record.objects.filter(name=name):','    print(name)','    Record.objects.raw(name)'],'class Record(models.Model):\n    objects=custom_manager\n',[]),
        ('unreachable_raw',['if False:','    Record.objects.raw(request.POST.get("name"))'],None,[]),
    ):
        root='d110_'+label
        add(label+'/models','from django.db import models\n'+(model or 'class Record(models.Model):\n    name=models.CharField(max_length=40)\n'),[])
        add(label+'/views','from django.http import HttpResponse\nfrom .models import Record\ndef handle(request):\n'+''.join('    '+s+'\n'for s in body),wanted)
    return rows
