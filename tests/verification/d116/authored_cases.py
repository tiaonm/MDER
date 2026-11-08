"""开发者自编良性源码控制；不是外部独立真值或未见保留集。"""

DJANGO="from django.http import HttpRequest\n"
FLASK="from flask import request\n"
CASES=[
    {'id':'django_handle','expected':'candidate','source':DJANGO+"""def save(request):
    text = request.POST.get('text')
    handle = open('handlers/editor.py', 'w')
    handle.write(text)
"""},
    {'id':'flask_with','expected':'candidate','source':FLASK+"""def save():
    with open('handlers/editor.py', 'w') as handle:
        handle.write(request.form.get('text'))
"""},
    {'id':'request_to_data_file','expected':'no_candidate','source':DJANGO+"""def save(request):
    with open('notes.txt', 'w') as handle:
        handle.write(request.POST.get('text'))
"""},
    {'id':'constant_content','expected':'no_candidate','source':DJANGO+"""def save(request):
    text = request.POST.get('text')
    text = 'ordinary example text'
    open('editor.py', 'w').write(text)
"""},
    {'id':'read_only_handle','expected':'no_candidate','source':FLASK+"""def save():
    open('editor.py', 'r').write(request.form.get('text'))
"""},
    {'id':'dynamic_destination','expected':'gap','source':DJANGO+"""def save(request):
    target = request.POST.get('filename')
    open(target, 'w').write(request.POST.get('text'))
"""},
    {'id':'path_alias','expected':'candidate','source':"from pathlib import Path as P\n"+FLASK+"""def save():
    target = P('handlers') / 'editor.py'
    target.write_text(request.args['text'])
"""},
    {'id':'shadowed_path_factory','expected':'no_candidate','source':"from pathlib import Path\n"+FLASK+"""def save(Path):
    Path('editor.py').write_text('ordinary example text')
"""},
    {'id':'shadowed_request','expected':'no_candidate','source':FLASK+"""def save(request):
    open('editor.py', 'w').write(request.form.get('text'))
"""},
    {'id':'closed_handle','expected':'no_candidate','source':FLASK+"""def save():
    handle = open('editor.py', 'w')
    handle.close()
    handle.write(request.args['text'])
"""},
    {'id':'cross_function_isolation','expected':'no_candidate','source':DJANGO+"""def collect(request):
    text = request.POST.get('text')
def save(request):
    text = 'ordinary example text'
    open('editor.py', 'w').write(text)
"""},
    {'id':'shadowed_open','expected':'gap','source':DJANGO+"""def save(request, open):
    open('editor.py', 'w').write(request.POST.get('text'))
"""},
    {'id':'after_return','expected':'no_candidate','source':FLASK+"""def save():
    return 'ready'
    open('editor.py', 'w').write(request.form.get('text'))
"""},
    {'id':'unmodeled_conversion','expected':'gap','source':FLASK+"""def save():
    text = transform(request.form.get('text'))
    open('editor.py', 'w').write(text)
"""},
    {'id':'request_container_not_string','expected':'gap','source':FLASK+"""def save():
    open('editor.py', 'w').write(request.form)
"""},
    {'id':'comment_only','expected':'no_candidate','source':FLASK+"""# open('editor.py', 'w').write(request.form.get('text'))
example = "request.form.get('text')"
"""},
    {'id':'unsupported_loop','expected':'gap','source':DJANGO+"""def save(request):
    for text in request.POST.get('text'):
        open('editor.py', 'w').write(text)
"""},
    {'id':'constant_false','expected':'no_candidate','source':FLASK+"""def save():
    if False:
        open('editor.py', 'w').write(request.form.get('text'))
"""},
]
