"""模型实参的唯一槽位映射；关键字、展开和重复不靠物理数组位置猜测。"""


def primary_argument(request, model):
    labels = request.labels or ('',) * len(request.arguments)
    if len(labels) != len(request.arguments) or any(x in ('*', '**') for x in labels):
        return None
    named = [i for i, name in enumerate(labels) if name in model['keywords']]
    if len(named) > 1 or len([x for x in labels if x]) != len(set(x for x in labels if x)):
        return None
    positionals = [i for i, name in enumerate(labels) if not name]
    at = model['argument']
    # 同时按位置和名称提供同一参数也不是唯一、可执行的调用形状。
    if named and at < len(positionals):
        return None
    return named[0] if named else positionals[at] if at < len(positionals) else None


def flow_arguments(request, model):
    """returns_from是声明参数序号；只有主参数具备已登记关键字别名。"""
    labels = request.labels or ('',) * len(request.arguments)
    if len(labels) != len(request.arguments) or any(x in ('*', '**') for x in labels):
        return None
    # 非主参数流模型同样必须拒绝重复关键字，不能因未访问主槽位而漏掉形状检查。
    named = [name for name in labels if name]
    if len(named) != len(set(named)):
        return None
    positionals = [i for i, name in enumerate(labels) if not name]
    output = []
    for slot in model['returns_from']:
        index = primary_argument(request, model) if slot == model['argument'] else positionals[slot] if slot < len(positionals) else None
        if index is None:
            return None
        if index not in output:
            output.append(index)
    return tuple(output)
