"""未知装饰器与未证实入口只作为缺口，不能认透明或安全。"""
from external_wrappers import wrapper


@wrapper
def ordinary(incoming):
    return open(incoming.GET["document"], "r")
