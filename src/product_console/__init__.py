# 产品包只在导入时暴露版本标识；启动、数据库准备和模型调用都由显式入口负责。
# 这里的工作树版本与历史发布分别存在，不能据当前字符串追认旧运行成绩。
"""Project testing workbench and bounded defensive security checks."""

__version__ = "0.38.0rc1"
