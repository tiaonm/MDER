# E2B工程镜像材料与许可边界

D74仅编写配方，没有构建、取件、安装或验证实际wheel/image。materials.lock.json中的发布SHA及原notice文件身份沿D58固定资料；不是实际取得二进制、再分发或生产批准。

- CPython3.12.16 / linux-amd64基础manifest沿D58，PSF及其历史/合入组件notice应在实际镜像收集中完整保留。
- tree-sitter0.25.2、tree-sitter-javascript0.25.0均按D58的MIT源notice/发布wheel绑定；不选extras、不解析额外依赖、不取sdist。
- 本轮M源码和良性监督材料为项目内原创作者制品；E0004/B1/E1/D69原材料只读，不重授其发布权。

以后获准构建必须：使用已核实际SHA/长度的两个wheel、准确基础镜像和白名单project副本；构建前冻结实际context成员；保留pip/RECORD/安装notice、OS组件清单/SBOM、实际image digest与ABI回执。Dockerfile没有联网取件步骤，不能将失败换成可变tag或自动安装新版。

实际镜像、SBOM和安装许可闭包当前为空；native R2必须拒绝此状态。配方不是部署许可。E2B仅工程、网络none、非root、只读源码、专属证据目录；不含密钥、生产注册、目标应用或模型服务。
