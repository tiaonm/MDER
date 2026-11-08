# B-017 本机首轮 0.1.0rc1

仅已确认的 b017-desktop-sqli-v1，第三方 OWASP Juice Shop v20.3.0 自部署副本。
管理端固定 Docker Desktop CLI；只发布127.0.0.1:18779，目标internal网络、非root、cap-drop ALL、no-new-privileges、init和冻结资源限额。
runner.py --workspace <项目根> --baseline <本版基线> 只准备；加 --execute 才创建本轮资源并执行。
只有GET /rest/products/search的固定q集合，3轮15正式请求、最多6就绪请求，无自动重试。
无运行期SQL trace，HTTP差分最多无法判定＋候选，不开放漏洞确认或安全阴性结论。
每轮都有正常前后、真假及字面对照；已存结论/样本真值不能补缺失原件。
采集器独立进程持有意外Cookie等值，仅内存保留至实际扫描；真实空集合明确不适用，不冒称秘密保密证明。
封存集合、后生采集器退出事实/派生闭合与全包形态核验分别列清。
只发一次SIGTERM，不使用自动升级SIGKILL的stop；身份/退出/移除不能确认即留责任锁，不强杀、不换名重试。
资源收尾只按Docker API核验；VM OS/cgroup独立核验、应用数据库关闭/待事务保持未知，无只读根保证。
source-binding中的platform/config/local-image-id摘要按实际接口分别保留；7位OCI提交号由官方canonical提交页映射完整SHA，原值不改。
项目三YAML是JSON语法的YAML1.2子集，均只含声明；没有任意脚本/URL。
新版本与完整文件基线绑定，不改RC7、质量模板v4、D8或旧证据；仅本轮首个项目，不能关闭整个B-017。
