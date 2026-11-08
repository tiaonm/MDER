# 迁移边界

D1尚不创建业务数据库表，也不宣称已实现Run/Task/Attempt或跨中心target数据库占用。D2开工时从新架构的冻结字段契约实现必要事务与追加迁移；不得用PID文件或本地端口检查冒充数据库原子占用。
# D2 追加迁移

`0001_d2.sql` 建立受控 D2 事务表组；`0002_d2_constraints.sql` 增加唯一性、不可变记录和迁移登记。使用外部 `verification/migrate_d2.py`，由独立管理员在新 D2 库执行，运行角色没有 DDL。核心逻辑对象采用冻结字段、typed references 与 owner 仓储，物理表组不等于完整十五对象产品已开放。EvidenceSet / Evaluation / Publication 和正式凭证入口未开放。

以下为原 D1 留存说明。

