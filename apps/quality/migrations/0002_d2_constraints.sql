-- 补齐任务节点、尝试编号及核心幂等的数据库唯一性，防止仅靠应用先查后写产生并发重复。
CREATE UNIQUE INDEX d2_task_node_unique ON d2.entities(workspace_id,scope_id,(body->>'run_id'),(body->>'graph_node_key')) WHERE kind='Task';
CREATE UNIQUE INDEX d2_attempt_number_unique ON d2.entities(workspace_id,scope_id,(body->>'task_id'),(body->>'attempt_no')) WHERE kind='Attempt';
CREATE UNIQUE INDEX d2_attempt_operation_unique ON d2.entities((body->>'operation_id')) WHERE kind='Attempt';
CREATE UNIQUE INDEX d2_operation_attempt_unique ON d2.entities((body->>'attempt_id')) WHERE kind='ExecutionOperation';
CREATE UNIQUE INDEX d2_core_command_unique ON d2.entities(kind,workspace_id,scope_id,(body->>'idempotency_key')) WHERE kind IN ('Assessment','PlanSpec','Run','ExecutionGrant');
-- 若正文带row_version，必须与索引version一致；没有该字段的对象仍按各自冻结字典验证。
ALTER TABLE d2.entities ADD CONSTRAINT d2_row_version_matches CHECK(NOT(body ? 'row_version') OR (body->>'row_version')::bigint=version);
CREATE TRIGGER commands_immutable BEFORE UPDATE OR DELETE ON d2.commands FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
CREATE TRIGGER intake_immutable BEFORE UPDATE OR DELETE ON d2.intakes FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
-- 允许派发计数／ACK推进，但不许改原payload／身份或倒退deliveries；本触发器只处理UPDATE。
CREATE FUNCTION d2.protect_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.payload<>OLD.payload OR NEW.event_id<>OLD.event_id OR NEW.run_id<>OLD.run_id OR NEW.deliveries<OLD.deliveries THEN RAISE EXCEPTION 'OUTBOX_IMMUTABLE_PAYLOAD'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER outbox_protected BEFORE UPDATE ON d2.outbox FOR EACH ROW EXECUTE FUNCTION d2.protect_outbox();
-- 迁移名称、字节摘要与实际应用时间留账；运行角色不取得迁移表写权。
CREATE TABLE d2.schema_migrations(name text PRIMARY KEY,sha256 text NOT NULL,applied_at timestamptz NOT NULL DEFAULT clock_timestamp());
REVOKE ALL ON d2.schema_migrations FROM d2_control;
