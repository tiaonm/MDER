-- D2首个数据库结构；迁移本身有DDL副作用，本次只加注释，未连接数据库或执行。
-- 核心实体与关系索引分开：关系外键带workspace／scope，禁止仅凭UUID把对象接到另一个作用域。
-- New D2-only schema. The runtime role has no DDL or schema-owner privilege.
CREATE TABLE d2.entities (
 kind text NOT NULL, id uuid NOT NULL, workspace_id uuid NOT NULL, scope_id uuid NOT NULL,
 owner_service text NOT NULL, body jsonb NOT NULL, version bigint NOT NULL CHECK(version>0),
 immutable boolean NOT NULL, PRIMARY KEY(kind,id), UNIQUE(kind,workspace_id,scope_id,id),
 CHECK(body->>'workspace_id'=workspace_id::text), CHECK(body->>'scope_id'=scope_id::text)
);
CREATE TABLE d2.entity_links (
 kind text NOT NULL,id uuid NOT NULL,field text NOT NULL,
 target_kind text NOT NULL,target_id uuid NOT NULL,workspace_id uuid NOT NULL,scope_id uuid NOT NULL,
 PRIMARY KEY(kind,id,field),
 FOREIGN KEY(kind,workspace_id,scope_id,id) REFERENCES d2.entities(kind,workspace_id,scope_id,id),
 FOREIGN KEY(target_kind,workspace_id,scope_id,target_id) REFERENCES d2.entities(kind,workspace_id,scope_id,id)
);
CREATE TABLE d2.meta (key text PRIMARY KEY, value jsonb NOT NULL);
-- 证书指纹映射到角色及具体作用域；TLS握手通过仍须在业务层核此授权。
CREATE TABLE d2.principals (fingerprint text PRIMARY KEY, role text NOT NULL, workspace_id uuid NOT NULL,scope_id uuid NOT NULL, enabled boolean NOT NULL DEFAULT true);
CREATE TABLE d2.target_locks(resource_key text PRIMARY KEY,run_id uuid NOT NULL UNIQUE,quarantined boolean NOT NULL DEFAULT false);
CREATE TABLE d2.runs(run_id uuid PRIMARY KEY, workspace_id uuid NOT NULL,scope_id uuid NOT NULL,
 manifest jsonb NOT NULL,token jsonb NOT NULL,resource_key text NOT NULL,
 kind text NOT NULL DEFAULT 'Run' CHECK(kind='Run'),
 FOREIGN KEY(kind,workspace_id,scope_id,run_id) REFERENCES d2.entities(kind,workspace_id,scope_id,id));
-- 预算账户按层级和计量单位分开，数据库保证预留加已消耗不超过上限；扣账事务由调用方负责。
CREATE TABLE d2.accounts(workspace_id uuid NOT NULL,scope_id uuid NOT NULL,level text NOT NULL,account_id uuid NOT NULL,
 unit text NOT NULL CHECK(unit IN ('start_unit','http_request_unit')),ceiling bigint NOT NULL CHECK(ceiling>=0),
 reserved bigint NOT NULL DEFAULT 0 CHECK(reserved>=0),consumed bigint NOT NULL DEFAULT 0 CHECK(consumed>=0),
 PRIMARY KEY(workspace_id,scope_id,level,account_id,unit),CHECK(reserved+consumed<=ceiling));
CREATE TABLE d2.reservations(run_id uuid NOT NULL REFERENCES d2.runs(run_id),workspace_id uuid NOT NULL,scope_id uuid NOT NULL,
 level text NOT NULL,account_id uuid NOT NULL,unit text NOT NULL,amount bigint NOT NULL,used bigint NOT NULL DEFAULT 0,
 settled boolean NOT NULL DEFAULT false,PRIMARY KEY(run_id,level,unit),CHECK(used>=0 AND used<=amount),
 FOREIGN KEY(workspace_id,scope_id,level,account_id,unit) REFERENCES d2.accounts(workspace_id,scope_id,level,account_id,unit));
-- 一次attempt唯一operation；动作按operation／kind／ordinal去重，防重复启动或重复消费动作额度。
CREATE TABLE d2.operations(operation_id uuid PRIMARY KEY,run_id uuid NOT NULL REFERENCES d2.runs(run_id),attempt_id uuid NOT NULL UNIQUE,
 manifest_digest text NOT NULL,claimed boolean NOT NULL DEFAULT false,registered_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE d2.actions(operation_id uuid NOT NULL REFERENCES d2.operations(operation_id),kind text NOT NULL,ordinal integer NOT NULL,
 action_id uuid NOT NULL UNIQUE,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(operation_id,kind,ordinal), CHECK((kind IN ('start','check') AND ordinal=1) OR (kind='probe' AND ordinal BETWEEN 1 AND 5)));
CREATE TABLE d2.events(event_id uuid PRIMARY KEY,kind text NOT NULL,id uuid NOT NULL,version bigint NOT NULL,
 edge text NOT NULL,recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),fact jsonb NOT NULL,
 UNIQUE(kind,id,version), FOREIGN KEY(kind,id) REFERENCES d2.entities(kind,id));
-- 幂等键按调用证书隔离；请求摘要与原结果同存，重放不能换内容。outbox保留派发及确认状态。
CREATE TABLE d2.commands(fingerprint text NOT NULL,idempotency_key text NOT NULL,digest text NOT NULL,result jsonb NOT NULL,PRIMARY KEY(fingerprint,idempotency_key));
CREATE TABLE d2.outbox(event_id uuid PRIMARY KEY,run_id uuid NOT NULL UNIQUE REFERENCES d2.runs(run_id),payload jsonb NOT NULL,
 acknowledged boolean NOT NULL DEFAULT false,deliveries bigint NOT NULL DEFAULT 0);
CREATE TABLE d2.receipts(operation_id uuid PRIMARY KEY REFERENCES d2.operations(operation_id),envelope jsonb NOT NULL,digest text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE d2.observation_index(run_id uuid PRIMARY KEY REFERENCES d2.runs(run_id),observation_id uuid NOT NULL UNIQUE,reference jsonb NOT NULL,
 kind text NOT NULL DEFAULT 'Observation' CHECK(kind='Observation'), FOREIGN KEY(kind,observation_id) REFERENCES d2.entities(kind,id));
CREATE TABLE d2.intakes(run_id uuid PRIMARY KEY REFERENCES d2.runs(run_id),receipt_digest text NOT NULL,reference jsonb NOT NULL);
-- 回执、事件、动作、关系和观察索引禁止UPDATE／DELETE，后续更正要新事实而非抹去旧失败。
CREATE FUNCTION d2.immutable_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'IMMUTABLE_RECORD'; END $$;
CREATE TRIGGER receipts_immutable BEFORE UPDATE OR DELETE ON d2.receipts FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
CREATE TRIGGER events_immutable BEFORE UPDATE OR DELETE ON d2.events FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
CREATE TRIGGER actions_immutable BEFORE UPDATE OR DELETE ON d2.actions FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
CREATE TRIGGER links_immutable BEFORE UPDATE OR DELETE ON d2.entity_links FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
CREATE TRIGGER observations_immutable BEFORE UPDATE OR DELETE ON d2.observation_index FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
-- 实体保护核身份／owner不换绑且版本恰好递增1；真正CAS仍需调用方UPDATE谓词与事务。
-- 此触发器没有generation／holder运行期屏障，不能将版本递增校验称为fencing。
CREATE FUNCTION d2.protect_entity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' OR OLD.immutable OR NEW.kind<>OLD.kind OR NEW.id<>OLD.id OR NEW.workspace_id<>OLD.workspace_id OR NEW.scope_id<>OLD.scope_id OR NEW.owner_service<>OLD.owner_service THEN RAISE EXCEPTION 'ENTITY_IMMUTABLE_OR_OWNER'; END IF;
 IF NEW.version<>OLD.version+1 THEN RAISE EXCEPTION 'ENTITY_CAS_VERSION'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER entities_protected BEFORE UPDATE OR DELETE ON d2.entities FOR EACH ROW EXECUTE FUNCTION d2.protect_entity();
