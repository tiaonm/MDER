-- D4追加项目登记、具名动作及unknown原件；不会放宽既有D2／D3历史行约束。
-- D4 extends registered projects and action facts without relaxing D2/D3 rows.
CREATE TABLE d2.d4_projects (
 project_ref text PRIMARY KEY,
 workspace_id uuid NOT NULL, scope_id uuid NOT NULL,
 registration jsonb NOT NULL,
 digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(registration->>'workspace_id'=workspace_id::text),
 CHECK(registration->>'scope_id'=scope_id::text)
);
-- 动作键在operation内唯一，动作种类与计量单位封闭；多次实际动作须有各自具名键。
CREATE TABLE d2.d4_actions (
 operation_id uuid NOT NULL REFERENCES d2.operations(operation_id),
 action_key text NOT NULL CHECK(action_key ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'),
 kind text NOT NULL CHECK(kind IN ('initialize','start','helper','readiness','schema','contract','step','pytest')),
 unit text NOT NULL CHECK(unit IN ('start_unit','http_request_unit')),
 action_id uuid NOT NULL UNIQUE,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(operation_id,action_key)
);
-- 未知事实独立保存，后续resolution只引用它，不能把原unknown改成成功。
CREATE TABLE d2.d4_unknowns (
 operation_id uuid PRIMARY KEY REFERENCES d2.operations(operation_id),
 envelope jsonb NOT NULL,
 digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER d4_projects_immutable BEFORE UPDATE OR DELETE ON d2.d4_projects
 FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
CREATE TRIGGER d4_actions_immutable BEFORE UPDATE OR DELETE ON d2.d4_actions
 FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
CREATE TRIGGER d4_unknowns_immutable BEFORE UPDATE OR DELETE ON d2.d4_unknowns
 FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
-- Execution state lives in its core entities. The admitted D4 manifest/token
-- row is a frozen input and cannot be rewritten while an operation is active.
-- 特定D4 profile的manifest／token整行冻结；当前执行状态继续放在核心entities，不在输入行改写。
CREATE TRIGGER d4_run_inputs_immutable BEFORE UPDATE OR DELETE ON d2.runs
 FOR EACH ROW WHEN (OLD.manifest->>'profile'='d4-linux-private-v1')
 EXECUTE FUNCTION d2.immutable_row();
GRANT SELECT,INSERT ON d2.d4_projects,d2.d4_actions,d2.d4_unknowns TO d2_control;
REVOKE UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON d2.d4_projects,d2.d4_actions,d2.d4_unknowns FROM d2_control;
