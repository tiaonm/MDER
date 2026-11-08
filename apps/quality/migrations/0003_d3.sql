-- 进展与取消分别追加，共用服务事实序列裁决持久先后；不把该序列当目标物理事件时间。
-- Append-only facts for the approved controlled D3 execution profile.
-- The shared sequence orders persisted control-service facts, not target clocks
-- or the provider's physical event time. A resolver still verifies each source.
CREATE SEQUENCE d2.d3_fact_order AS bigint MINVALUE 1 NO CYCLE;

-- 每operation每类进展最多一条；签名信封与摘要同存，真假及归属还须owner解析。
CREATE TABLE d2.d3_progress (
 operation_id uuid NOT NULL REFERENCES d2.operations(operation_id),
 kind text NOT NULL CHECK(kind IN ('running','stop_accepted','ended')),
 seq bigint NOT NULL DEFAULT nextval('d2.d3_fact_order') UNIQUE CHECK(seq>0),
 envelope jsonb NOT NULL,
 digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(operation_id,kind)
);

-- 取消锁存绑定operation／run及原CAS版本；completion_first记录既有收尾在先的事实，不覆盖进展。
CREATE TABLE d2.d3_cancellations (
 operation_id uuid PRIMARY KEY REFERENCES d2.operations(operation_id),
 run_id uuid NOT NULL UNIQUE REFERENCES d2.runs(run_id),
 cancel_id uuid NOT NULL UNIQUE,
 seq bigint NOT NULL DEFAULT nextval('d2.d3_fact_order') UNIQUE CHECK(seq>0),
 reason text NOT NULL CHECK(reason IN ('user_cancel','deadline_exceeded')),
 actor_fingerprint text NOT NULL CHECK(length(actor_fingerprint)>0),
 expected_version bigint NOT NULL CHECK(expected_version>0),
 completion_first boolean NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TRIGGER d3_progress_immutable BEFORE UPDATE OR DELETE ON d2.d3_progress
 FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
CREATE TRIGGER d3_cancellations_immutable BEFORE UPDATE OR DELETE ON d2.d3_cancellations
 FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();

-- 应用只读／追加事实和使用序列，不拥有覆盖、删除、建外键或改触发器能力。
GRANT SELECT,INSERT ON d2.d3_progress,d2.d3_cancellations TO d2_control;
REVOKE UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON d2.d3_progress,d2.d3_cancellations FROM d2_control;
GRANT USAGE ON SEQUENCE d2.d3_fact_order TO d2_control;
