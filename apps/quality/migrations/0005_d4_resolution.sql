-- 受控核清追加独立resolution，引用原unknown和manifest；不补造原始结束时间或替换原回执。
-- One approved management proof, distinct from the original unknown/receipt.
-- The shared sequence orders the NEW Control acceptance, never a forged end.
CREATE TABLE d2.d4_resolutions (
 operation_id uuid PRIMARY KEY REFERENCES d2.d4_unknowns(operation_id),
 run_id uuid NOT NULL UNIQUE REFERENCES d2.runs(run_id),
 unknown_digest text NOT NULL CHECK(unknown_digest ~ '^[0-9a-f]{64}$'),
 manifest_digest text NOT NULL CHECK(manifest_digest ~ '^[0-9a-f]{64}$'),
 actor_fingerprint text NOT NULL CHECK(actor_fingerprint ~ '^[0-9a-f]{64}$'),
 idempotency_key text NOT NULL CHECK(length(idempotency_key) BETWEEN 1 AND 128),
 request_digest text NOT NULL CHECK(request_digest ~ '^[0-9a-f]{64}$'),
 envelope jsonb NOT NULL,
 digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
 proof_reference jsonb NOT NULL,
 seq bigint NOT NULL DEFAULT nextval('d2.d3_fact_order') UNIQUE CHECK(seq>0),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 -- 同操作者幂等键唯一；信封字段比较使用IS TRUE，缺字段得到NULL也必须拒绝。
 UNIQUE(actor_fingerprint,idempotency_key),
 CHECK((envelope->'body'->>'operation_id'=operation_id::text) IS TRUE),
 CHECK((envelope->'body'->>'run_id'=run_id::text) IS TRUE),
 CHECK((envelope->'body'->>'unknown_digest'=unknown_digest) IS TRUE),
 CHECK((envelope->'body'->>'manifest_digest'=manifest_digest) IS TRUE),
 CHECK((envelope->'body'->>'request_digest'=request_digest) IS TRUE)
);
-- 核清证明也不可修改；控制角色只获SELECT／INSERT，后续核清修订不能覆盖本条。
CREATE TRIGGER d4_resolutions_immutable BEFORE UPDATE OR DELETE ON d2.d4_resolutions
 FOR EACH ROW EXECUTE FUNCTION d2.immutable_row();
REVOKE ALL ON d2.d4_resolutions FROM PUBLIC;
REVOKE ALL ON d2.d4_resolutions FROM d2_control;
GRANT SELECT,INSERT ON d2.d4_resolutions TO d2_control;
