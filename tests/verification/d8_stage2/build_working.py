# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""One-time creation of separate Stage2 working sources; old releases stay read-only."""
from pathlib import Path
import difflib
import json

ROOT=Path(__file__).resolve().parents[3]
OLD=ROOT/'releases/d8-local-0.1.0rc4'
NEW=ROOT/'tools/d8_local_stage2'

def change(text,before,after,count=1):
    assert text.count(before)==count, before[:100]
    return text.replace(before,after)

server=(OLD/'lab_server.py').read_text(encoding='utf-8')
server=change(server,'"state_dir", "public_dir", "runfacts_dir", "variant", "audit_delivery"}', '"state_dir", "public_dir", "runfacts_dir", "audit_delivery"}')
server=change(server,'bootstrap.get("schema") != "d8-server-bootstrap/v1" or bootstrap.get("variant") != "V"','bootstrap.get("schema") != "d8-server-bootstrap/v1"')
server=change(server,'for key, value in (("D8_INSTANCE_NONCE", self.nonce), ("D8_VARIANT", "V"),','for key, value in (("D8_INSTANCE_NONCE", self.nonce),')
start=server.index('        account = bootstrap["account"]')
end=server.index('        self.session_path =',start)
server=server[:start]+'''        account = bootstrap["account"]
        if type(account) is not dict or set(account)!={"seed_b64"}:
            raise ValueError("account_seed_shape")
        seed=base64.b64decode(account["seed_b64"],validate=True)
        if not 1<=len(seed)<=65536:raise ValueError("account_seed_size")
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.public_dir.mkdir(parents=True, exist_ok=True)
        self.runfacts_dir.mkdir(parents=True, exist_ok=True)
        self.journal = JsonJournal(self.runfacts_dir / "journal.jsonl")
        self.audit = JsonJournal(self.public_dir / "audit.jsonl")
        self.account_path = self.state_dir / "account.db"
        with self.account_path.open("xb") as handle:handle.write(seed)
        os.chmod(self.account_path, 0o400)
        self.account_hash = digest(seed)
        self.account = sqlite3.connect(self.account_path.as_uri() + "?mode=ro", uri=True)
        rows=self.account.execute("SELECT user_ref,length(salt),length(verifier) FROM accounts").fetchall()
        if rows!=[(USER_REF,16,32)]:raise ValueError("single_synthetic_account_required")
''' +server[end:]
before='''                # The one stage-one defect: the request is handled and the
                # client cookie is cleared, but no server row is revoked.
                self.sessions.execute("BEGIN")
                self.sessions.execute("SELECT state FROM sessions WHERE verifier=?", (digest(token_bytes(token)),)).fetchone()
                self.sessions.commit()
                state = self._readback(token)
                event.update(state_after=state, readback_state=state, transaction_committed=True,
                             decision="logout_processed", rows_affected=0, revocation_performed=False)'''
after='''                # Revoke the actual server session, commit, and read via a new connection.
                self.sessions.execute("BEGIN")
                cursor = self.sessions.execute("UPDATE sessions SET state='revoked' WHERE verifier=? AND state='active'", (digest(token_bytes(token)),))
                affected = cursor.rowcount
                self.sessions.commit()
                state = self._readback(token)
                event.update(state_after=state, readback_state=state, transaction_committed=True,
                             decision="logout_processed", rows_affected=affected, revocation_performed=True)'''
fixed=change(server,before,after)
for name,text in [('v.py',server),('n.py',fixed),('f.py',fixed)]:
    (NEW/'targets'/name).write_text(text,encoding='utf-8',newline='\n')
(NEW/'repair.diff').write_text(''.join(difflib.unified_diff(server.splitlines(True),fixed.splitlines(True),fromfile='targets/v.py',tofile='targets/f.py')),encoding='utf-8',newline='\n')

worker=(OLD/'local_worker.py').read_text(encoding='utf-8')
worker=change(worker,'        from lab_server import Runtime,LabHTTPServer,Handler','''        import importlib.util
        target_name=bootstrap.pop('target_snapshot')
        if target_name not in {'v','n','f'}:raise ValueError('fixed_target_snapshot_required')
        source=Path(__file__).resolve().parent/'targets'/(target_name+'.py')
        spec=importlib.util.spec_from_file_location('owned_target_snapshot',source)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        Runtime,LabHTTPServer,Handler=module.Runtime,module.LabHTTPServer,module.Handler''')
worker=change(worker,"'public_dir':str(root/'case/original/session')","'public_dir':str(root/'private/session-audit')")
worker=change(worker,"stdout_event('ready',instance_nonce=runtime.nonce,account_seed_sha256=runtime.account_hash)","stdout_event('ready',instance_nonce=runtime.nonce,account_seed_sha256=runtime.account_hash,target_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest())")
(NEW/'local_worker.py').write_text(worker,encoding='utf-8',newline='\n')

runtime=(OLD/'local_runner.py').read_text(encoding='utf-8').split('def execute(root,baseline,journal):')[0]
runtime=runtime.replace('d8-local-windows-v1','d8-local-windows-v2').replace("'stage':'v-only'","'stage':'four-case'")
runtime=runtime.replace("{'event','instance_nonce','account_seed_sha256'}","{'event','instance_nonce','account_seed_sha256','target_source_sha256'}")
(NEW/'local_runtime.py').write_text(runtime,encoding='utf-8',newline='\n')
startup=json.loads((OLD/'startup.yaml').read_bytes());startup.update(profile_id='d8-local-windows-v2',stage='four-case')
(NEW/'startup.yaml').write_text(json.dumps(startup,indent=2)+'\n',encoding='utf-8')
identity=json.loads((OLD/'identity_data.yaml').read_bytes());identity['authority_ref']='approved:d8-local-windows-v2'
(NEW/'identity_data.yaml').write_text(json.dumps(identity,indent=2)+'\n',encoding='utf-8')
evaluator=(OLD/'evaluate.py').read_text(encoding='utf-8').replace("scope.get('profile_id') == 'd8-local-windows-v1'","scope.get('profile_id') == 'd8-local-windows-v2'")
(NEW/'evaluate.py').write_text(evaluator,encoding='utf-8',newline='\n')
contract=(OLD/'artifact_contract.py').read_text(encoding='utf-8').replace('VERSION = "0.1.0rc4"','VERSION = "0.2.0rc1"')
(NEW/'artifact_contract.py').write_text(contract,encoding='utf-8',newline='\n')
print(json.dumps({'created':'stage2 working sources only','old_release_changed':False,'target_source_snapshots':3,'runtime_http_requests':0}))
