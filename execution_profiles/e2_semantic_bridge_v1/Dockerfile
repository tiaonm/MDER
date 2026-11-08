FROM python@sha256:623674a14ef93d052bb9b0de4dbf5f28eb578a35263838941cc8aa43213c1487
COPY materials.lock.json /opt/materials.lock.json
COPY wheels/ /opt/wheels/
RUN python -I -B -c "import json,pathlib,hashlib,subprocess,sys; d=json.loads(pathlib.Path('/opt/materials.lock.json').read_bytes()); rows=d['wheels']; paths=[pathlib.Path('/opt/wheels')/x['file'] for x in rows]; assert len(rows)==2; assert all(p.is_file() and p.stat().st_size==x['publisher_bytes'] and hashlib.sha256(p.read_bytes()).hexdigest()==x['publisher_sha256'] for p,x in zip(paths,rows)); subprocess.check_call([sys.executable,'-I','-m','pip','--isolated','install','--no-index','--no-deps','--only-binary=:all:','--no-cache-dir','--no-compile','--target=/opt/vendor']+[str(p) for p in paths])"
COPY project/ /opt/project/
ENV PYTHONDONTWRITEBYTECODE=1
ENV TMPDIR=/scratch
WORKDIR /opt/project
USER 10001:10001
ENTRYPOINT ["python","-I","-S","-B","-X","utf8","/opt/project/verification/e2b_acceptance_v1/run_once.py"]
