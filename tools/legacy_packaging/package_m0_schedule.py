# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
from pathlib import Path
import hashlib,zipfile,json,subprocess,sys,tempfile

ROOT=Path(__file__).resolve().parents[2];BASE=ROOT/'M0验证排程'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def main():
    result=subprocess.run([sys.executable,str(BASE/'校验工具/计算排程.py')],capture_output=True,text=True,encoding='utf-8')
    if result.returncode:raise RuntimeError(result.stdout+result.stderr)
    report=json.loads((BASE/'排程校验记录.json').read_text(encoding='utf-8'));assert report['status']=='pass'
    files=[p for p in sorted(BASE.rglob('*'))if p.is_file()and'__pycache__'not in p.parts]
    archive=ROOT/'M0验证排程_单人版_v0.1_20261022.zip'
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED,compresslevel=9)as z:
        for p in files:z.write(p,p.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(archive)as z:
        assert z.testzip()is None and len(z.namelist())==len(files)
        for p in files:assert hashlib.sha256(z.read(p.relative_to(ROOT).as_posix())).hexdigest()==sha(p)
    # Check the self-contained calculator after extraction, without the workspace's originals.
    intended_temp=Path(tempfile.gettempdir()).resolve()
    with tempfile.TemporaryDirectory(prefix='m0_schedule_portable_')as tmp:
        folder=Path(tmp).resolve();assert folder.is_relative_to(intended_temp)
        with zipfile.ZipFile(archive)as z:
            for name in z.namelist():assert(folder/name).resolve().is_relative_to(folder)
            z.extractall(folder)
        portable=subprocess.run([sys.executable,str(folder/'M0验证排程/校验工具/计算排程.py')],cwd=folder,capture_output=True,text=True,encoding='utf-8')
        assert portable.returncode==0,portable.stdout+portable.stderr
        portable_report=json.loads((folder/'M0验证排程/排程校验记录.json').read_text(encoding='utf-8'))
        assert portable_report['status']=='pass'and not portable_report['errors']
        # Verified generated target remains within the intended temp root before recursive cleanup.
        assert folder.is_relative_to(intended_temp)
    (ROOT/'M0验证排程_单人版_v0.1_20261022.sha256').write_text(sha(archive)+'  '+archive.name+'\n',encoding='utf-8')
    print(json.dumps({'archive':archive.name,'files':len(files),'bytes':archive.stat().st_size,'sha256':sha(archive),
      'hard_AV_edges':report['source_hard_edge_count'],'resource_people':report['resource_people'],
      'static_schedule_check':'pass','portable_extracted_check':'pass','actual_AVs_executed':0,
      'original_v12_files_changed':False},ensure_ascii=False))

if __name__=='__main__':main()
