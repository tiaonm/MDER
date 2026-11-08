# 镜像身份纯合成正负例，不启动Docker或目标；本轮只加注释，未运行这些断言。
"""Twenty-four pure cases; synthetic archives are NOT real ENV."""
import copy
import gzip
import io
import json
import os
from pathlib import Path
import tarfile
import unittest

from . import image_identity as I
from . import receipts as R


# 合成元数据用固定JSON表示，便于独立生成descriptor而非重用被测校验结果作预期。
def raw(doc): return json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()


# 固定无害层及mtime=0生成OCI／classic变体；不是实际应用镜像或真实ENV。
def fixture(*, classic=False, compressed=True, wrong_diff=False, media=None):
    layer = b'benign synthetic layer bytes, not a deployed application\n'
    stored = gzip.compress(layer, mtime=0) if compressed and not classic else layer
    diff = I.digest(b'wrong uncompressed bytes') if wrong_diff else I.digest(layer)
    config = raw({'architecture':'amd64','os':'linux','rootfs':{'type':'layers','diff_ids':[diff]}})
    config_id = I.digest(config)
    config_name = config_id[7:] + '.json' if classic else 'blobs/sha256/' + config_id[7:]
    layer_name = 'one/layer.tar' if classic else 'blobs/sha256/' + I.digest(stored)[7:]
    entries = {config_name:config, layer_name:stored}
    entries['manifest.json'] = raw([{'Config':config_name,'RepoTags':None,'Layers':[layer_name]}])
    inspection = {'Id':config_id,'Os':'linux','Architecture':'amd64','RootFS':{'Layers':[diff]},'RepoDigests':[]}
    if classic: return entries, inspection, config_id, None
    manifest = raw({'schemaVersion':2,'mediaType':'application/vnd.oci.image.manifest.v1+json',
                    'config':{'mediaType':'application/vnd.oci.image.config.v1+json','digest':config_id,'size':len(config)},
                    'layers':[{'mediaType':media or ('application/vnd.oci.image.layer.v1.tar+gzip' if compressed else 'application/vnd.oci.image.layer.v1.tar'),
                               'digest':I.digest(stored),'size':len(stored)}]})
    manifest_id = I.digest(manifest)
    desc = {'mediaType':'application/vnd.oci.image.manifest.v1+json','digest':manifest_id,'size':len(manifest)}
    entries['blobs/sha256/' + manifest_id[7:]] = manifest
    entries['index.json'] = raw({'schemaVersion':2,'mediaType':'application/vnd.oci.image.index.v1+json','manifests':[desc]})
    entries['oci-layout'] = raw({'imageLayoutVersion':'1.0.0'})
    inspection.update(Id=manifest_id,Descriptor=copy.deepcopy(desc))
    return entries, inspection, config_id, manifest_id


# 24项覆盖不同镜像身份、原blob和运行关联，不能只比较一个image_id字符串。
class ImageIdentityTests(unittest.TestCase):
    # 测试根须由外部明确提供，每用例新目录，不默认写任意宿主位置。
    def setUp(self):
        parent = Path(os.environ['E1_IMAGE_TEST_ROOT']).resolve()
        self.folder = parent/self._testMethodName
        self.folder.mkdir(exist_ok=False)
        self.number = 0

    # 为当前用例写tar并可注入重复项／链接，变异仅作用于临时合成包。
    def archive(self, entries, *, duplicate=None, link=None):
        self.number += 1
        p = self.folder/('case-%02d.tar' % self.number)
        with tarfile.open(p,'w') as tf:
            for name, data in entries.items():
                m = tarfile.TarInfo(name); m.size = len(data)
                tf.addfile(m,io.BytesIO(data))
            if duplicate is not None:
                m = tarfile.TarInfo(duplicate);m.size = len(entries[duplicate]);tf.addfile(m,io.BytesIO(entries[duplicate]))
            if link:
                m = tarfile.TarInfo('unexpected-link');m.type = tarfile.SYMTYPE;m.linkname = link;tf.addfile(m)
        return p

    # OCI目标ID与config必须分列，gzip原层展开长度也核真实值。
    def test_i01_OCI_gzip_target_and_config_distinct(self):
        entries, inspection, cfg, manifest = fixture()
        proof = I.verify_archive(self.archive(entries),inspection,expected_config=cfg,expected_manifest=manifest)
        self.assertNotEqual(proof['image_id'],proof['config_digest'])
        self.assertEqual(proof['config_digest'],cfg)
        self.assertEqual(proof['manifest_digest'],manifest)
        self.assertEqual(proof['layers'][0]['uncompressed_bytes'],57)

    # classic导出的image_id语义为config，不误当OCI descriptor。
    def test_i02_classic_uncompressed(self):
        entries, inspection, cfg, _ = fixture(classic=True)
        proof = I.verify_archive(self.archive(entries),inspection,expected_config=cfg)
        self.assertEqual(proof['image_id_semantics'],'config')

    # OCI未压缩层也可核身份，不强迫所有层为gzip。
    def test_i03_OCI_plain_layer(self):
        e,i,c,m = fixture(compressed=False)
        self.assertEqual(I.verify_archive(self.archive(e),i)['manifest_digest'],m)

    # 固定config不符必须拒绝，不能只看manifest。
    def test_i04_fixed_config_mismatch(self):
        e,i,_,_ = fixture()
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i,expected_config='sha256:'+'0'*64)

    # 固定manifest不符必须拒绝，不能只看config。
    def test_i05_fixed_manifest_mismatch(self):
        e,i,_,_ = fixture()
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i,expected_manifest='sha256:'+'0'*64)

    # 压缩blob改一字节必须识别，不能仅信解压层ID声明。
    def test_i06_compressed_layer_corruption(self):
        e,i,_,_ = fixture(); name=json.loads(e['manifest.json'])[0]['Layers'][0]
        e[name] = e[name][:-1] + bytes([e[name][-1]^1])
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # 压缩哈希自洽也仍须核解压字节diffID。
    def test_i07_uncompressed_diffID_mismatch(self):
        e,i,_,_ = fixture(wrong_diff=True)
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # manifest追加空白改变原字节，不能解析后规范化掩盖SHA变化。
    def test_i08_manifest_blob_corruption(self):
        e,i,_,m = fixture(); name='blobs/sha256/'+m[7:];e[name]=e[name]+b' '
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # 重复tar成员不允许后值覆盖前值。
    def test_i09_duplicate_archive_member(self):
        e,i,_,_ = fixture()
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e,duplicate='manifest.json'),i)

    # 即使不解压，也拒绝父级跳转成员名，防后续消费者歧义。
    def test_i10_path_traversal(self):
        e,i,_,_ = fixture();e['../outside']=b'never extracted'
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # 外层链接不是普通成员，不能以指向存在文件为由接受。
    def test_i11_outer_link(self):
        e,i,_,_ = fixture()
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e,link='manifest.json'),i)

    # 平台固定amd64，不因配置可读就接受arm64。
    def test_i12_wrong_platform(self):
        e,i,_,_ = fixture();i['Architecture']='arm64'
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # config原件缺失不能据descriptor字段补齐。
    def test_i13_missing_config(self):
        e,i,_,_ = fixture();del e[json.loads(e['manifest.json'])[0]['Config']]
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # inspect层链必须与实际config一致，不只核层个数。
    def test_i14_inspected_layer_chain_mismatch(self):
        e,i,_,_ = fixture();i['RootFS']['Layers']=['sha256:'+'0'*64]
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # 多目标索引不擅自选一个通过。
    def test_i15_multiple_exported_targets(self):
        e,i,_,_ = fixture(); index=json.loads(e['index.json']);index['manifests']*=2;e['index.json']=raw(index)
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # 未知mediaType不猜压缩方式。
    def test_i16_unknown_layer_compression(self):
        e,i,_,_ = fixture(media='application/unknown-layer')
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # 运行容器Image字段可为config，Config.Image及manifest仍需分别绑定目标选择。
    def test_i17_runtime_configID_positive(self):
        cfg='sha256:'+'1'*64;target='sha256:'+'2'*64
        expected={'cid':'a'*64,'image_id':target,'runtime_config_digest':cfg,'manifest_digest':target,'labels':{'run':'unit'}}
        actual={'Id':expected['cid'],'Image':cfg,'Config':{'Image':target,'Labels':{'run':'unit'}},'ImageManifestDescriptor':{'digest':target}}
        self.assertIs(R.owned_container(expected,actual),actual)

    # 分别改运行config、选择目标或manifest，三种错配都需拒绝。
    def test_i18_runtime_wrong_association_rejected(self):
        cfg='sha256:'+'1'*64;target='sha256:'+'2'*64
        expected={'cid':'a'*64,'image_id':target,'runtime_config_digest':cfg,'manifest_digest':target,'labels':{'run':'unit'}}
        actual={'Id':expected['cid'],'Image':cfg,'Config':{'Image':target,'Labels':{'run':'unit'}},'ImageManifestDescriptor':{'digest':target}}
        for key in ('runtime','selection','manifest'):
            bad=copy.deepcopy(actual)
            if key=='runtime':bad['Image']='sha256:'+'3'*64
            elif key=='selection':bad['Config']['Image']='sha256:'+'3'*64
            else:bad['ImageManifestDescriptor']['digest']='sha256:'+'3'*64
            with self.subTest(key=key),self.assertRaises(R.ContractError): R.owned_container(expected,bad)

    # descriptor大小也是身份条件，不因digest相同而略过。
    def test_i19_inspected_descriptor_size_mismatch(self):
        e,i,_,_ = fixture();i['Descriptor']['size']+=1
        with self.assertRaises(R.ContractError): I.verify_archive(self.archive(e),i)

    # classic无OCI目标原件时需固定RepoDigest声明；这不额外证明registry来源。
    def test_i20_classic_pinned_repo_digest_required(self):
        e,i,c,_ = fixture(classic=True);p=self.archive(e);m='sha256:'+'2'*64
        with self.assertRaises(R.ContractError): I.verify_archive(p,i,expected_config=c,expected_manifest=m)
        i['RepoDigests']=['python@'+m]
        self.assertEqual(I.verify_archive(p,i,expected_config=c,expected_manifest=m)['config_digest'],c)

    # 先生成并核合成包，再为BuildKit输出形状断言准备数据，不真实调用构建器。
    def build_case(self):
        e,i,c,m = fixture()
        proof=I.verify_archive(self.archive(e),i)
        metadata={'containerimage.digest':m,'containerimage.descriptor':copy.deepcopy(i['Descriptor'])}
        return i,proof,metadata,m

    # 缺config字段但真实descriptor闭合可接受，不补造字段。
    def test_i21_real_metadata_shape_without_config_field(self):
        i,p,m,iid=self.build_case()
        self.assertEqual(I.verify_build(m,iid,p,i),{'config_field_present':False,'descriptor_present':True,'verified':True})

    # 字段一旦实际存在，错config就不能被另一个正确descriptor抵消。
    def test_i22_present_wrong_build_config_rejected(self):
        i,p,m,iid=self.build_case();m['containerimage.config.digest']='sha256:'+'0'*64
        with self.assertRaises(R.ContractError):I.verify_build(m,iid,p,i)

    # 两种身份依据都缺时拒绝，不能拿空metadata通过。
    def test_i23_absent_both_build_proofs_rejected(self):
        i,p,m,iid=self.build_case();del m['containerimage.descriptor']
        with self.assertRaises(R.ContractError):I.verify_build(m,iid,p,i)

    # 构建descriptor大小及IID独立错配都需守门。
    def test_i24_build_descriptor_or_iid_mismatch_rejected(self):
        i,p,m,iid=self.build_case()
        bad=copy.deepcopy(m);bad['containerimage.descriptor']['size']+=1
        with self.assertRaises(R.ContractError):I.verify_build(bad,iid,p,i)
        with self.assertRaises(R.ContractError):I.verify_build(m,'sha256:'+'0'*64,p,i)
