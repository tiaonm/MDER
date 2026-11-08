"""显式工程候选读取：不改全局安装、不执行引擎、不把字节登记当效果准入。"""
from pathlib import Path
import hashlib
import json
import re
from dataclasses import dataclass

from ..local_projects import ordinary
from .native_tool import IMAGE

REVISION = 'e0007-i2'
PACK = 'e-development-mechanisms/0.1.0-rc1'
ADAPTER = 'native-i2-adapter/0.1.0-rc1'
STAGE = '0.2.0-rc1'
WORKER = 'tools/native_i2_v1/worker.py'
PARENT = '7f78333a20335ce8e57256d11ab5ac055cb0eae1fbe4ff372363bd46fc22efd9'
I2_MANIFEST = '91627191045812d312985a3c6d8ca13a13198f2dc40e2947e5471c0f8bf2c8bb'
I2_ARCHIVE = '945eda2a5caaa4c9e255ef60107a7855fc07f83562adb810500cab7c6145c1c6'
I3_PACK = 'e-development-mechanisms/0.2.0-rc1'
I3_WORKER = 'tools/native_i3_v1/worker.py'
I3_PARENT = '4f6e4125c59d3188e5da1cd1c4e17b4904f38ae9fcbaf028221203ba7a59c010'
I3_MANIFEST = '1e760cecd9494bb71dec62e42782081e2298725540bef7ffb5d9c248efff0a77'
I3_ARCHIVE = '43984aea0e3547480e8f03ff860e1350b9c9e32844d1b4157f4119c291306adf'


@dataclass(frozen=True)
class CandidateProfile:
    """M批准的封闭入口组合；HTTP/config不能指定任意worker或借新包继承旧准入。"""
    revision: str
    pack: str
    adapter: str
    worker: str
    parent: str
    increment_manifest: str
    increment_archive: str
    label: str


PROFILES = (
    CandidateProfile(REVISION, PACK, ADAPTER, WORKER, PARENT, I2_MANIFEST, I2_ARCHIVE,
                     'I2 三机制开发包（工程候选）'),
    CandidateProfile('e0008-i3', I3_PACK, 'native-i3-adapter/0.1.0-rc1', I3_WORKER,
                     I3_PARENT, I3_MANIFEST, I3_ARCHIVE, 'I3 路径与框架绑定（工程候选）'),
    CandidateProfile('e0008-i3-compat', PACK, ADAPTER, WORKER,
                     I3_PARENT, I3_MANIFEST, I3_ARCHIVE, 'I3 代码／旧I2包兼容（工程候选）'),
    # 精确单文件修订另登记；旧I3与旧任务仍沿原组合可读，不被新SHA覆盖。
    CandidateProfile('e0010-i3', I3_PACK, 'native-i3-adapter/0.1.0-rc1', I3_WORKER,
                     '21e8757192d6445714a99c8246b40f9e55908355316419d6901507bd669e945b',
                     '91a3e06ca3f548db58dbec92dc2d3284c632129ab80d13d65a628a6159ee67cb',
                     '331c693689bdd89ef1dddb029441087d815eb48aa687e4bbf48e68f97c8a49d6',
                     'I3 形状缺口修订（工程候选）'),
    CandidateProfile('e0010-i3-compat', PACK, ADAPTER, WORKER,
                     'e966d3f86ea6d901a1cb77e6d68cc5bd1c32984ec5b4e43dc77df1213baeed5b',
                     '91a3e06ca3f548db58dbec92dc2d3284c632129ab80d13d65a628a6159ee67cb',
                     '331c693689bdd89ef1dddb029441087d815eb48aa687e4bbf48e68f97c8a49d6',
                     'I3 修订／旧I2包兼容（工程候选）'),
    CandidateProfile('e0011-i3', I3_PACK, 'native-i3-adapter/0.1.0-rc1', I3_WORKER,
                     '5bf3f35269f9e1f1a875e934e498f1a58d7a5c2666e8b045ae15cd9d3d7323e9',
                     '039c9d3e4bcc92f4053a159b1cc650d3bb29ed1a5326810ceac013c7f4b075cf',
                     'e0eae3bc8d01df8efe09f52d952c0e250b733c178e600663bac8bf5705ab3098',
                     'I3 项目入口修订（工程候选）'),
    CandidateProfile('e0011-i3-compat', PACK, ADAPTER, WORKER,
                     '3d5aff8582f167cd302edb7ce4f6dca92ca61fbde665b8174ef68512d9657411',
                     '039c9d3e4bcc92f4053a159b1cc650d3bb29ed1a5326810ceac013c7f4b075cf',
                     'e0eae3bc8d01df8efe09f52d952c0e250b733c178e600663bac8bf5705ab3098',
                     'I3 项目入口／旧I2包兼容（工程候选）'),
    # 路径传播修订显式绑定E0012原件和rc4父组合；旧任务不迁移、不继承新成绩。
    CandidateProfile('e0012-i3', I3_PACK, 'native-i3-adapter/0.1.0-rc1', I3_WORKER,
                     '3dc4f2b8685abdc0d823613812eb22b68537d7eabdce5553dd7bcb3611c1d689',
                     '3342f089845760f31baa53c486c8b0ea2e34d28caa1ee3638676c726cba00534',
                     '90b5324e099675240f8a849fb14ef72ca1b39adfdaf8117d61f325910910e662',
                     'I3 路径传播修订（工程候选）'),
    CandidateProfile('e0012-i3-compat', PACK, ADAPTER, WORKER,
                     '86833a18cd68764b133c8c00380d20781908aea38474e76045bb829ef9b6c703',
                     '3342f089845760f31baa53c486c8b0ea2e34d28caa1ee3638676c726cba00534',
                     '90b5324e099675240f8a849fb14ef72ca1b39adfdaf8117d61f325910910e662',
                     'I3 路径传播／旧I2包兼容（工程候选）'),
    # 完整绑定—适用计划—候选发布另包修订；不改旧行、不借旧成绩授生产准入。
    CandidateProfile('e0013-i3', 'e-development-mechanisms/0.2.1-rc1',
                     'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v2/worker.py',
                     '35aa80cce2cfcd6342af6cd51ae50a3772cf676ef4a017d28353b938c57fcabe',
                     '6905742753bcf1d6539c2eee8ab6cff18517b2703bc2d939178a451542feaa3e',
                     '6ab4d73faf5f145d95279210d9a6c6ff92e7ea988eae0d90161221599727a36a',
                     'I3 绑定规划与候选链路修订（工程候选）'),
    # 仅绑定E0014实际封存增量；旧父包与成绩不迁移，制品可读也不等于效果已验。
    CandidateProfile('e0014-i3', 'e-development-mechanisms/0.2.2-rc1',
                     'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v3/worker.py',
                     '973e67478e66ca0c87d5416a0893264c157e46604608b973dc9cf557619ea69a',
                     '488f63a1f92c524234072f3722953d99064f4d04dfcfc6a79d495c86c90a5aeb',
                     '4f34bf6896cc9cf4b043628d81386bdee7eab723fadbb2e3633455bbd49622cd',
                     'I3 查询与命令链路修订（工程候选）'),
    # E0015准确封存身份；三组合共享新算法，但各自只加载明示的规则/模型包，旧成绩不迁移。
    CandidateProfile('e0015-i3', 'e-development-mechanisms/0.2.3-rc1',
                     'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v4/worker.py',
                     '6b5b73969264f3e9baa2a65d590385100af8a2144b457d7f9212e3214e5b50e2',
                     '89b387804d8d5ce7b2c7e0e7bc63773d37444ffb4c8738fdc92836d34dd6699f',
                     'f4d70e5422293fd2c3ba2498dd7c9247c3341f85777422a4841c20515960e538',
                     'I3 真实求值与可能风险修订（工程候选）'),
    CandidateProfile('e0015-i3-compat14', 'e-development-mechanisms/0.2.2-rc1',
                     'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v4/worker.py',
                     '6b5b73969264f3e9baa2a65d590385100af8a2144b457d7f9212e3214e5b50e2',
                     '89b387804d8d5ce7b2c7e0e7bc63773d37444ffb4c8738fdc92836d34dd6699f',
                     'f4d70e5422293fd2c3ba2498dd7c9247c3341f85777422a4841c20515960e538',
                     'E0015代码／E0014旧包兼容（工程候选）'),
    CandidateProfile('e0015-i3-compat13', 'e-development-mechanisms/0.2.1-rc1',
                     'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v4/worker.py',
                     '6b5b73969264f3e9baa2a65d590385100af8a2144b457d7f9212e3214e5b50e2',
                     '89b387804d8d5ce7b2c7e0e7bc63773d37444ffb4c8738fdc92836d34dd6699f',
                     'f4d70e5422293fd2c3ba2498dd7c9247c3341f85777422a4841c20515960e538',
                     'E0015代码／E0013旧包兼容（工程候选）'),
    # E0016实际封存增量显式另版；旧组合和旧成绩不迁移，不授予生产准入。
    CandidateProfile('e0016-i3-compat13', 'e-development-mechanisms/0.2.1-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '467279f5711c0b42f4348416b64164580f13eafe6aa39d840bc46bf4dc2fab61',
                     '366b5ddbea50989e8468bf4ca9f265c2bf44638536c5a643a4f0463ec6b96a6e',
                     'f7bceee6bb103ba43653ac1418dc07af762bf76a4d000b43edf63b4bb191ddf6',
                     'D145真实入口与跨文件／compat13（工程候选）'),
    CandidateProfile('e0016-i3-compat14', 'e-development-mechanisms/0.2.2-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '467279f5711c0b42f4348416b64164580f13eafe6aa39d840bc46bf4dc2fab61',
                     '366b5ddbea50989e8468bf4ca9f265c2bf44638536c5a643a4f0463ec6b96a6e',
                     'f7bceee6bb103ba43653ac1418dc07af762bf76a4d000b43edf63b4bb191ddf6',
                     'D145真实入口与跨文件／compat14（工程候选）'),
    CandidateProfile('e0016-i3-compat15', 'e-development-mechanisms/0.2.3-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '467279f5711c0b42f4348416b64164580f13eafe6aa39d840bc46bf4dc2fab61',
                     '366b5ddbea50989e8468bf4ca9f265c2bf44638536c5a643a4f0463ec6b96a6e',
                     'f7bceee6bb103ba43653ac1418dc07af762bf76a4d000b43edf63b4bb191ddf6',
                     'D145真实入口与跨文件／compat15（工程候选）'),
    CandidateProfile('e0016-i3', 'e-development-mechanisms/0.2.4-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '467279f5711c0b42f4348416b64164580f13eafe6aa39d840bc46bf4dc2fab61',
                     '366b5ddbea50989e8468bf4ca9f265c2bf44638536c5a643a4f0463ec6b96a6e',
                     'f7bceee6bb103ba43653ac1418dc07af762bf76a4d000b43edf63b4bb191ddf6',
                     'D145真实入口与跨文件／primary（工程候选）'),

    # E0017只改准确算法组成；同规则字节也保独立revision，不继承E0016效果成绩。
    CandidateProfile('e0017-i3', 'e-development-mechanisms/0.2.4-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c',
                     '4fc584265dfcb8428ab82796eca66923907ba1a8b192b1fade469bb81c8f315f',
                     'd4942502babc5ef555e5d04906ee25be4ba040ab43aeff18a8f9709cacfc5103',
                     'D146 Python真实链路／primary（工程候选）'),
    CandidateProfile('e0017-i3-compat15', 'e-development-mechanisms/0.2.3-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c',
                     '4fc584265dfcb8428ab82796eca66923907ba1a8b192b1fade469bb81c8f315f',
                     'd4942502babc5ef555e5d04906ee25be4ba040ab43aeff18a8f9709cacfc5103',
                     'D146 Python真实链路／compat15（工程候选）'),
    CandidateProfile('e0017-i3-compat14', 'e-development-mechanisms/0.2.2-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c',
                     '4fc584265dfcb8428ab82796eca66923907ba1a8b192b1fade469bb81c8f315f',
                     'd4942502babc5ef555e5d04906ee25be4ba040ab43aeff18a8f9709cacfc5103',
                     'D146 Python真实链路／compat14（工程候选）'),
    CandidateProfile('e0017-i3-compat13', 'e-development-mechanisms/0.2.1-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c',
                     '4fc584265dfcb8428ab82796eca66923907ba1a8b192b1fade469bb81c8f315f',
                     'd4942502babc5ef555e5d04906ee25be4ba040ab43aeff18a8f9709cacfc5103',
                     'D146 Python真实链路／compat13（工程候选）'),

    # 只接受E18实际单文件封存身份；旧profile与同字节规则均不继承新版效果或准入。
    CandidateProfile('e0018-i3', 'e-development-mechanisms/0.2.4-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '92966d1a13f51184916a5f084b22aaaffc42be1223f19c165c7c03c68f1f2576',
                     '0cc9cbd1cdcb83be32cebd69adfd09e576941b762aa1e7bc1c04bb9af88e1e28',
                     'b0ff04b8e9987eb35589f16e377fc2c6bdafb2c61a9dfccc91d84fb489a864c4',
                     'D146 r2 Python集合身份／primary（工程候选）'),
    CandidateProfile('e0018-i3-compat15', 'e-development-mechanisms/0.2.3-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '92966d1a13f51184916a5f084b22aaaffc42be1223f19c165c7c03c68f1f2576',
                     '0cc9cbd1cdcb83be32cebd69adfd09e576941b762aa1e7bc1c04bb9af88e1e28',
                     'b0ff04b8e9987eb35589f16e377fc2c6bdafb2c61a9dfccc91d84fb489a864c4',
                     'D146 r2 Python集合身份／compat15（工程候选）'),
    CandidateProfile('e0018-i3-compat14', 'e-development-mechanisms/0.2.2-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '92966d1a13f51184916a5f084b22aaaffc42be1223f19c165c7c03c68f1f2576',
                     '0cc9cbd1cdcb83be32cebd69adfd09e576941b762aa1e7bc1c04bb9af88e1e28',
                     'b0ff04b8e9987eb35589f16e377fc2c6bdafb2c61a9dfccc91d84fb489a864c4',
                     'D146 r2 Python集合身份／compat14（工程候选）'),
    CandidateProfile('e0018-i3-compat13', 'e-development-mechanisms/0.2.1-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '92966d1a13f51184916a5f084b22aaaffc42be1223f19c165c7c03c68f1f2576',
                     '0cc9cbd1cdcb83be32cebd69adfd09e576941b762aa1e7bc1c04bb9af88e1e28',
                     'b0ff04b8e9987eb35589f16e377fc2c6bdafb2c61a9dfccc91d84fb489a864c4',
                     'D146 r2 Python集合身份／compat13（工程候选）'),

    # E19只接实际封存四件及准确E18父；四角色各自登记，不继承旧包效果或正式准入。
    CandidateProfile('e0019-i3', 'e-development-mechanisms/0.2.4-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '8ef32ddc1e12fb245db876efbbc4ad6dc447f751036bab4b8fd629aca1ce545b',
                     'ff09b9984738e2f7aa28e75963fb41ccba54683a45493f0750d4f380abb79783',
                     '9dbe164ec0aa97891d6999fa12115fac9f20c9930635901e1c68f2ed84a32eab',
                     'D146 r3 参数返回与索引／primary（工程候选）'),
    CandidateProfile('e0019-i3-compat15', 'e-development-mechanisms/0.2.3-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '8ef32ddc1e12fb245db876efbbc4ad6dc447f751036bab4b8fd629aca1ce545b',
                     'ff09b9984738e2f7aa28e75963fb41ccba54683a45493f0750d4f380abb79783',
                     '9dbe164ec0aa97891d6999fa12115fac9f20c9930635901e1c68f2ed84a32eab',
                     'D146 r3 参数返回与索引／compat15（工程候选）'),
    CandidateProfile('e0019-i3-compat14', 'e-development-mechanisms/0.2.2-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '8ef32ddc1e12fb245db876efbbc4ad6dc447f751036bab4b8fd629aca1ce545b',
                     'ff09b9984738e2f7aa28e75963fb41ccba54683a45493f0750d4f380abb79783',
                     '9dbe164ec0aa97891d6999fa12115fac9f20c9930635901e1c68f2ed84a32eab',
                     'D146 r3 参数返回与索引／compat14（工程候选）'),
    CandidateProfile('e0019-i3-compat13', 'e-development-mechanisms/0.2.1-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py',
                     '8ef32ddc1e12fb245db876efbbc4ad6dc447f751036bab4b8fd629aca1ce545b',
                     'ff09b9984738e2f7aa28e75963fb41ccba54683a45493f0750d4f380abb79783',
                     '9dbe164ec0aa97891d6999fa12115fac9f20c9930635901e1c68f2ed84a32eab',
                     'D146 r3 参数返回与索引／compat13（工程候选）'),
    # E20仅按最终八件作者与准确父封存登记；同规则字节不继承旧包效果，默认与生产准入不迁移。
    CandidateProfile('e0020-i3', 'e-development-mechanisms/0.2.4-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py', '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151', '4ac6b07f5f0add5f31afb86210f5e379368bfe87ae0491c691b62881a9c917db', 'c058695d182b569be81b82c38bfe941cc306b07a5dee7fb1e845750b10e3f36d', 'E20参数与实例身份／primary（工程候选）'),
    CandidateProfile('e0020-i3-compat15', 'e-development-mechanisms/0.2.3-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py', '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151', '4ac6b07f5f0add5f31afb86210f5e379368bfe87ae0491c691b62881a9c917db', 'c058695d182b569be81b82c38bfe941cc306b07a5dee7fb1e845750b10e3f36d', 'E20参数与实例身份／compat15（工程候选）'),
    CandidateProfile('e0020-i3-compat14', 'e-development-mechanisms/0.2.2-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py', '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151', '4ac6b07f5f0add5f31afb86210f5e379368bfe87ae0491c691b62881a9c917db', 'c058695d182b569be81b82c38bfe941cc306b07a5dee7fb1e845750b10e3f36d', 'E20参数与实例身份／compat14（工程候选）'),
    CandidateProfile('e0020-i3-compat13', 'e-development-mechanisms/0.2.1-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py', '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151', '4ac6b07f5f0add5f31afb86210f5e379368bfe87ae0491c691b62881a9c917db', 'c058695d182b569be81b82c38bfe941cc306b07a5dee7fb1e845750b10e3f36d', 'E20参数与实例身份／compat13（工程候选）'),
    # E21只采用已封存的库值与继承元数据五件增量；旧请求/默认/生产准入和未知缺口不迁移。
    CandidateProfile('e0021-i3', 'e-development-mechanisms/0.2.4-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py', '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61', '50b391a38277cc4709ace499e7bbb4bef135f75c5592f860071f28fbc6a8f738', '1ed200c3094befd7b48cb51ab513bb92038c59274be14674f6885fad1e05c09a', 'E21元数据与库值／primary（工程候选）'),
    CandidateProfile('e0021-i3-compat15', 'e-development-mechanisms/0.2.3-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py', '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61', '50b391a38277cc4709ace499e7bbb4bef135f75c5592f860071f28fbc6a8f738', '1ed200c3094befd7b48cb51ab513bb92038c59274be14674f6885fad1e05c09a', 'E21元数据与库值／compat15（工程候选）'),
    CandidateProfile('e0021-i3-compat14', 'e-development-mechanisms/0.2.2-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py', '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61', '50b391a38277cc4709ace499e7bbb4bef135f75c5592f860071f28fbc6a8f738', '1ed200c3094befd7b48cb51ab513bb92038c59274be14674f6885fad1e05c09a', 'E21元数据与库值／compat14（工程候选）'),
    CandidateProfile('e0021-i3-compat13', 'e-development-mechanisms/0.2.1-rc1', 'native-i3-adapter/0.1.0-rc1', 'tools/native_i3_v5/worker.py', '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61', '50b391a38277cc4709ace499e7bbb4bef135f75c5592f860071f28fbc6a8f738', '1ed200c3094befd7b48cb51ab513bb92038c59274be14674f6885fad1e05c09a', 'E21元数据与库值／compat13（工程候选）'),
)


def profile(revision):
    """仅返回准确登记版本；latest、空值、客户自报路径均不能产生候选。"""
    _require(type(revision) is str, 'REVISION_UNKNOWN')
    found = next((item for item in PROFILES if item.revision == revision), None)
    _require(found is not None, 'REVISION_UNKNOWN')
    return found
ROW_FIELDS = {'revision', 'composition_path', 'composition_sha256', 'rule_pack',
              'rule_pack_sha256', 'model_pack_sha256', 'image_id', 'docker_sha256',
              'engineering_workspaces', 'worker_path', 'admission'}
MANIFEST_FIELDS = {'schema', 'version', 'source_execution', 'rule_pack', 'files',
                   'parent_composition_sha256', 'base_binding_sha256',
                   'base_only_b2_source_manifest', 'e_increment_manifest_sha256',
                   'e_increment_archive_sha256'}


def _require(value, code):
    if not value:
        raise ValueError('NATIVE_CANDIDATE_' + code)


def _sha(value):
    _require(type(value) is str and re.fullmatch('[0-9a-f]{64}', value), 'SHA')
    return value


def _relative(value):
    _require(type(value) is str and 0 < len(value) <= 512 and not value.startswith('/')
             and ':' not in value and '\\' not in value
             and all(p not in ('', '.', '..') for p in value.split('/')), 'PATH')
    return value


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf8')


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _json(raw):
    # 重复键和NaN不能借JSON后值覆盖伪造显式登记身份。
    def pairs(values):
        result = {}
        for key, value in values:
            _require(key not in result, 'DUPLICATE_JSON_KEY')
            result[key] = value
        return result
    def nonfinite(_):
        raise ValueError('NATIVE_CANDIDATE_NONFINITE_JSON')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def _read(path, maximum):
    path = ordinary(path)
    # 缺文件保留真实OS错误；不能把缺配置和超限混成一个条件。
    size = path.stat().st_size
    _require(path.is_file() and size <= maximum, 'FILE_LIMIT')
    with path.open('rb') as stream:
        raw = stream.read(maximum + 1)
    _require(len(raw) <= maximum, 'FILE_LIMIT')
    return raw


def load(root, revision):
    """只读server config返回与installation同形四元组；workspace准入仍由任务入口核。"""
    root = ordinary(Path(root)).resolve()
    selected = profile(revision)
    config = _json(_read(root / 'config/security-native-candidates.json', 65536))
    _require(type(config) is dict and set(config) == {'schema', 'candidates'}
             and config['schema'] == 'security-native-candidates/1', 'CONFIG_SCHEMA')
    candidates = config['candidates']
    # 只允许静态批准profile的非空子集，旧I2登记无需为新候选被迫重写。
    _require(type(candidates) is dict and candidates and set(candidates) <= {p.revision for p in PROFILES}
             and revision in candidates, 'CONFIG_REVISIONS')
    return validate_candidate_descriptor(root, candidates[revision], selected)


def validate_candidate_descriptor(root, row, selected):
    """登记前与读取时共用完整身份核验；未验的新行不能先写配置再等load拒绝。"""
    root = ordinary(Path(root)).resolve()
    _require(profile(selected.revision) == selected, 'PROFILE_NOT_APPROVED')
    revision = selected.revision
    _require(type(row) is dict and set(row) == ROW_FIELDS, 'CONFIG_FIELDS')
    _require(row['revision'] == revision and row['rule_pack'] == selected.pack
             and row['worker_path'] == selected.worker and row['image_id'] == IMAGE
             and row['admission'] == 'engineering_only', 'CONFIG_IDENTITY')
    for key in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256', 'docker_sha256'):
        _sha(row[key])
    workspaces = row['engineering_workspaces']
    _require(type(workspaces) is list and 1 <= len(workspaces) <= 16, 'WORKSPACE_LIST')
    for workspace in workspaces:
        _sha(workspace)
    _require(len(workspaces) == len(set(workspaces)), 'WORKSPACE_LIST')
    relative = _relative(row['composition_path'])
    prefix = 'runtime/security/native-engine/v1/compositions/'
    _require(relative.startswith(prefix) and '/' not in relative[len(prefix):]
             and relative[len(prefix):], 'COMPOSITION_LOCATION')
    directory = ordinary(root / relative)
    _require(directory.resolve().is_relative_to(root), 'COMPOSITION_LOCATION')
    raw = _read(directory / 'composition-manifest.json', 2 * 1024 * 1024)
    _require(_digest(raw) == row['composition_sha256'], 'COMPOSITION_CHANGED')
    manifest = _json(raw)
    _require(type(manifest) is dict and set(manifest) == MANIFEST_FIELDS
             and manifest['schema'] == 'native-source-composition/1'
             and manifest['source_execution'] is False and manifest['rule_pack'] == selected.pack
             and type(manifest['version']) is str and 0 < len(manifest['version']) <= 128,
             'MANIFEST_SCHEMA')
    _require(manifest['parent_composition_sha256'] == selected.parent
             and manifest['e_increment_manifest_sha256'] == selected.increment_manifest
             and manifest['e_increment_archive_sha256'] == selected.increment_archive, 'PARENT_OR_I2_IDENTITY')
    _sha(manifest['base_binding_sha256']); _sha(manifest['base_only_b2_source_manifest'])
    members = manifest['files']
    _require(type(members) is list and 1 <= len(members) <= 4096, 'MEMBER_COUNT')
    names, registered_names, total = set(), set(), 0
    for member in members:
        _require(type(member) is dict and set(member) == {'path', 'bytes', 'sha256'}, 'MEMBER_FIELDS')
        name = _relative(member['path'])
        _require(name.casefold() not in names and name != 'composition-manifest.json', 'MEMBER_DUPLICATE')
        names.add(name.casefold()); registered_names.add(name); _sha(member['sha256'])
        _require(type(member['bytes']) is int and 0 <= member['bytes'] <= 8 * 1024 * 1024, 'MEMBER_BYTES')
        total += member['bytes']; _require(total <= 64 * 1024 * 1024, 'TOTAL_BYTES')
        body = _read(directory / name, member['bytes'])
        _require(len(body) == member['bytes'] and _digest(body) == member['sha256'], 'MEMBER_CHANGED')
    # 未登记的pyc/源码不能被Python从只读挂载中顺手导入；目录链接也必须逐个拒绝。
    actual = set()
    for path in directory.rglob('*'):
        ordinary(path)
        if path.is_file():
            actual.add(path.relative_to(directory).as_posix())
    _require(actual == registered_names | {'composition-manifest.json'}, 'UNLISTED_MEMBER')
    required = {selected.worker.casefold(), 'security_engine/rules/runner.py',
                ('rules/' + selected.pack + '/rules.json').casefold(),
                ('rules/' + selected.pack + '/models.json').casefold()}
    if selected.pack in (I3_PACK, 'e-development-mechanisms/0.2.1-rc1', 'e-development-mechanisms/0.2.2-rc1',
                          'e-development-mechanisms/0.2.3-rc1', 'e-development-mechanisms/0.2.4-rc1'):
        required.add('security_engine/development/catalogue_i3.py')
    _require(required <= names, 'REQUIRED_MEMBER')
    rules = _json(_read(directory / 'rules' / selected.pack / 'rules.json', 1024 * 1024))
    models = _json(_read(directory / 'rules' / selected.pack / 'models.json', 1024 * 1024))
    for document, schema, items, identity in (
        (rules, 'se.rule_pack/1', 'rules', 'rule_pack_sha256'),
        (models, 'se.function_model_pack/1', 'models', 'model_pack_sha256'),
    ):
        _require(type(document) is dict and set(document) == {'schema', 'id', 'version', 'license', items}
                 and document['schema'] == schema and type(document['id']) is str
                 and type(document['version']) is str and document['id'] + '/' + document['version'] == selected.pack
                 and document['license'] == 'CC0-1.0' and type(document[items]) is list
                 and document[items], 'PACK_IDENTITY')
        _require(_digest(_canonical(document)) == row[identity], 'PACK_CHANGED')
    value = dict(row)
    value['schema'] = 'security-native-installation/v1'
    value['adapter_version'] = selected.adapter
    value['rule_stage_version'] = STAGE
    value['production_admission'] = False
    return value, directory, rules, models
