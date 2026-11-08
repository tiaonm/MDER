# D63 Desktop启动与单次S2任务卡

日期：2026-11-01（Asia/Shanghai）；M。实际工作根C:/Users/hegua/Documents/ChatGPT/测试/。
目标码：G-EXEC/G-EVIDENCE/G-ADAPT/G-PLAN；本轮只解除冻结E1工程环境前置，不新增目标安全检查能力。

- 用户明确批准：助手打开现有Docker Desktop、运行Linux引擎；沿D60原绑定/计量仅追加一次S2，失败即停不重试。
- 固定制品：D60交接92a124707bb89397fbc604419f1e9f3b0c8bf5fed46539469602b43c210309ef，核心71c7ccc8ae5d6286315b73f46a6adb8ad634b9626c46964dab4f5931d2500e0a，D59 432b459ea21279d937c9d914f4476fb56ace1be3bb2e41124ff831e91c717b70；源码/判据不改。
- 当前Run：d63-s2-20261101-e9592d50e72f；外部审批文件runtime/e1_acceptance_v1/approvals/d63-s2-20261101-e9592d50e72f.json，SHA 003737a6218702d83abc452462ffce167e0b2a5255afad39057bdf7baa9bb99f；原用户消息及输入引用在本轮runtime。
- 本轮环境动作：确认现有Desktop路径/进程，仅必要时以Hidden启动一次，最多180秒被动等待所选Linux命名管道；不手工改settings/默认context/WSL资源或安装组件，不用反复Docker命令探活。启动失败/到期即停，不重启反复尝试。
- 运行：冻结Materialize入口一次：H8一次→G0/资源→固定两wheel/父最多一次→构建归档一次→ABI临时工程容器一次。全部Docker CLI仅由冻结工具调用，最多24条；环境被动观察不调用Docker CLI。
- 资源/计量：固定压缩材料128MiB、wheel实际字节核对、Docker内部传输/重取unknown；S2 1200秒，H8 60秒、方法5秒/空闲15秒、ABI30秒；1GiB/2CPU/PID64、无网络/非root/只读root及scratch/证据门沿D60。
- 停止/收尾：首个实际失败/unknown后后项not_run；只收尾本次准确资源，保留原件/一次marker；不改代码后重试。Docker Desktop作为本次获准环境启动，结束不擅自关闭全局daemon/WSL，不广杀或prune历史资源。
- 排除：公共100/E1 80，平台/目标/模型，A1/A2/容量，专项取消重启、E2作者/公共包实现或D62提案自动生效。
- 保护：989已知原件先留身份，两动态入口先备原字节；不改D60/E1/B1及旧规则/模型/结果/失败；仅新增本轮证据、任务/报告/结果绑定和必要动态状态说明。
- 完成出口：实际环境启动/就绪、逐阶段实测与not_run、Docker次数/退出/清理或unknown；只有实际产生才能报告worker摘要。人日未知，机器时长单列。
