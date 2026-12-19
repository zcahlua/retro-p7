# P7 服务器离线复算

**待本次明确授权后执行。** 只对既有 Graph2Edits Bpub 封存记录复算计数与部分点估计。这里的命令是模板。交付代码和合成测试均不能证明服务器复算完成。

## 先核对环境和授权

- 仅限 Linux 计算节点 `lhu-supgpu02`，原项目 `/home/data/lulei/graph2edit-theory1`，原环境 `/home/chenrq/miniforge3/envs/gnn270`。沿用 P3_Audit 启动器中的解释器。只需一个已分配的 CPU 核和 Python 标准库。无需选卡、改环境或安装任何包。
- 先确认本次授权覆盖服务器访问、传入这四个文件、读取下列各阶段封存目录、一次单核无新增费用作业、绝对截止时间和可回传范围。核对实际主机、账号、分配、可用内存、磁盘、队列、同项目进程及 P7 既有作业、日志和输出。资源上限由获准的服务器环境执行。环境变量仅记录操作者确认。
- 仅在全新 `records/P7/server/` 放入 `recount.py`、`test_recount.py`、`README.md`、`CODE.sha256`。既有 P7 其他内容保持不变。先核对外层发布包和 `CODE.sha256` 自身的 SHA-256，再做包内校验。已有相同版本时复用，禁止覆盖。发现作业已排队或在跑就停止，已有完整输出只做 `verify`。中断遗留目录应保留并核查，切勿删除后重启。
- 需核对读取范围，尤其是 P1 的 23 项文件、4,998 个分片与原审计目录。保持旧归档只读、运行期间无其他写入。授权或资源不齐时，维持 `WAITING_FOR_SERVER`。不自动申请、不回退本机。

## 输入与版本

下列路径相对项目根。`recount.py` 的常量、`inventories()` 与 `authenticate()` 给出完整路径白名单。除列出的目录和本包外，没有用户可指定的输入路径。脚本不打开原始数据 CSV、权重、test 或其他项目，不导入旧实验程序。

| 来源 | 固定位置 | 检查内容 |
|---|---|---|
| P1 | `p1log.506GXZ/lg_compat/runs/` 下 `prepare-0709e83f15fda2a2-001`、`parity-e83d79b9af819939-001`、`valid-8563b3c323ad456b-001` | 清单、回归回执、资格表、词表、valid 参考、轨迹、结局、失败索引、分片及 P2 输入索引列出的同副本日志 |
| P2 | `records/P2/valid_20261219T124108Z/` | `inputs.sha256`、`shards.sha256`、`first_error.csv`、`step_diagnostics.csv`、覆盖、指标、交叉表及其他索引成员 |
| P3 | `records/P3/runs/p3_f1c21d9783336359a4c21aaa/` | 原规则锁、绑定、train 参考、`chunks/{train,valid}/*` 的封存记录和回执、分层表、步骤表、分析、机会和门槛 |
| P3_Audit | `records/P3_Audit/audit.lock.json` 和 `records/P3_Audit/jobs/audit_20554ef3fcca4b36c0c79608/` | 身份、参考、`segments/{train,valid}/*` 的封存记录和回执、P2 表、分层表、差异账本与汇总 |

| 固定锚点 | SHA-256 |
|---|---|
| P1 valid `manifest.json` | `99a442db0318fc9f90bd24a79e7141766cefb9c59c8aa0b8c5f313e7267f3588` |
| P1 valid `valid_summary.json` | `0c1f68ff1b44b712c0767efbbc4163ec50fa6c7114258769dab3b58f303b8598` |
| P2 `SHA256SUMS` | `7440c950634c6c5140dd6b72431f400d2e06d4f0c72eedecb9be30c4052767c6` |
| P3 `results/SHA256SUMS` | `820c6934ef9960fc80206d34806f586e008566ee79b105be6f176959ca819ee8` |
| P3_Audit `results/SHA256SUMS` | `8a2cbb8171a6dbaf118c8eb7e4305772b86c7d5402c3a557ee254f6b7c67adac` |
| P3 规则锁 | `17753ef055ccb03cdc327213f060213c55dadfe2af83c430ee660f87cb768fdc` |
| P3_Audit 锁 | `a10395d53155252c090907545ddc3e8a59efda1c272639ff0b23485d11e966e8` |

## 获批后的命令

仅由操作者在授权会话内提供 `P7_CODE_SHA256`（从独立发布清单取得）、`P7_CPU`（获分配的单核编号）和 `P7_DEADLINE_EPOCH`（本次批准的绝对 Unix 秒）。下列 Bash 函数不会自动提交。先做以上人工检查，再在确认没有既有任务和输出时执行 `p7_recount run`。成功后单独执行 `p7_recount verify`。两次调用共用授权截止时间。

```bash
cd /home/data/lulei/graph2edit-theory1/records/P7/server || exit 2
p7_recount() (
    set -eu
    umask 077
    : "${P7_CODE_SHA256:?}" "${P7_CPU:?}" "${P7_DEADLINE_EPOCH:?}"
    test "$(sha256sum CODE.sha256 | cut -d ' ' -f 1)" = "$P7_CODE_SHA256"
    sha256sum -c CODE.sha256
    P7_SCOPE=SEALED_RECOUNT_NO_COST P7_JOBS_CHECKED=yes P7_DEADLINE_EPOCH="$P7_DEADLINE_EPOCH" \
        taskset -c "$P7_CPU" /home/chenrq/miniforge3/envs/gnn270/bin/python3 -I -B -S recount.py "$1"
)
# p7_recount run
# p7_recount verify
```

脚本拒绝错误主机、环境、入口和目录，拒绝未隔离解释器、缺授权确认、未查重、多核或到期。运行期间有目录排他锁及截止计时器。复算前和发布前各完整校验一次封存输入与代码摘要，第二遍不重新统计，须预留两次读取时间。任何输入缺失、链接、索引成员异常、摘要不符、标识错位、分母不符、到期或指定统计复核失败均阻止完成。保留失败输出和实际退出状态。不要修改检查条件、重跑上游或创建虚拟记录填补缺口。

## 复算边界与验收

- **P1** 按资格表核对划分、原行号、反应 ID、产物簇摘要、排除及重叠。用封存的首次命中名次复算 Top-k，保留无效和重复位置。逐条核对路径槽位、失败标志与失败索引。核对各反应的参考、结局及 beam 块摘要。未重新规范化目标、重判分子集合或重跑 32 条回归。
- **P2** 从 P1 保存的联合 argmax 与参考动作复判首错。按封存的路径去向交叉计数，复算逐步指标均值，核对两种口径下的 CSV 和原交叉表。路径去向、并列、NLL 与信用分沿用已存逐例判定或数值。未重新解码 beam 树、生成或计算原始分数。
- **P3** 用两套封存候选的同分、局部邻域、联合差异和化学判定位复核 A/B，用已存支持变化复核 D。按确认优先、其次未知、否则排除归并。分别列 train、valid 和剔除终局不一致的 valid，核对键步骤、反应、部分覆盖率、命中率、首错率点值及分母。通过状态、步骤、实际错键与映射连接交集。机会和门槛只用完整 valid，先 A 后 B，D 不参与。比较整数时不舍入。
- **审计** 复计 `differences.jsonl.gz` 中的字段级差异，逐对核对封存的等价判定变化，核对已报告的同分、拓扑和去端点候选计数。数值差异只复计既存日志条目。保留原审计状态。未重建图签名、重放化学、裁决审计差异、拟合关联模型、重采样区间、复测耗时、启用额外诊断或执行训练与推理。

只写新建的 `output/`。同一目录拒绝重复 `run`，没有自动续跑。正常 `run` 退出 0 并打印 `RECOUNTED`，正常 `verify` 退出 0 并打印 `OUTPUT_VERIFIED`。两者的 `index_sha256` 应相同。`verify` 只读检查本包、输出索引、回执及关键状态，不重新扫描原归档。保留命令、运行进程、时间、两次退出码和摘要。若允许回传，限人工检查过的汇总 `summary.json`、`receipt.json`、`SHA256SUMS`、`COMPLETE` 及必要非敏感执行凭据。不要回传逐例文件、定位键、原日志、权重或失败目录。

与旧报告对照时，预期 train 39,985、valid 4,998、敏感性 4,959，Top-1/3/5/10 为 2,812/3,879/4,212/4,456，键位点首错且漏失 853 条，敏感性 839 条。B 在原交集内任一步、首错步、实际错键分别为 32、32、12，组内确认漏失 46，含未知漏失 48。预期原门槛 `STOP`，审计 `REVIEW`，核心与证据字段差异分别为 29 和 9,890，已记载的数值差异 0。任何偏离都应暂停验收。上述值是既有报告中的比对目标，不表示 P7 已跑。

本包测试只依赖标准库。审阅 `test_recount.py` 后可在本包目录运行 `python3 -I -B -S test_recount.py -v`。测试仅构造微型虚构记录和临时封存目录，不调用服务器入口，不访问真实归档。
