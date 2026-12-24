# 真实双实例安装验收

## 计划与依据

本任务使用 `karpathy-guidelines`、`planning-with-files`、`grilling` 和 `parallel-worktree-development`。主任务已确认方案与隔离边界；本文件集中保存计划、发现及验证进度，不修改公共计划文件。

- [x] 读取安装器、`tests/run.py`、`rust-runtime-acceptance/run.py` 与 `proxy_multi.py` 的真实接口。
- [x] 确认旧安装验收中的 901 硬编码、共享目录清理边界、每个夹具独立 CA 和默认 60 秒同步周期。
- [x] 实现独立协调器，只复用已核对的夹具、命令执行、包复制和容器检查接口。
- [x] 静态 AST/内存编译检查通过；未导入验收模块或运行程序。
- [x] 完成 diff 检查；交付仅两个新增文件，由主任务在远端隔离环境运行。

主任务已集成依赖修复并完成远端隔离验收：program和Docker各7项通过，清理完成、原安装包未变。具体版本与限制见仓库根目录VALIDATION.md。

## 环境与执行

需要主任务预备 Linux amd64/root、Python 3.9+、OpenSSL、完整发布包、真实 Mihomo 和仅有 lo/无外网路由的隔离 rootfs/PID/netns。program 要求真实 PID1 systemd；若有 Docker CLI，本地 daemon 必须属于同一隔离 rootfs/netns。不得连接宿主或生产 daemon。

`multi_instance.py`、同目录 `run.py`、`../../rust-runtime-acceptance/proxy_multi.py` 和该目录 `run.py` 必须来自同一份已集成源码，保持目录关系。脚本不下载依赖、不修改 DNS/iptables，不启动、停止或重启 systemd/Docker 全局服务。

依赖主任务已经定位的 `proxy_multi.Harness.client` 同名遮蔽修复：客户端二进制属性使用 `client_binary`，保留 `client()` 方法。协调器在安装前检查该方法可调用；未集成该修复会在夹具准备阶段明确失败，不启动产品实例。

```text
python3 ABS_SOURCE/deploy/nodes/rust-deploy/tests/multi_instance.py \
  --mode program \
  --bundle ABS_BUNDLE \
  --client ABS_MIHOMO \
  --output ABS_NEW_PRIVATE_OUTPUT
```

Docker 将 `--mode` 改为 `docker`，另用干净隔离环境和全新输出目录。所有输入须为 root 所有、祖先目录不可被组或其他用户写入的绝对路径；输出父目录也满足该条件，输出自身必须不存在。发布包只读，另建两份私有包，分别替换本次 synthetic CA 并重算固定五项 SHA256SUMS。输出目录 0700，私有文件默认 0600，KEY 从未进入命令行参数。

`/etc/jznode-rust`、`/opt/jznode-rust`、`/run/jznode-rust` 必须无基线；901/902 unit、`jznode-901`、`jznode-902`、`jznode`、`JZ901`、`JZ902` 不得预先存在。发现旧状态即拒绝，不删除旧状态来满足前置条件。

每种模式预计约 2–4 分钟，应预留至少 10 分钟和正常 SIGTERM 清理时间。单次安装上限 150 秒，停止宽限 45 秒，命令侧允许 60 秒。不要用 SIGKILL 代替验收退出。

## 实际断言

1. 真实 `install.sh` 依次安装 901、902；stdin 保持 URL、随机 KEY、节点 ID 三行，参数分别为 `--bind-ipv4 127.0.0.2|127.0.0.3 --bind-ipv6 off --proxy-protocol required`。两节点使用完全相同的两条用户端口，各有独立可信回环 HTTPS 站点。
2. 实际安装配置精确为 `WEBAPI_URL`、`WEBAPI_TOKEN`、`NODE_ID`、`BIND_IPV4`、`BIND_IPV6`、`PROXY_PROTOCOL` 六字段；校验 config/managed 为 0600、managed 五行身份和配置摘要，以及两实例各自健康、两用户、两监听器。
3. 901 的 TCP 经过 PROXY v1；902 的 TCP 经过 PROXY v2。两节点 UDP 每包均由真实转发器添加 PROXY v2。使用真实 Mihomo 和 TCP/UDP echo，回包不携带 PROXY 头。
4. 用户 1101 只用于 TCP，1102 只用于 UDP；分别在真实 `/mod_mu/users/aliveip` 事件中核对合成声明地址。默认账户同步周期仍为 60 秒，等待窗口为 90 秒；每 5 秒维持现有 TCP 和 UDP 流量，避免转发器 60 秒闲置关闭。未改安装配置加速同步，夹具生成的临时 `runtime.json` 从未用于产品启动。
5. 停止 901 后，902 的已有 TCP、新 TCP、新 UDP 和健康仍正常，配置 inode/摘要、managed inode/摘要及 MainPID 或容器完整 ID/StartedAt 保持不变。
6. 对 902 执行真实 `install.sh MODE --node-id 902`，不传 URL/KEY/新设置；上述身份及连接仍保持。校验 fixture 的准确请求字段、实际节点 info 路径和品牌 User-Agent。

结果保存在顶层 `result.json`，含固定阶段、断言、退出码、耗时及清理状态；夹具各自的详细事件位于 `fixtures/node-901` 与 `fixtures/node-902`。不输出真实站点、机器地址、密码或完整配置。命令日志写入前以及退出前统一按两个夹具的全部敏感值脱敏。私有证书、随机配置和日志只保存在本轮输出，禁止提交 Git 或进入发布包。

UDP 转发器为每个客户端 transport peer 分配独立上游 socket；此验收不声称通用 L4 代理能在共用同一上游 UDP socket 时自动依据声明 IP 分流无头回包。

## 所有权与清理

只复用旧安装脚本中不依赖 901 的 `command`、`bundle_copy`、`container_list`、`inspect` 等方法。旧 `install`、`health`、`snapshot`、`InstallDiagnostics` 和 `cleanup` 不用于本流程。

- 基线仅执行一次，登记本轮创建根目录的 dev/inode。
- program 登记每个 unit 的 inode、文件摘要、准确 ExecStart；操作前检查 FragmentPath、DropInPaths 和身份，停止后 MainPID 必须为零。disable/unlink 前再次确认没有重启。
- Docker 只登记本次创建的完整容器 ID，以及节点、站点摘要、runtime、install-id 和名称；操作前复核。清理先关闭其重启策略，再停止；不按宽泛名称杀进程、不 prune、不删除镜像。
- 先逐个确认所有登记实例停止，才能移除 unit/容器；再回收本次转发器、Mihomo、HTTPS/echo 夹具；全部成功后才按原 dev/inode 删除本轮共享安装根。删除前还拒绝未知节点目录或残留安装事务。任一身份变化或停止失败都保留共享目录并报告清理失败。
- 原发布包在结束时核对 inode/摘要未变，输出和测试镜像保留给主任务；隔离 rootfs 由外层统一回收。

## 验证边界

静态AST和内存编译检查通过；本机未运行产品、安装、网络请求或验收。主任务在授权Linux测试机的独立systemd/Docker环境执行，两份真实结果各7项通过，默认同步周期未修改。

开发阶段命令：`python -c "import ast,pathlib; p=pathlib.Path('deploy/nodes/rust-deploy/tests/multi_instance.py'); s=p.read_text(encoding='utf-8'); ast.parse(s); compile(s,str(p),'exec'); print('AST_AND_COMPILE_OK')"`，退出码 0；`git diff --check` 与 `git diff --cached --check` 均退出 0。该检查不导入脚本、不执行模块代码，也不生成产品运行现场。

不覆盖：两个节点共用同一个 API origin、第三个冲突安装、重启/断电/SIGKILL、升级回滚、IPv6 转发和生产网络。坏头拒绝、TCP/UDP 计费及 PROXY 头不计费由 `proxy_multi.py` 独立验收负责，本脚本不重复这些断言。

本脚本未采集真实安装节点的journald或Docker运行日志；命令和夹具日志的脱敏检查不能替代运行日志验证。停一保一只覆盖停止901，未覆盖删除、重装或升级901期间902保持。
