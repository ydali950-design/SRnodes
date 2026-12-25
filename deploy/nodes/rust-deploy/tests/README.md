# 真实安装与回滚验收

`run.py` 仅是 Python 标准库测试编排工具，不进入发布包。它复用 `rust-runtime-acceptance/run.py` 的 `Fixture`，使用回环 HTTPS API、随机测试凭据、真实 Mihomo 与 TCP/UDP echo。仅运行 901 节点、前两条普通用户；不加载 MU 用户。902/903仅在结果目录初始化独立 DNS 文件，不启动节点。安装配置仍由安装器三行 stdin 生成，保留运行时默认 60 秒更新周期。

## 环境与执行

```text
python3 run.py --mode program|docker --bundle ABS --client ABS --fixture ABS --output ABS_NEW_DIR [--listener-options]
```

- `--bundle` 是已核验完整发布包目录；原目录只读。测试另建私有包，替换为本次 synthetic CA，重算固定五项 SHA256SUMS。
- `--client` 是已备妥的 Mihomo Linux amd64 程序。
- `--fixture` 是 `deploy/nodes/rust-runtime-acceptance/run.py` 的绝对路径。按模块导入，不执行其 main。
- `--output` 必须不存在，其父目录须为 root 所有、不可被组/其他用户写入。结果目录为 0700，文件默认 0600。
- `--listener-options` 在首次安装时传入 `--bind-ipv4 127.0.0.1 --bind-ipv6 off --proxy-protocol off`，核验最终六字段私有配置、相同选项幂等、按 ID复用以及遗漏选项拒绝。省略该开关仍断言原三字段配置。两种形式需要分别在全新隔离环境运行；该模式用于验证部署传参，不代表严格PROXY数据路径验收。
- 需要 Linux amd64/root、Python 3.9+、OpenSSL、安装器依赖、已有 `rustc` 和 `x86_64-unknown-linux-musl` 标准库。不会下载编译器或 target。
- 主任务必须提前提供独立 rootfs/PID/网络环境。夹具要求仅有 lo、没有可用外网路由；program 模式要求真实 PID1 systemd 与夹具处于同一 rootfs/netns。存在 Docker CLI 时，本地 socket 的 daemon 必须与夹具处于同一 rootfs/netns；不允许接宿主外部 daemon。
- `/etc/jznode-rust`、`/opt/jznode-rust`、`/run/jznode-rust` 和 901 unit 必须没有任何部署基线。发现旧目录、旧 unit 或冲突容器就拒绝；请换全新隔离环境，不要删生产状态来满足前置条件。

所有输入路径均需替换为实际已验证的绝对路径：

```bash
python3 /root/source/deploy/nodes/rust-deploy/tests/run.py \
  --mode program \
  --bundle /root/release/jznode-rust-bundle \
  --client /root/tools/mihomo \
  --fixture /root/source/deploy/nodes/rust-runtime-acceptance/run.py \
  --output /root/results/install-program-new
```

Docker 模式仅把 `--mode` 改为 `docker`，使用另一套干净环境和全新输出目录。脚本不启动、停止或重启 systemd/Docker 全局服务。预计每种模式约 2–5 分钟；应给完整流程至少 10 分钟并允许 SIGTERM 清理，不能用 SIGKILL 代替验收结束。

## 计划、依据与验证

下载入口回归包含无参数默认 `program`，并核对非法模式及显式空模式在下载前拒绝；显式 `program` / `docker` 参数保持兼容。

中文管理接入回归增加固定提交/SHA 的管理脚本、只注册管理命令、主下载失败后的官方 API 备用、全部管理下载失败、管理脚本摘要不符，以及真实伪终端的中文三项输入和密钥隐藏。`--manager` 必须指向与下载入口固定摘要相同的 `manage.sh`。登记操作执行真实脚本，测试前要求 SR 和注册目录均不存在，测试后按身份清理；产品安装仍使用合成安装器。独立菜单和真实节点控制验证见 [管理命令测试](MANAGER.md)。

下载入口另有 `bootstrap.py`，只在 Linux amd64/root且回环隔离网络、全新 `/root/srnodes-releases` 环境运行。它使用导出的 Bash `curl` 函数模拟下载，`gh` 函数若被调用则记录并失败，不修改系统 curl 或 GitHub CLI；真实 `deploy.sh` 源文件不变。模拟器严格核对首参数禁用curlrc、HTTPS与重定向限制、超时、大小上限、固定仓库URL和目标文件，不接受额外认证参数。通过合成安装器核验初装参数、私有stdin、无密钥升级、显式发布版本、继承GitHub Token时仍不使用认证、stderr可见性、参数冲突，以及归档/摘要下载失败、摘要错误、额外成员、目录穿越、重复成员、符号链接、硬链接的拒绝。结果明确标记为模拟下载，不代表真实GitHub匿名下载、实际curl配置行为或产品安装已通过；这些需要独立验收。中文输入使用真实伪终端，实际执行结果记录在 tty_tested。它只清理本轮身份一致的下载缓存与管理登记，身份无法确认则保留现场并标记清理失败；输出中的合成归档与摘要结果保留。

```bash
python3 /root/source/deploy/nodes/rust-deploy/tests/bootstrap.py \
  --script /root/source/deploy.sh \
  --manager /root/source/deploy/nodes/rust-deploy/manage.sh \
  --fixture /root/source/deploy/nodes/rust-runtime-acceptance/run.py \
  --output /root/results/bootstrap-new
```

遵循 `karpathy-guidelines`、`planning-with-files`、`grilling`。本文件维护本任务的计划和验证状态，避免修改其他任务的计划文件。

1. 已读取安装器的五项清单、配置身份、管理摘要、幂等分支、35 秒健康窗口、45 秒停止宽限、Docker 标签及回滚流程。
2. 已读取 `Fixture.setup/isolation/start_client/tcp/udp/cleanup`，以及 CLI configure/health 的实际实现；不猜测配置字段或健康响应。
3. 实现首装、权限/摘要、真实流量、同版幂等、输入冲突、跨模式、原 inode 手改恢复与故障升级回滚。
4. Docker 增加安全参数、文件系统无 shell/Python、restart=no 后受管替换、未知同名容器拒绝、合成 legacy 显式迁移。
5. 本机 AST 解析和 `git diff --cached --check` 已通过；未导入或执行测试脚本、程序、安装器，也未进行远端操作。实际运行结果由主任务在隔离环境生成，不能将脚本完成写成真机验收通过。
6. 增加安装事务期间的被动状态/日志取证，保留安装器删除失败实例之前的诊断；不修改安装步骤、35 秒等待或健康通过条件。新增取证代码仍仅做静态检查，等待主任务再次远端执行。
7. 增加配置选项输入和拒绝场景：`--node-id` 与首次设置混用、重复绑定参数、非法 IP、非法PROXY模式均必须保留已有配置和进程/容器。新用例由本轮交付报告记录实际远端运行结果，不把本机编译或静态解析当作通过。
8. DNS.toml 增加首装默认值、0600权限、旧JSON值迁移、两目录独立初始化、自定义原字节保留、错误文件拒绝且原实例health可用、单实例重启后健康与TCP/UDP，以及升级回滚保留DNS。Docker创建一个使用相同程序/CA和健康启动条件但缺少DNS挂载的真实容器，核验安装器必须重建；新容器须精确只读挂载本节点DNS文件。新增用例尚需主任务在隔离环境执行。

Docker 字段按 [HostConfig](https://docs.docker.com/reference/api/engine/version/v1.57/schemas/HostConfig/)、[ContainerInspectResponse](https://docs.docker.com/reference/api/engine/version/v1.57/schemas/ContainerInspectResponse/)、[MountPoint](https://docs.docker.com/reference/api/engine/version/v1.57/schemas/MountPoint/) 核对，只查询需要的非敏感字段，不保存完整 inspect 或环境变量。systemd 的 MainPID/ExecMainStatus 来自[官方 D-Bus 接口](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html)。

主任务的隔离 Docker smoke v2 实测 `.HostConfig.CapAdd` 为 `["CAP_NET_BIND_SERVICE"]`、`.HostConfig.CapDrop` 为 `["ALL"]`；本轮 Debian Docker Engine `26.1.5+dfsg1` 实际创建探针返回 `["NET_BIND_SERVICE"]` 与 `["ALL"]`，记录于 `conn-opt-docker-capability-probe.stdout`。断言只接受这两种已实际验证的单元素表示，不执行大小写转换、前缀猜测或放行额外能力。安装参数仍为 `--cap-add NET_BIND_SERVICE`。此前已逐项核对 SecurityOpt、Tmpfs、LogConfig、ReadonlyRootfs、AutoRemove 和 Mounts，其他断言不变。smoke 容器显式使用的 restart=no 不替代正式安装器要求的 unless-stopped；探针不是完整安装验收。

## 结果和清理边界

顶层 `result.json` 保存每项检查、固定失败阶段、命令退出码/耗时、故障命中和清理结果；不记录 URL、令牌、配置内容或完整命令行。`fixture/` 保存原夹具的事件与私有 synthetic 配置。退出前清理子进程并脱敏日志；这些私有测试材料不得进入 Git 或正式安装包。

每次安装另建 `diagnostics-序号-阶段/`，在安装命令执行期间最多每秒采样一轮。Docker 先只查询 `jznode-901` 的身份字段，确认本次 site/node/runtime 标签后才按完整容器 ID 读取固定 State 字段、健康退出码及最近 160 行 `docker logs`；不采集其他容器日志、完整 inspect、Env 或配置。program 先确认本次 901 unit 文件 inode、准确 ExecStart、FragmentPath 和无 DropInPaths，再读取固定服务状态及该 unit、本次安装起始时刻之后的 journal。

`states.jsonl` 保留最多 256 次状态变化；每个实例/输出流保存首个与最新非空日志快照，每份最多 128 KiB，Docker 每个事务最多登记 8 个精确 ID。全部内容先经过 `Harness.redact` 再截断/写入；实际运行错误不会因新容器被安装器删除而随之丢失。诊断命令有 2 秒限时，停止时取消并回收本次查询进程及线程；`result.json.install_diagnostics` 记录证据目录、采集错误和线程停止状态。采集不可用只作为诊断状态，不能替代健康验收结果。

新增 Docker 字段依据 [ContainerState](https://docs.docker.com/reference/api/engine/version/v1.57/schemas/ContainerState/)、[Health](https://docs.docker.com/reference/api/engine/version/v1.57/schemas/Health/) 和 [HealthcheckResult](https://docs.docker.com/reference/api/engine/version/v1.57/schemas/HealthcheckResult/)。journal 时间边界使用 [systemd.time](https://www.freedesktop.org/software/systemd/man/latest/systemd.time.html) 的 Unix epoch 格式。

故障升级使用测试脚本生成并编译的短 Rust shim：`run` 与 `health` 返回 42，其余 CLI 命令在宿主通过 exec 委托真实二进制。新程序摘要触发真正升级；预检仍访问本地可信测试 API。测试在升级期间观察新 release 的 ExecMainStatus 或新摘要容器的 ExitCode，必须实际看到 42，同时命中安装器健康超时分支。program 允许回滚后 PID 改变，但旧 release/current、管理配置和健康必须恢复；Docker 必须恢复原容器 ID、名称和重启策略。

合成 legacy 容器只验证迁移控制流程，使用已构建 Rust 镜像，显式用空值覆盖镜像继承的 `io.jznode.runtime` 标签，使安装器现有 `if index` 逻辑读为 absent；再设置准确的 plain-v1/site/node 标签。它从未运行旧 Python，也不代表旧协议或旧数据库兼容性已验证。

finally 仅按本次登记的容器 ID、unit inode 和目录 dev/inode 清理本轮状态。无全局 pkill、Docker prune、daemon 重启或按宽泛名称删除。输入包不修改，结果目录保留。若身份变化，保留现场并报告清理失败，不盲目删除。测试镜像不做全局清理，隔离 rootfs 由外层执行者最终回收。

尚不覆盖：真实旧 Python 业务流量、旧 SQLite 状态迁移、legacy 专用失败回滚、断电/SIGKILL、主机或 Docker daemon 重启、生产网络与双节点并行。DNS重启用例只证明新进程正常读取配置并恢复健康/已有流量，`custom_resolver_queries_verified=false`；自定义解析器收到真实查询、DNS文件在切换期间并发变化以及双运行实例间的DNS隔离仍需单独取证。其他手动验收继续使用现有 `acceptance.md`。
