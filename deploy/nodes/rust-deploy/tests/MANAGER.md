# SR 中文管理验证

`manage.sh` 是部署编排，不改变 Rust 运行时。安装入口先验证固定提交源码及摘要，再执行 `--check-register`，节点安装成功后执行 `--register`。纯注册入口也可使用同两步，不执行节点安装。

`--check-register` 不写文件。注册在 `/usr/local/bin/SR` 原子发布0700普通文件；私有目录 `/usr/local/lib/srnodes-manager` 为0700，只保留0600的 `managed` 和 `register.lock`。`managed` 首行为 `srnodes-manager-v1`，之后为已确认SHA256；更新期间可暂存旧、新两个摘要，以允许中断后恢复。首次注册若路径上已有无凭据的命令，或旧命令摘要已变，则拒绝覆盖。

## 隔离回归

只在全新Linux amd64/root的仅回环网络隔离环境运行：

```bash
python3 /root/source/deploy/nodes/rust-deploy/tests/manager.py \
  --script /root/source/deploy/nodes/rust-deploy/manage.sh \
  --fixture /root/source/deploy/nodes/rust-runtime-acceptance/run.py \
  --output /root/results/manager-new
```

测试要求 `/etc/jznode-rust`、`/opt/jznode-rust`、`/usr/local/lib/srnodes-manager`、`/usr/local/bin/SR`、测试节点901/902的服务定义和 `/var/run/docker.sock` 均不存在。发现现有对象直接拒绝，不能清理生产对象来满足条件。环境需要已有 Bash、Python3、GNU 工具以及 systemctl/docker/journalctl 命令，但不会连接真实systemd或Docker；通过导出的严格 Bash 函数将限时命令交给合成后端，socket只由夹具临时绑定，不提供Docker API。

覆盖注册冲突、摘要变更、重复注册、中文PTY菜单/EOF、无终端拒绝、节点状态、健康失败、所选节点启动/停止/重启、两节点隔离、日志范围、服务覆盖定义/查询失败、错误容器身份、配置变更、安装锁、中文确认取消、主下载失败切换官方API、双下载失败不执行、升级复用节点身份，以及节点卸载/管理命令卸载/重新注册。结果明确标记模拟systemd、Docker和下载，不可写成实际产品安装通过。

输出只含检查类别；合成配置与后端调用记录保留在root私有结果目录，不进入Git。清理仅处理该次登记dev/inode的对象；若身份变化则保留现场并报告失败。

## 批量添加回归

`bootstrap.py` 增加真实PTY交互的批量流程：程序/Docker选择、空格/逗号列表、保序去重、100/101节点边界、非法ID、4096字节输入边界、取消确认、不完整输入、冲突参数及无终端拒绝。合成安装器验证每个节点收到准确的三行输入和 `--create-only`；密钥原始空白保留，终端输出、argv及环境中均不得出现密钥。整个批次只下载一次包；模拟普通失败继续、20跳过、130/143停止、输入和运行中Ctrl-C、进程组TERM以及直接向部署进程发送TERM，核对四类结果和未执行列表。下载失败不得执行任何节点。

```bash
python3 /root/source/deploy/nodes/rust-deploy/tests/bootstrap.py \
  --script /root/source/deploy.sh \
  --manager /root/source/deploy/nodes/rust-deploy/manage.sh \
  --fixture /root/source/deploy/nodes/rust-runtime-acceptance/run.py \
  --output /root/results/bootstrap-batch-new
```

该测试仍使用模拟下载及模拟安装器，要求下载入口的固定manager摘要与所传管理脚本一致。`manager.py` 另外覆盖菜单12的两种部署模式、取消/非法选择，以及菜单Ctrl-C和直接向SR父进程发送TERM后下层部署确实收到终止。

真实安装由 `tests/run.py` 继续负责：首次通过 `--create-only` 成功安装；重复批量请求退出20，配置/DNS的inode和摘要、管理记录及实际运行实例保持不变；错误新密钥也在账户API预检前跳过。已有空目录、符号链接和普通文件均保持原样；与更新和旧容器替换的参数组合必须拒绝。程序和Docker分别在独立环境执行；这组断言不替代真实系统的测试结果。

这些新增项目必须在授权隔离Linux环境运行，不在开发者本机运行。下方历史验收数量不包含本次新增项；本次是否通过以新的私有 `result.json` 为准。

## 真实安装接入

`manager_real.py` 复用 `multi_instance.py` 的 `Harness`，在授权环境真实安装901/902，然后执行中文管理命令。程序和Docker分别使用独立、干净的隔离环境：

```bash
python3 /root/source/deploy/nodes/rust-deploy/tests/manager_real.py \
  --mode program \
  --bundle /root/verified-bundle \
  --client /root/mihomo \
  --manager /root/source/deploy/nodes/rust-deploy/manage.sh \
  --output /root/results/manager-program-new
```

Docker改用 `--mode docker` 和新的输出目录。环境仅有回环接口、无外部路由，API、凭据和用户均为夹具生成；不向站点上报。安装器通过Bash调用，无需给0600的 `install.sh` 增加可执行权限。源码解包后不得保留组/其他用户写权限。

测试901的列表、状态、停止、启动、重启、日志、卸载和按原配置恢复，每一步都验证902原有TCP连接、新TCP/UDP、健康、配置和实例身份不变。持续保活原连接，避免夹具60秒空闲期限影响验收。验证使用以下既有方法：

- `health(node)`：核验安装节点的真实健康输出。
- `snapshot(node)`：保存config/managed身份和运行实例；对901操作后应保持902快照一致。
- `unit_state(node)` / `container_state(node)`：核对真实systemd/容器身份。
- `stop_node(node)` 与 `cleanup()`：外层已登记的真实安装清理。

真实卸载测试改变服务定义/current或容器名称。包装器记录已移除的原unit及准确私有备份目录，Docker旧容器按完整ID单独登记；验证停止、restart=no、配置和历史日志保留，并在重装后继续核对备份。最终只清理本轮身份一致的对象，任何身份变化均保留现场并报告清理失败。测试结束清理测试容器不改变产品卸载保留容器/日志的语义。

恢复使用本地已核验安装包的 `install.sh --node-id`；在线下载、中文菜单、管理命令注册和故障注入由前面的隔离回归覆盖，不把模拟后端写成真实systemd/Docker故障验收。生产网络、主机重启、断电及SIGKILL不在本测试范围内。

## 卸载语义

`SR 卸载节点 ID 确认` 与菜单均只操作指定身份。程序模式优雅停止并禁用服务，将unit与current目标写入该节点 `backups/uninstall.随机后缀` 后移除unit/current；版本文件、config、managed和journal保留。Docker模式设置restart=no、优雅停止，再按完整ID改名为私有记录中的备份名称，保留容器及日志；不执行删除容器或镜像。

卸载完成写入同节点0600的 `uninstalled` 记录，标记为 `srnodes-uninstalled-v1` 并绑定节点、原模式和配置摘要。列表与状态明确显示“已卸载，配置已保留”。菜单更新当前节点使用原模式和 `--node-id` 重新调用安装器，重新创建运行实例；当前有效运行实体优先于旧卸载记录。卸载中失败会按备份恢复原注册/重启策略及原运行状态；恢复失败则中文提示并保留现场。

`SR 卸载管理命令 确认` 只移除已验证的SR命令与管理凭据，保留注册锁用于安全重装，不停止或删除任何节点。菜单提供单独确认，普通节点操作不会触发卸载。

实际结果以私有输出目录的 `result.json` 为准，包含命令耗时、各阶段断言、旧连接保活次数和清理结果；原始日志、合成配置及凭据不得提交仓库。

## 本轮验收结果

管理脚本固定提交 `ce7285991af0acc0893699a2fa4ad10268f99397`，测试源码提交 `4c4e38d`。授权Linux amd64机器上，下载入口23项、菜单/故障模拟43项、真实systemd双节点17项、真实Docker双节点18项全部通过，各组最终清理完成，原安装包内容未改变。

Docker首轮在SR操作前失败：测试隔离daemon继承了 `XDG_RUNTIME_DIR=/run/user/0`，而独立 `/run` 没有该目录，OCI执行健康命令报目录不存在。确认精确环境与daemon错误后，仅补齐隔离目录，保留首轮失败材料，再以全新配置和输出完整重测通过；未修改产品健康条件或等待预算。该环境修正不构成生产节点故障修复。

这些结果覆盖上文明确列出的功能，不代表生产网络、主机重启或所有发行版兼容性已经验证。
