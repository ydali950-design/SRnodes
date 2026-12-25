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

## 真实安装接入

使用既有 `multi_instance.py` 的 `Harness` 在授权环境真实安装901/902后，可在 `Harness.execute()` 流程中额外调用管理脚本中文子命令，复用以下已存在的方法核验真实结果：

- `health(node)`：核验安装节点的真实健康输出。
- `snapshot(node)`：保存config/managed身份和运行实例；对901操作后应保持902快照一致。
- `unit_state(node)` / `container_state(node)`：核对真实systemd/容器身份。
- `stop_node(node)` 与 `cleanup()`：外层已登记的真实安装清理。

真实卸载测试改变服务定义/current或容器名称，不能直接沿用只允许既有unit/容器不变的清理断言。外层应记录本次卸载产生的准确私有备份目录，以及Docker按原完整ID改名的备份；确认状态、restart=no、配置和日志保留后，仅按本轮身份清理。不得按宽泛名称删除容器。

## 卸载语义

`SR 卸载节点 ID 确认` 与菜单均只操作指定身份。程序模式优雅停止并禁用服务，将unit与current目标写入该节点 `backups/uninstall.随机后缀` 后移除unit/current；版本文件、config、managed和journal保留。Docker模式设置restart=no、优雅停止，再按完整ID改名为私有记录中的备份名称，保留容器及日志；不执行删除容器或镜像。

卸载完成写入同节点0600的 `uninstalled` 记录，标记为 `srnodes-uninstalled-v1` 并绑定节点、原模式和配置摘要。列表与状态明确显示“已卸载，配置已保留”。菜单更新当前节点使用原模式和 `--node-id` 重新调用安装器，重新创建运行实例；当前有效运行实体优先于旧卸载记录。卸载中失败会按备份恢复原注册/重启策略及原运行状态；恢复失败则中文提示并保留现场。

`SR 卸载管理命令 确认` 只移除已验证的SR命令与管理凭据，保留注册锁用于安全重装，不停止或删除任何节点。菜单提供单独确认，普通节点操作不会触发卸载。

本实现提交阶段仅静态审查。实际测试结果由主任务在授权隔离环境生成；SSH不可达时不宣称真机通过。
