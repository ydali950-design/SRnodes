# 批量更新安装器验收计划

本子任务使用 karpathy-guidelines、planning-with-files、grilling。主任务限定仅修改安装器及本测试和说明，因此本文件同时记录计划、依据与进度，不改共享计划。

1. 已读取安装器事务、管理器卸载凭据、真实安装夹具。
2. 实现 `--supports-update-existing` 和 `--update-existing MANAGED_SHA256`，锁内校验配置、managed、后台归属；只在新入口保留运行和自启动状态。
3. 编写真实隔离验收，覆盖运行/停止、systemd disabled、Docker 重启策略、身份拒绝、卸载跳过、取消与失败回滚。
4. 本机仅 AST/Bash 语法和 diff 检查；真实执行由主任务在独立 rootfs/PID/mount/net、仅 lo 环境完成。

现有依据：managed 为五行 `jznode-rust-managed-v1`、节点 ID、站点摘要、部署模式、配置摘要；卸载凭据为四行 `srnodes-uninstalled-v1`、节点 ID、部署模式、配置摘要。普通安装默认启动并启用；Docker 默认 `unless-stopped`。新入口必须独立保留原状态。

实现与测试脚本已完成；Bash 语法、Python AST、`git diff --check` 已通过。远端隔离环境中真实 systemd 23项、真实 Docker 30项全部通过，均确认夹具清理完成；未在本机执行安装器、程序或验收脚本。最终代码、证据摘要和验收边界见仓库根目录 `VALIDATION.md`。

远端仅在独立、全新 Linux amd64/root 环境运行，命令参数与同目录 `run.py` 一致：

```text
python3 ABS/tests/update_existing.py --mode program --bundle ABS_VERIFIED_BUNDLE --client ABS_MIHOMO --fixture ABS/rust-runtime-acceptance/run.py --output ABS_NEW_OUTPUT
python3 ABS/tests/update_existing.py --mode docker --bundle ABS_VERIFIED_BUNDLE --client ABS_MIHOMO --fixture ABS/rust-runtime-acceptance/run.py --output ABS_NEW_OUTPUT
```

每个模式使用另一套 rootfs/PID/mount/net 环境，网络仅 lo，无线上 API 或外网路由。program 要求真实 PID1 systemd；Docker CLI 使用的本地 daemon 必须与测试同 rootfs/netns，不能连接宿主 daemon。保留 `run.py`、运行时 Fixture、已核验发行包、Mihomo、Python 3.9+、OpenSSL、rustc 与 `x86_64-unknown-linux-musl` 标准库；不下载工具。每模式预留至少 10 分钟，结果目录和夹具内私有材料不得提交。

用例包含能力查询无需发行包、参数冲突、managed 完整摘要/规范五行、配置摘要、部署模式拒绝；program 运行/停止×enabled/disabled 四组合；Docker 运行/停止×no/always/unless-stopped/on-failure:7 八组合；同版不重启、停止新容器保持 created；错误 unit/容器身份、paused 容器拒绝；真实健康失败回滚与观察到故障退出42后的 SIGTERM 回滚；停止节点在切换后注入失败恢复；后台缺失无 marker 失败、错误 marker 失败、精确卸载 marker 跳过且不访问 API。

健康升级通过在原 ELF 尾部添加固定测试字节获得不同摘要，先核对原/新 `--version` 一致，随后运行真实后端健康检查。故障版本复用 `run.py` 的 musl Rust shim。停止事务故障通过仅本次子进程环境中的 Bash 函数注入：program 在真实链接切换后的 daemon-reload 返回42；Docker 先真实 create 再返回42。其余命令仍运行真实隔离后端，测试不替换系统命令、不修改安装器文本。

范围限制：不代表线上网络、断电/SIGKILL、主机/daemon 重启、多节点并发验收。接口仅传 managed SHA，无法区分同内容同身份的人工重装代次；后台身份在持有 deploy.lock 时重新读取并用于本次操作，不沿用列举时的 PID/容器 ID。取消用例确认实际故障切换后发送 SIGTERM 并等待进程完成回滚，没有用 SIGKILL 充当取消验收。

两种模式已生成最终 `result.json`。Docker 首轮因测试环境仅 chroot 导致 daemon 的 OCI 挂载路径不可用而失败；改为独立 mount/PID/net 命名空间内的 pivot_root 后，最终30项通过。未修改产品检查来放宽该失败。

审查修正：systemd 的 FragmentPath/DropInPaths/SubState，以及卸载确认四项属性，全部先保存输出并确认查询退出码，再判断值；Docker 名称、身份、版本标签和重启策略查询采用同样处理。新增运行节点 FragmentPath/DropInPaths/SubState 空输出失败注入，必须保留当前链接 inode、PID、运行/启用状态和配置；已卸载状态注入四项查询失败必须退出1，不能误报20。追加用例已包含在远端最终23项 program 验收中并通过。
