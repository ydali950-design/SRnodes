# Linux 真机验收矩阵

本目录仅提供验收方案，未在开发机执行安装、运行程序、Docker 或测试。使用隔离的 Linux amd64 测试机、测试站点和测试节点；保留升级前程序包，禁止使用生产流量状态做故障注入。

每个测试记录退出码和固定错误类型；不要收集配置 JSON、完整 docker inspect、命令环境、stdin 或已填写的 configured-install.sh。

| 场景 | 操作 | 必须验证 |
| --- | --- | --- |
| program 首装 | 三行 stdin 调用 install.sh program | config root:root/0600，所有管理目录0700，服务 active+enabled；current 为本节点 releases/程序SHA；health 成功 |
| docker 首装 | 三行 stdin 调用 install.sh docker | health 成功；host 网络、根文件系统只读、ALL drop/NET_BIND_SERVICE add、no-new-privileges、私有 tmpfs、配置只读挂载、10m/1日志、unless-stopped；镜像无 shell/Python |
| 重装相同版本 | 原三行再次安装；随后 --node-id 升级且 stdin 连接 /dev/null | config inode/字节不变，已有健康进程或容器 ID 不变，不新增备份 |
| DNS 首次生成 | program/docker 首装，原 JSON 未指定 DNS | 本节点 DNS.toml 为root:root/0600，DNS1=1.1.1.1、DNS2=8.8.8.8；JSON 字节与管理摘要不变 |
| DNS 旧配置迁移与实例隔离 | 两个不同目录的配置，分别指定旧 JSON DNS 与默认值，再重复 dns-init | 各自生成准确值；已有自定义文件 inode/字节不变；不修改另一节点文件 |
| DNS 自定义与升级 | 编辑单节点 DNS.toml 后同版 --node-id 安装 | 不因 JSON 管理摘要拒绝、不覆盖 DNS、不重启健康实例；升级失败回滚仍保留 DNS |
| DNS 错误文件 | 活跃实例的 DNS.toml 改为非法 IP，再升级 | DNS 校验阶段拒绝，尚未进入 API 预检与停止阶段；当前实例保持运行，health可用 |
| DNS 切换期间变更 | 在 API 预检或镜像构建期间替换 DNS.toml inode或更改内容 | 提交前拒绝；如已切换则执行原回滚流程；不覆盖修改后的文件。若修改后配置无效，不宣称旧实例已恢复健康；此并发注入需单独手动验证 |
| DNS 单节点重启 | 修改 DNS 后重启对应 systemd 服务或容器 | 新进程健康、原TCP/UDP用例通过；指定 DNS 的真实查询需另做可控解析器取证，健康不代表该项通过 |
| Docker旧挂载布局 | 相同 binary/CA、健康、unless-stopped但没有 DNS 挂载的容器升级 | 必须重建；旧容器停止且restart=no；新容器精确只读挂载本节点文件到 /etc/jznode-rust/DNS.toml |
| 输入冲突 | 同ID不同站点或不同token | 非零退出；原配置字节/inode、服务/容器ID、运行状态、restart策略不变 |
| 预检失败 | 测试站点拒绝凭据，或使用无法访问测试API的隔离网络 | 在停止旧实例之前失败；不改current/旧容器名/restart策略 |
| 程序升级失败 | 单独构建测试程序包，check成功但run退出或health始终失败 | 约35s健康窗口后失败；current回旧SHA；旧服务恢复；其他节点不受影响 |
| Docker升级失败 | 单独构建测试包，check成功而容器run退出/health失败 | 只删除本次install-id的容器；旧ID恢复原名、restart策略和原running状态 |
| 显式旧版迁移 | 旧容器labels严格为匹配site-sha256/node-id/traffic-mode=plain-v1 | 不带--replace-legacy必须拒绝；带标志健康后旧ID以backup名保留且stopped/restart=no；原策略记录在私有backups文件 |
| 旧版迁移回滚 | 上述匹配legacy容器，使用run失败测试包 | 新旧实例从不同时running；旧名称/policy/running状态恢复；不删除旧挂载目录/SQLite/流量文件 |
| 未识别容器 | 同名但缺少identity标签，或其他site/node标签 | 非零退出；不得stop/update/rename/rm该容器 |
| 跨模式冲突 | 先program后docker，或先docker后program | 明确拒绝；原实例继续运行 |
| 旧名/改名冲突 | jznode、JZ<ID>，或匹配站点/节点但改名且running/自动重启的容器 | 两种模式均拒绝；不改未知容器；停止且restart=no的备份允许存在 |
| 直接run冲突 | 先用默认RUNTIME_DIR直接run测试节点，后尝试Docker安装 | 宿主control.lock被占用即拒绝；自定RUNTIME_DIR不在默认探测范围 |
| JSON配置被手改 | 成功部署后同站点/ID修改config.json中的token或DNS字段，再用--node-id同版安装 | 私有完整JSON摘要不符而拒绝；DNS自定义应修改独立DNS.toml |
| 同版重启策略 | 将测试Rust容器restart设no，重新安装同版本 | 不得快速返回；重新完成受管替换和健康检查，最终unless-stopped |
| 路径防护 | 分别将config/managed/current/unit/父目录替换为symlink，或将私有目录改0755、配置改0644 | 拒绝；不修改链接目标，不自动chmod已有目录 |
| 包校验 | 改程序/CA/install/Dockerfile/.dockerignore任一字节，或清单加路径/重复项 | 校验失败，不运行程序、不改配置/服务 |
| 参数脱敏 | 未知参数或重复参数包含测试标记 | stderr固定文本且不含标记；stdout无敏感值 |
| 首次监听参数 | 三行stdin加--bind-ipv4/--bind-ipv6 off/--proxy-protocol off | Rust生成准确字段/类型；配置0600；TCP/UDP健康；相同输入/选项不换实例 |
| 升级参数边界 | --node-id加任一首次监听参数；重复或错误参数 | 解析阶段拒绝，不触碰已有配置、current、服务或容器；不输出参数值 |
| 同端口多实例 | 不同ID绑定不同本机IP、IPv6关闭，API下发相同端口 | 两者TCP/UDP均正常；停/重启/升级一个不改变另一个实例及控制端点 |
| 多实例端口冲突 | 不同ID绑定同一个IP与端口 | 新实例健康失败并回滚，原实例持续健康且流量不混记 |
| 严格PROXY实例 | 首次--proxy-protocol required，TCP发送v1/v2、UDP发送v2 | 声明来源用于认证后在线IP报告；SSR认证不放宽；缺少/错误头部拒绝；没有上游白名单 |
| 下载入口 | root且gh已认证，从固定仓库发布下载；再注入下载失败、摘要错误、额外成员、重复成员、链接成员 | 仅完整正确包进入安装；其余不启动安装器、不改原实例；凭据不进入argv/env/log |
| 中断回滚 | 在停止旧实例后向安装器发SIGTERM | 正常trap恢复旧实例；仅本次创建对象被删除 |
| 主机/Docker重启 | 完成双节点部署后分别重启systemd服务、Docker服务和主机 | 受管节点恢复；旧backup不自动启动；停单节点不删除其他节点控制端点 |
| 强制终止边界 | 隔离机上在切换中SIGKILL/断电 | 不宣称自动恢复；保存事务目录、旧容器和release；人工核验身份后恢复，不盲目删除或启动备份 |

可用的只读命令（将 17 替换为测试节点实际 ID）：

```bash
sudo stat -c '%u:%g %a %h' /etc/jznode-rust/17/config.json
sudo stat -c '%u:%g %a %h' /etc/jznode-rust/17/DNS.toml
sudo systemctl is-active jznode-rust-17.service
sudo systemctl is-enabled jznode-rust-17.service
sudo readlink /opt/jznode-rust/nodes/17/current
sudo /opt/jznode-rust/nodes/17/current/jz-node health --config /etc/jznode-rust/17/config.json
sudo docker exec jznode-17 /usr/local/bin/jz-node health --config /etc/jznode-rust/config.json
sudo docker container inspect --format '{{.Id}}|{{.State.Status}}|{{.HostConfig.RestartPolicy.Name}}|{{.HostConfig.RestartPolicy.MaximumRetryCount}}' jznode-17
```

仅查询指定无密钥字段；不得直接输出完整 inspect，旧容器环境含真实密钥。
