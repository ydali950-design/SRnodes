# PROXY protocol 与多实例隔离验收

`proxy_multi.py` 是独立 Python 标准库验收入口，复用同目录 `run.py` 的 HTTPS API、真实 Mihomo、TCP/UDP echo、私有文件与精确进程清理。Python 转发器仅对真实 SSR 流量添加 PROXY 头，不实现 SSR、不修改生产配置，不进入运行包。

## 执行

要求主任务预先准备 Linux 隔离 rootfs/网络命名空间，仅有 `lo`，没有外网路由。需要已构建的 `jz-node`、真实 Mihomo、Python3、OpenSSL；不下载依赖，不改变宿主 DNS、iptables、系统 CA 或全局服务。本机开发仅允许静态解析，不在本机运行此夹具。

```sh
python3 deploy/nodes/rust-runtime-acceptance/proxy_multi.py \
  --binary /root/artifacts/jz-node \
  --client /root/tools/mihomo \
  --output /root/results/proxy-multi-new
```

三个路径须替换为已验证的实际绝对路径。输出目录必须不存在，其父目录权限受检查。所有结果为0700目录、0600文件。夹具产生的随机凭据、私钥、客户端配置和日志只在该私有输出目录中使用，不能提交仓库。

## 覆盖

- 节点901/902绑定不同回环地址，使用相同的两组用户监听端口，同时进行真实 TCP/UDP echo。共用同一个 `RUNTIME_DIR`，以不同节点ID隔离控制锁与套接字；配置和进程分别管理。
- TCP分别由测试转发器发送v1和v2头。v1分两次写入，v2与首段SSR数据一起写入；协议解析器单元测试另行证明完整分片/边界覆盖。
- 原生UDP每个数据报附v2头，返回数据无PROXY头，并实际通过转发器返回Mihomo。转发器为每个客户端传输端点使用独立UDP上游socket，不声称验证可复用同一上游socket的任意UDP响应分流。
- HTTPS `/mod_mu/users/aliveip` 成功收体且通过既有字段校验后，分别确认TCP和UDP报告中的 `user_id` 与合成声明IP相符。结果只保存是否匹配，不打印任意传入地址。
- 缺失或畸形头：真实Mihomo提供合法SSR流量，转发器删除/损坏PROXY头；TCP/UDP失败，目标字节、上传/下载上报和在线IP均不得增加。已有健康连接继续echo。
- 节点903尝试绑定901的同一地址/端口，必须实际记录 `transport_io_AddrInUse`，健康状态保持未就绪/零监听；901和902的原进程及连接保持工作。
- 停止901后，902原TCP连接、新TCP连接、UDP、健康端点及PID保持正常。
- 节点904显式设置 `PROXY_PROTOCOL: false`，验证关闭PROXY解析后的直连TCP/UDP和实际socket来源IP上报。901/902继续显式设置 `true`，验证必需头模式；省略字段及字符串 `"auto"` 的兼容模式由 `proxy_auto.py` 独立覆盖。
- v1/v2 TCP各自独立会话前后，上传上报增量、目标实际接收增量与固定payload长度三者精确相等；成功运行的节点最终累计上传上报也精确等于目标收到的TCP/UDP字节，PROXY头不进入上传计费。
- 全部请求继续验证真实节点ID查询、品牌UA、普通流量字段；检查日志不含本次随机密钥、站点URL、代理口令或响应哨兵。

测试节点均使用独立的 `run.py` 模块实例。既有 `ApiHandler` 的info路由固定为901，新入口先核验真实 `/mod_mu/nodes/ID/info` 路径，再仅为父夹具内部复用映射到901。原始路径另记 `wire_request`；每个模块的 `NODE_ID` 分别设置，查询参数仍由原处理器严格校验。生产程序发出的请求未重写。

## 结果和边界

根 `result.json` 保存检查结果、进程退出状态、清理状态和程序摘要；`node-ID/` 保存各自夹具的私有证据。控制台只输出固定通过/失败状态。异常不会把路径、HTTP正文或任意异常文本输出到公开结果。

清理只停止本次登记的进程与转发器。已有Fixture清理各实例资源，共用临时控制目录在全部本次进程退出后再核验dev/inode并移除；不使用进程名杀进程、不删既有部署目录、不操作systemd或Docker服务。失败现场保留供主任务读取，清理失败使整体失败。

此脚本只验收直接程序运行，不证明systemd/Docker双实例安装、升级、回滚或重启已通过。现有 `rust-deploy/tests/run.py` 继续覆盖真实单实例安装；双实例安装需另行执行。也不证明所有转发器的UDP封装约定、IPv6端到端转发或即时大包问题已经解决。PROXY来源允许伪造的边界保持不变。

## 本任务计划与验证记录

1. 读取已有Fixture、部署测试、API精确字段与清理逻辑：完成。
2. 独立实现转发和多实例验收，不改已有文件：完成。
3. 本机AST/编译静态检查与diff检查：通过；未导入模块、运行夹具或连接测试机。
4. Linux隔离机运行与结果核验：由主任务执行，未以代码完成替代实际验收。
