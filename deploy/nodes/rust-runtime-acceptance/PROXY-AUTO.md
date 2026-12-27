# PROXY protocol 兼容模式验收

`proxy_auto.py` 复用 `proxy_multi.py` 和 `run.py` 的真实 Mihomo、合成 HTTPS API、TCP/UDP echo、私有输出与精确进程清理。只在主任务准备的 Linux 隔离 rootfs/网络命名空间运行，不连接生产站点，不修改宿主网络或运行配置。

## 执行

```sh
python3 deploy/nodes/rust-runtime-acceptance/proxy_auto.py \
  --binary /root/artifacts/jz-node \
  --client /root/tools/mihomo \
  --output /root/results/proxy-auto-new
```

三个路径须替换为已验证的实际绝对路径。运行依赖和权限要求与 `PROXY-MULTI.md` 一致；输出目录须不存在。不得提交输出内的随机凭据、私钥、日志或运行配置。

## 计划与进度

1. 读取既有 Fixture、真实 API 字段、计费和清理接口：完成。
2. 实现缺省与显式 `"auto"` 两组、同端口混合连接与畸形头拒绝验收：完成。
3. 本机仅 AST 与 `git diff --check` 静态检查：通过，不导入或运行夹具。
4. 在授权远端隔离环境执行最终 `51a28c8` 验收脚本：50项通过，进程均正常退出，清理无错误。程序由 `49d90ae` 构建，两次提交之间没有产品代码变化。

最终一轮包含4份 `malformed_probes`，缺省/显式 Auto 的 v1/v2 组均记录 TCP、UDP 各一次实际转发、零转发器错误、拒绝结果，以及后续新增 TCP `proxy_header` 拒绝汇总与零目标/计费增量。原先一轮曾在显式 Auto 的畸形 v1 探测处超时；旧记录不足以确认底层原因，未将其判为已定位。增强取证后完整重跑通过，原失败记录保留。

## 已确认接口

- 在线来源接口为 `/mod_mu/users/aliveip`，请求根字段为 `data`，行字段为 `ip`、`user_id`。复用原处理器校验后，只记录合成来源是否匹配及固定类别，避免保存任意传入地址。
- 流量复用既有 `traffic_total("u")` 与 `target_total()`；Mihomo 负责真实 SSR，Python 转发器只添加头。
- 缺省字段和字符串 `"auto"` 分别运行；显式布尔 `false`/`true` 留在 `proxy_multi.py` 验收。

## 覆盖与证据

- 每种构型独立运行一个节点，以同一用户、同一监听地址及端口接受普通直连、PROXY TCP v1/v2 和 UDP v2。两轮交替次序包含直连后带头、带头后直连；另两轮用线程屏障同时发起六路 TCP/UDP 任务。每路都通过真实 Mihomo，返回内容必须逐字节一致。
- TCP v1 由既有转发器分两次发送，TCP v2 与第一段 SSR 数据一起发送；UDP v2 每包封装，回复仍须正确返回客户端。普通直连不经过 Python 转发器。
- 各项顺序测试分别确认 TCP/UDP 来源上报。并发测试同时核验三类来源。证据仅记录 `direct`、`v1`、`v2` 固定类别；未知来源使检查失败。
- 每轮上传上报增量精确等于本轮 payload 长度，目标 TCP 和 UDP 接收增量也分别精确相等。最终上传总额等于目标实际接收总额；PROXY 头不会进入上传计费。
- 保留普通直连和 PROXY v2 两条真实 TCP 连接；每轮交替、并发和拒绝测试之后继续 echo，核验原进程与健康状态。
- 完整 v1 前缀后无效地址、完整 v2 签名后无效版本/命令均被拒绝；真实合法 SSR 数据附在头后，不得回退为普通流量。TCP 必须产生新增 `stage=proxy_header outcome=failure reason=runtime_proxy_header_invalid` 汇总证据。UDP 同时覆盖不支持的 v1 前缀和畸形 v2。拒绝前后目标字节、上传/下载计费和在线来源均不得增加。
- 畸形头探测在等待诊断汇总之前持久化 `malformed_probes`：每种传输的异常类型、白名单内固定失败码、耗时、转发计数、转发器固定错误类别、关闭前后的安全计数快照和在线记录数量。TCP/UDP 转发计数必须均大于零，未实际命中注入即失败；本地 SOCKS 或传输错误本身不能算节点拒绝成功。所有原有计费、来源、拒绝和保持连接断言继续执行。
- 运行前后配置原始字节保持一致；结果保存配置摘要及字段是否存在，明确区别缺省兼容与显式兼容。
- 复用既有 API 契约、品牌 UA、日志脱敏和精确进程清理；结果及执行边界与 `PROXY-MULTI.md` 一致。

静态检查命令：

```sh
python3 -c 'import ast,pathlib; [ast.parse(p.read_text(encoding="utf-8"),filename=str(p)) for p in [pathlib.Path("deploy/nodes/rust-runtime-acceptance/proxy_auto.py"),pathlib.Path("deploy/nodes/rust-runtime-acceptance/proxy_multi.py")]]'
git diff --check
```

## 边界

此夹具验证受控 IPv4 回环环境的直接程序运行，不代表生产网络、IPv6、systemd/Docker 升级、任意上游 UDP 复用约定全部验证。低速率、取消、完整分片和超时预算由主任务的产品单元测试与专项验收覆盖。接受 PROXY 来源可能被伪造的边界保持不变。
