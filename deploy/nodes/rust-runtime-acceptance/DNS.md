# DNS.toml 真实路径验收

两个脚本复用同目录 `run.py` 的 `Fixture`、真实 jz-node 与 Mihomo，使用随机测试账户、回环 HTTPS API 和真实 TCP echo，不连接站点或公网。Python只用于验收，不进入生产程序。当前新增脚本仅完成静态检查，运行结果以远端私有结果目录为准。

## 环境

必须由外层执行者先建立仅有lo、无外网路由的Linux网络命名空间，并启用lo。脚本会在启动测试监听前使用原夹具严格核验 `/proc/net/dev`、IPv4和IPv6路由，不自行修改主机网络。

需要root、Python3.9+、OpenSSL、已备妥的真实Mihomo与jz-node；无pip依赖。输出目录必须全新，祖先为root所有、无符号链接、无组/其他用户写权限。输出目录0700、文件0600，包含合成凭据和测试私钥，不能提交Git或直接公开。

`dns_compare.py` 还需要当前隔离命名空间内创建AF_PACKET套接字的能力。它从隔离合成流量读取最多160字节报文前缀，该前缀可能含包头后的数据；结果仅保留校验IPv4/TCP头后的去重SYN计数，不保存pcap、报文前缀、载荷、加密记录或原始地址。内核丢包使取证失败。

## 功能验收

在已隔离的环境内执行，路径替换为本次已验证的真实文件：

```bash
python3 /root/source/deploy/nodes/rust-runtime-acceptance/dns_check.py \
  --binary /root/artifacts/jz-node \
  --client /root/tools/mihomo \
  --output /root/results/dns-sidecar-new
```

测试启动两个受控UDP DNS监听：`127.0.0.2:53`、`127.0.0.3:53`。仅对预声明的测试域名回答，A记录为`127.0.0.1`，AAAA为空NOERROR，不转发任何查询。JSON的`DNS1`、`DNS2`指向其他回环地址，`DNS.toml`先选择第一个DNS。经Mihomo SOCKS5域名CONNECT、真实SSR连接，到达echo目标后比较原字节；必须在指定DNS实际记录到A查询。

随后只改DNS文件并重启本轮Rust进程，Mihomo PID保持不变。使用新的测试域名，必须由第二DNS收到查询，第一DNS不能收到这一阶段查询；因此不能用旧DNS缓存冒充生效。

保持新进程健康时，将DNS文件写为非法IP。`run`、`check`必须在配置阶段按准确错误码拒绝，不能把重复实例锁冲突当成DNS拒绝；`identity`保持准确两行响应，`health`仍正常。最后恢复DNS文件并执行真实`check`，核验原JSON未被改动。

结果在 `result.json`、`events.jsonl`、各命令日志中；任何失败非零退出。清理只停止本次记录的进程和监听，恢复测试中写坏的DNS文件，检查API契约、品牌UA和日志脱敏。凭据脱敏覆盖全部夹具日志；测试域名及`127.0.0.2/.3/.4/.5`只检查Rust的`runtime*.stderr.log`，Mihomo自行记录测试域名不算服务端泄漏。SIGTERM和SIGINT进入清理；SIGKILL无法执行清理。

## 可选旧新对照

```bash
python3 /root/source/deploy/nodes/rust-runtime-acceptance/dns_compare.py \
  --binary /root/artifacts/jz-node-new \
  --baseline /root/artifacts/jz-node-old \
  --client /root/tools/mihomo \
  --output /root/results/dns-connect-comparison-new
```

`--baseline`可省略，此时只运行新版故障路径。基线仅通过JSON配置受控DNS，不调用基线没有的`dns-init`；新版DNS文件与JSON给出相同地址，保证有效DNS条件一致。

| 场景 | 故障证明和记录 |
| --- | --- |
| 第一个A地址阻塞 | DNS按顺序返回`127.0.0.2`、`127.0.0.1`，端口相同。前者`listen(0)`并保留1条已完成连接，额外250ms连接必须真实超时；不满足就判定夹具失败。随后才开始SYN头采集，排除直接探测的干扰，必须看到本轮实际业务对坏地址发送SYN。记录首个完整echo耗时或实际错误。 |
| AAAA无应答 | 必须先证明IPv6能力探测与运行时相同。受控DNS对AAAA不答，对A正常回答。基线必须实际发出AAAA；新版必须实际发A并成功echo，记录两种查询数及0条AAAA应答。新版可能在快速A成功后取消AAAA，所以不强行要求新版发出AAAA。 |

客户端所有socket统一12秒超时；结果标记 `client_socket_timed_out`，不把它倒推为运行时10秒连接超时。旧版echo失败是比较数据，不隐藏失败、不当成旧版通过；新版echo失败、故障未命中、取证丢包或清理失败均使命令失败。每个场景每个版本只有1次样本，不作为统计性能结论。

`comparison.json` 汇总各轮的 `comparison`、固定失败阶段、程序SHA、DNS查询数和清理结果。场景证明仅针对受控lo故障注入，不能说明公网现网变慢的根因，也不代表所有DNS服务、TCP回退、DoH/DoT或系统重启均通过。

SOCKS5域名请求按 [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928) 构造；DNS报文按 [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) 解析。阻塞队列依据项目 `rust-runtime-tcp/src/diagnostic_tests.rs` 中现有真实Linux队列验收，并增加本次实测超时前置条件。SYN计数沿用 `diagnose.py` 的Linux常量和IPv4/TCP字段位置，检查总长度、IP/TCP头长和分片标志。
