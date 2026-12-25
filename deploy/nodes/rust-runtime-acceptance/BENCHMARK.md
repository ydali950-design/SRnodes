# 连接与传输对照

`benchmark.py` 在仅有 lo、没有外部路由的独立 Linux 网络命名空间内运行真实 SRnodes 与 Mihomo。使用同机 baseline、updated、updated、baseline 顺序，结果是包含客户端、Python echo 服务、调度和测试日志开销的整条合成链路表现；不代表公网带宽或 Rust 核心最大吞吐。

```sh
python3 benchmark.py --baseline /baseline-jz-node --updated /release-jz-node \
  --client /mihomo --output /results/benchmark-new
```

沿用 `run.py` 的隔离检查与随机测试账户/API，所有结果位于私有新目录。输入可执行文件须提前备妥；脚本不下载文件、不更改系统代理或外部网络。实际测试必须在远端隔离环境运行。

四种现有 profile 分别测量：

- 一次预热和16次新连接小包 echo。计时从 SOCKS 建连开始，到收到完整响应，保存原始样本及 p50/p95。
- 3次建立 SOCKS 后立即发送188416字节，保留即时大包路径，不加入目标接入等待。
- 16路同时发起连接及16KiB echo，逐项记录成功与失败。
- 目标接入后4MiB双向 echo；独立发送线程避免读写互等，发送端半关闭，验证全部内容。
- UDP echo、负载后健康、API协议/品牌及退出日志脱敏回归。

失败样本不会从结果中消失，也不会作为成功延迟纳入百分位。所有测量继续采集；任一测量、最终协议、脱敏或清理失败均导致退出1。`comparison.json` 保存完整四轮记录。各轮二进制和客户端 SHA256 可用于复核输入；私有配置、CA/私钥和原始日志不得发布。

该脚本不制造 DNS、黑洞地址或公网故障；这些场景由独立受控故障验收及连接调度测试覆盖。Python目标服务的 accept 队列、GIL 和事件写盘均可能影响并发与传输结果，比较报告须保留这一限制。
