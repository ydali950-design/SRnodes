# CLI 系统 DNS 阻塞回归

本驱动只供主任务在授权远端 Linux 测试机运行。它不是产品功能，也不执行真实站点请求。只用 Python 3 标准库，外部命令需要 `ip`、`chroot`；隔离准备还需要 `unshare`、`mount`。

## 固定验收

每项都启动独立的 CLI 子进程。收到固定合成测试域名的真实 A/AAAA DNS 查询后才进入断言；没有查询命中就是失败。

| 阶段 | 动作 | 必须观察到的结果 |
| --- | --- | --- |
| `before_sigterm` | 旧版收到 DNS 查询后发送 SIGTERM | API 已输出 `api_request_cancelled`，但进程在其后 2 秒仍未退出，复现 runtime shutdown 阻塞 |
| `after_sigterm` | 新版收到 DNS 查询后发送 SIGTERM | 2 秒内正常退出 1，原因 `api_request_cancelled` |
| `after_sigint` | 新版收到 DNS 查询后发送 SIGINT | 2 秒内正常退出 1，原因 `api_request_cancelled` |
| `after_timeout` | 新版收到 DNS 查询后不发信号 | 从启动算起 13 秒内退出 1，原因 `api_request_timeout`；产品请求期限为 10 秒 |

总预算 45 秒，其中最后 2 秒留作清理。单项等待 DNS 命中的上限是 5 秒。旧版阻塞检查完成后仅杀死并回收本驱动持有的子进程；失败、超时和正常退出都关闭管道、selector 和 UDP socket。不按进程名查找或终止进程。

## 隔离准备与命令

主任务先准备独立 rootfs 和两个已验证可执行的二进制；rootfs 中需要对应动态库、系统解析配置和产品初始化所需的证书环境。下列两个二进制位置是 chroot **内部路径**，不是宿主路径：

- 旧版：`/tmp/jz-node-api-before-shutdown-fix`
- 新版：`/build/phase1/debug/jz-node-api`

下面命令中的前三个参数必须替换为主任务已经确认的**绝对实际路径**：专用 rootfs、驱动脚本、专用 resolver 文件。rootfs 不可为 `/`；rootfs 内的 `proc` 目录及 `etc/resolv.conf` 普通挂载目标须已准备好。专用 resolver 文件内容必须精确为：

```text
nameserver 127.0.0.1
options timeout:30 attempts:2
```

文件以换行结束。不要改宿主 `/etc/resolv.conf`。主任务先在工作目录创建上述专用文件，再在新 namespace 内 bind mount 到独立 rootfs 的目标。

```sh
unshare --mount --pid --net --fork --propagation private \
  sh -eu -c '
    fixture_rootfs=$1
    fixture_driver=$2
    fixture_resolver=$3
    test "$fixture_rootfs" != /
    test -d "$fixture_rootfs/proc"
    test -f "$fixture_rootfs/etc/resolv.conf"
    test ! -L "$fixture_rootfs/etc/resolv.conf"
    ip link set lo up
    mount -t proc proc "$fixture_rootfs/proc"
    mount --bind "$fixture_resolver" "$fixture_rootfs/etc/resolv.conf"
    export JZ_DNS_ISOLATED_FIXTURE=1
    exec python3 "$fixture_driver" \
      --rootfs "$fixture_rootfs" \
      --before-binary /tmp/jz-node-api-before-shutdown-fix \
      --after-binary /build/phase1/debug/jz-node-api
  ' dns-cli-fixture \
  /ABSOLUTE/DEDICATED/ROOTFS \
  /ABSOLUTE/PATH/dns_cli_isolated.py \
  /ABSOLUTE/PATH/fixture-resolv.conf
```

上面的 namespace、挂载动作由主任务执行并保留边界证据；脚本本身不创建 namespace、不改网络配置、不挂载文件、不写 rootfs。独立 PID namespace 内不能靠比较 `/proc/self/ns/net` 与 `/proc/1/ns/net` 判断网络隔离，因为 PID 1 本身就在该 namespace。

驱动在监听 UDP 53 之前检查：

1. Linux/root 与显式 `JZ_DNS_ISOLATED_FIXTURE=1` 标记。
2. `ip -j address show` 只存在 `lo`，带 `UP`、`LOOPBACK` 标志。
3. `ip -j -4 route show table main` 和 IPv6 对应查询都为空。回环接口的 local 表路由不属于外部可达路由。
4. rootfs 及内部二进制路径为绝对路径、不含 `..`；解析后的实际目标仍在 rootfs 下且二进制可执行。指向 rootfs 外的符号链接拒绝执行。
5. rootfs 的 resolver 文件与上述固定内容完全一致。

显式标记不是 namespace 身份证明；必须同时保留主任务的 `unshare` 执行记录和上述现场核验结果。不要只设置标记就在普通网络环境中运行。

驱动监听本 namespace 的 `127.0.0.1:53` UDP，只接收、不回复。每项结束先回收旧子进程，再排空 socket 中的旧报文，随后才启动下一项；不会把上一项查询累计成下一项命中。固定 DNS 名只用于测试协议核对，不触发任何公共 DNS 或真实 API。

CLI 通过 `chroot ROOTFS BINARY check-api` 直接启动，环境清空后只有三个固定合成值：`WEBAPI_URL=https://resolver-fixture.invalid`、`WEBAPI_TOKEN=dns-cli-synthetic-private-key`、`NODE_ID=17`。不继承代理环境或正式配置，也不传入测试标记。

## 输出与验证边界

标准输出只有一份 JSON，包含阶段、耗时、DNS 命中数量、退出状态和固定错误类别；不输出域名、IP、Token、DNS 包、命令路径或 CLI 原始输出。原始 stdout/stderr 仅保存在有界内存中，用于检查退出原因、固定日志格式和脱敏，随后释放。任何单项失败都会令整次退出 1；不会跳过失败后输出通过。

此次提交只允许静态编译检查，不在开发机执行驱动：

```sh
python3 -c 'from pathlib import Path; p=Path("deploy/nodes/rust-api/tests/dns_cli_isolated.py"); compile(p.read_bytes(), str(p), "exec"); print("syntax_ok")'
```

主任务已完成四项远端验收，每项观察到2个真实DNS查询：旧版SIGTERM后2001ms仍阻塞；修正后SIGTERM/SIGINT等待均为252ms，退出码1且原因正确；自然超时从启动起10289ms退出1，原因为 `api_request_timeout`。四项总耗时13009ms。namespace只有回环、主路由表为空；退出后无残留测试挂载/进程，rootfs resolver摘要恢复，宿主包和原有监听服务保持基线。Python脚本语法检查通过，本机未运行驱动或产品测试。

覆盖范围仅为 Linux 隔离环境下真实系统 DNS 等待导致的 CLI 取消/超时退出。没有覆盖 macOS/Windows 系统解析器、真实校园网络、真实 API 可用性、SSR 数据面或常驻节点服务。不能把受控 DNS 不回复测试表述为生产环境已经验证。
