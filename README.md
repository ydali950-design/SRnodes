# SR

SR 是 SSR 节点程序和中文管理菜单的统一名称，输入 `SR` 打开管理菜单；GitHub 仓库沿用 `SRnodes`。支持 Linux amd64 独立程序/systemd 与 Docker 部署。账户同步、协议处理、转发、计费和健康接口均由 Rust 实现；TLS 标准依赖内部可含 C/汇编，安装编排使用 Bash，完整卸载的进程监督和文件核验以及测试工具使用 Python3。

**当前为受控部署版本，正式替换旧节点尚未通过验收。** 即时大包测试仍观察到失败；已取得旧参考与 Rust 对同一异常流均拒绝的证据，但异常形成原因尚未确定。见 [已知限制](KNOWN_LIMITATIONS.md) 和 [验证记录](VALIDATION.md)。

## 拉取源码

本仓库公开，可直接通过 HTTPS 拉取，无需 GitHub 账号、Token 或 SSH 密钥：

```bash
git clone https://github.com/ydali950-design/SRnodes.git
cd SRnodes
```

部署入口也使用匿名 HTTPS 下载公开 Release，无需安装 GitHub CLI 或执行登录。

## 脚本部署

目标系统需要 Linux amd64、root、Bash 4.3+、curl 7.61+、系统 CA 证书、GNU tar/awk/coreutils、GNU diffutils（提供 cmp）和 util-linux（提供 flock）。拉取源码需要 Git。程序模式需要 systemd 235+；Docker 模式需要已安装且可用的本机 Docker Engine。脚本不安装这些依赖。

在 root 会话中一键执行，无参数默认独立程序/systemd 部署：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ydali950-design/SRnodes/refs/heads/main/deploy.sh)
```

Docker 部署在命令末尾加 `docker`。也可以克隆源码后执行：

```bash
umask 077
git clone https://github.com/ydali950-design/SRnodes.git /root/SRnodes
cd /root/SRnodes
bash ./deploy.sh
# 或：
bash ./deploy.sh docker
```

脚本默认匿名下载固定版本 `v0.1.8`，校验摘要和归档成员后安装。下载忽略 `.curlrc`，不使用 GitHub Token，仅允许 HTTPS 及 HTTPS 重定向，并限制超时和文件大小。默认终端流程询问站点 HTTPS 根地址、API key（输入可见）和节点 ID；也兼容三行私有 stdin。交互、stdin及profile模式不将密钥放进命令参数或环境。显式使用下面的 `--api-key` 模式时，密钥存在于初始命令参数中；安装器仍只通过stdin接收，不额外回显或写入日志。下载包保存在 `/root/srnodes-releases/` 下0700私有目录。包内包含静态程序、CA、Dockerfile 和安装脚本，无需编译或拉取基础镜像。

`v0.1.3` 增加批量添加菜单及安装器锁内只新增保护，使用 `v0.1.2` 已验收的 Rust 程序重新组包，安装包摘要会变化。程序内部 `--version` 仍显示 `0.1.1`，程序摘要保持 `f445f485ad7723e31254834b033675f1872ff52aafccb0b13efac303072b8146`；DNS 配置、TCP 竞争拨号和连接开销优化保持原有实现。在线一键入口以本仓库 `main` 的 `deploy.sh` 为准。

`v0.1.4` 优化中文菜单、统一程序更新入口并将交互密钥改为可见。管理脚本版本、安装包版本和程序内部版本分别显示；本次未改 Rust 程序或节点安装器，包内说明同步更新。

`v0.1.5` 将交互确认统一为 `[Y/n]`：回车或 y/yes 执行，n/no 取消，不区分大小写；其他输入重新提示。菜单按1–12单列顺序排列，0退出。输入支持退格、方向键和 Ctrl-U；EOF、Ctrl-C、TERM或超长输入直接取消，不进入默认执行。Rust 程序和节点安装器未修改。

`v0.1.8` 新增 `auth_aes128_sha1`，覆盖配置、普通监听、Host/Protocol 多用户、账户刷新及 TCP/UDP；保留 `auth_aes128_md5`。运行时源码为 `92f665e`，程序内部版本仍为 `0.1.1`，准确身份以 Release SHA256 为准。相关 Rust 测试303项通过，真实 Mihomo 两协议各38项通过；另完成一次保留原配置的生产 systemd 补装与短时运行核验。本次未完成新包 Docker 安装、长期负载及所有旧功能替代，验收失败历史和限制见 [VALIDATION.md](VALIDATION.md)。

`v0.1.7` 发布此前部署验证的 `b421080` 运行时与批量更新菜单：默认 IPv4 优先、另一地址族顺序回退；普通 TCP 复用限速等待与读缓冲，使用有界合并写入，下行仅按实际成功写入计费；新增脱敏诊断计数。未选择节点时统一更新全部节点及 SR 菜单。程序内部版本仍为 `0.1.1`，管理脚本为 `v0.1.6`，准确程序身份以 Release SHA256 为准。既有半关闭未通过项与性能结论边界见 [VALIDATION.md](VALIDATION.md) 和 [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)。

`v0.1.6` 更新 Rust 运行时的 PROXY protocol 配置与识别：缺省为 Auto，同一监听兼容普通流量和带头流量；显式 `false`/`true` 继续分别表示 Off/Required。首次不指定选项仍生成原三字段 JSON；升级不修改已有配置字节或配置摘要。已有明确关闭或严格模式的配置不会被切成 Auto。本版验收范围以新的验证记录为准，前述版本的结果不代表 Auto 已完成验收。

## SR 中文管理菜单

当前管理脚本为 `v0.1.8`：名称统一为 SR，退出置顶，1–12按节点操作、安装更新、卸载分组；节点状态与配置路径分行显示。仅更新菜单不改变现有服务名、配置路径或节点程序的内部版本协议。

通过最新 `deploy.sh` 安装成功后，在 root 终端输入：

```bash
SR
```

菜单和安装提示均为中文。可按节点 ID 查看状态与最近日志、启动、停止、重启、新增独立程序或 Docker 节点，以及更新选定节点。停止、重启和卸载会显示目标并再次确认。新增和更新复用原安装器，不自动切换部署模式。程序原始日志保留原文。

首页按功能分组，并显示管理脚本版本、节点摘要与配置路径。状态查询有总时限，读取失败显示未知；不因查看状态而启动节点。程序内部版本来自已核验程序的 `--version`，停止的 Docker 实例不为读取版本而启动。

**10. 更新程序** 已选择节点时，使用官方当前发布版更新该节点和 `SR` 管理脚本，沿用受保护的配置和部署模式；成功后启动该节点、启用自启动，其他实例保持不变。未选择节点时，更新全部已安装的受管节点，保留每个节点的运行/停止状态、自启动或 Docker 重启策略，以及配置和 DNS；精确确认已经卸载的节点跳过，不重新安装。

全部节点更新只下载一次安装包，逐节点调用安装器完成检查、切换及失败回滚。遇到失败或取消立即停止后续节点，已成功的节点保留更新结果，并汇总成功、失败、跳过和未执行。全部节点成功处理后才更新管理脚本；没有节点时仅更新管理脚本。批量入口为 `bash ./deploy.sh --update-all`，要求安装包明确支持该能力；旧 `v0.1.6` 包不支持，当前源码在任何节点修改前拒绝旧包，不自动退回普通重装。`v0.1.7` 发布包已包含所需安装器，在线入口当前使用 `v0.1.8`，沿用该安装器能力。

更新成功后退出旧菜单，重新输入 `SR` 使用新版界面。已有旧菜单可先执行 `bash ./deploy.sh --install-manager` 更新管理入口，不重新配置或重启节点；仅更新管理脚本不能补齐旧发布包缺少的批量更新能力，仍须使用包含新安装器的完整交付包。

选择 **9. 批量添加节点**，再选择独立程序或 Docker。站点地址和可见输入的 API key 各填写一次，然后输入节点 ID，例如 `17 18,19`。列表支持空格和英文逗号，按首次出现顺序去重，每批最多100个不同节点；不支持区间、前导零或超出1至2147483647的ID。确认列表后，整批只下载、校验一次安装包，逐个安装，并分别列出成功、失败、跳过和未执行的ID。

批量操作只创建新节点。安装器在持有部署锁时检查真实节点ID对应的配置路径；已有配置、已卸载保留目录或首次失败残留均跳过，不更新、不覆盖。跳过不代表该节点健康。普通失败会继续下一项；Ctrl-C或终止信号会停止后续任务，保留当前安装器原有清理/回滚保护。首次失败的配置仍按原规则保留，修正原因后可用普通新增流程及相同输入重试。

也可在交互终端从源码目录运行 `bash ./deploy.sh program --batch-add` 或 `bash ./deploy.sh docker --batch-add`。批量入口使用当前默认发布和默认监听配置，不能混用 `--version`、`--node-id`、`--replace-legacy` 或监听/PROXY参数；需要单独监听设置的节点继续逐个添加。多个实例仍需使用互不冲突的站点端口。

**11. 卸载当前节点（保留配置和日志）** 只处理所选节点；独立程序移除服务注册，保留配置、程序版本和日志，Docker 容器停止后改名备份并关闭自动重启，以保留容器日志。

**12. 完整卸载所有节点和 SR** 不受当前选择影响。确认后停止全部受管节点，删除已核验的服务、程序版本、配置、备份和Docker容器，最后移除SR管理命令。自动化入口为 `SR 完整卸载 确认`。执行前会核验全部资源归属；异常或失败不会报告全部卸载成功。

完整卸载需要Python3，保留并发保护所需的锁文件及运行目录，不清空系统共享journal，不按名称删除没有受管清单的下载包，不删除共享或旧后端镜像。配置使用非默认`RUNTIME_DIR`时会在停止节点前拒绝自动清理。旧命令 `SR 卸载管理命令 确认` 继续只移除管理命令，便于兼容已有自动化。

已有节点只补装管理命令，在源码目录运行 `bash ./deploy.sh --install-manager`；不重新填写站点或密钥，不重装节点。没有源码目录时，可用 GitHub 官方 API 下载后执行：

```bash
(f=$(mktemp /root/srnodes-deploy.XXXXXXXX) && trap 'rm -f -- "$f"' EXIT && curl -qfsSL --retry 3 --connect-timeout 15 --max-time 60 --proto '=https' --proto-redir '=https' -H 'Accept: application/vnd.github.raw+json' -o "$f" 'https://api.github.com/repos/ydali950-design/SRnodes/contents/deploy.sh?ref=main' && bash "$f" --install-manager)
```

管理脚本按固定 Git 提交和 SHA256 校验，注册到 `/usr/local/bin/SR`；已有其他同名命令会拒绝覆盖。原安装包不包含此管理命令；离线包用户可用上面的补装入口。

升级已有实例只传节点 ID，沿用受保护的已有配置：

```bash
bash ./deploy.sh program --node-id 17
bash ./deploy.sh docker --node-id 18
```

如需预先填写站点和 key，下载后的私有包内仍保留 `configured-install.sh`。仅填写顶部 `SITE_URL`、`WEBAPI_TOKEN`、`NODE_ID`，文件保持 root:root/0600，然后执行 `bash ./configured-install.sh program` 或 `docker`；不要填写仓库中的模板。

## 命令直接填写API地址和密钥

在同一条命令中填写站点HTTPS根地址和API密钥。单个节点部署只再询问节点ID：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ydali950-design/SRnodes/refs/heads/main/deploy.sh) program --api-url 'https://你的站点地址' --api-key '你的API密钥'
```

批量新增只再询问节点列表和执行确认：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ydali950-design/SRnodes/refs/heads/main/deploy.sh) program --api-url 'https://你的站点地址' --api-key '你的API密钥' --batch-add
```

节点列表示例为 `17 18 19`，单个编号也可使用批量入口。已有节点按批量流程跳过。Docker部署将 `program` 改为 `docker`。这两个参数必须配对，不能与 `--profile`、`--node-id` 或管理操作组合；需要交互终端输入编号，非交互流程仍使用原三行私有stdin。

这是明确选择的明文命令参数方式：本次外层Bash进程参数包含密钥，启用Shell历史记录时也会保存。脚本的 `shift`/`unset` 不能保证清除初始进程参数或历史。脚本不额外回显密钥、不将其传给安装器参数或环境，也不创建凭据profile文件。

## 固定部署凭据

需要偶尔快速新增节点或批量新增节点时，可以把站点地址和 API key 保存到 root 私有文件。保存命令只在当前终端读取一次，文件要求由 root 拥有、权限 `0600`，目录不能被其他用户写入：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ydali950-design/SRnodes/refs/heads/main/deploy.sh) \
  --save-profile /root/srnodes-deploy-profile
```

以后新增单个节点时：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ydali950-design/SRnodes/refs/heads/main/deploy.sh) \
  program --profile /root/srnodes-deploy-profile
```

脚本只询问节点 ID，节点 ID 仍由本次操作单独输入。批量新增时：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ydali950-design/SRnodes/refs/heads/main/deploy.sh) \
  program --batch-add --profile /root/srnodes-deploy-profile
```

批量流程只询问节点 ID 列表和执行确认。Docker 将 `program` 替换为 `docker`。`--profile` 必须显式指定，不会自动读取固定凭据；这样普通部署不会误用保存的站点或密钥。配置文件只允许以下两行，不能增加字段：

```text
WEBAPI_URL=https://你的站点地址
WEBAPI_TOKEN=你的API密钥
```

密钥只在首次输入时可见，复用时不回显，也不放进命令参数、环境变量或 Git。文件缺失、权限异常、软/硬链接、重复/额外字段、空值、ASCII 控制字节、超过4096字节的值和非 `https://` 前缀会在下载前拒绝。完整 URL、UTF-8及Unicode控制字符由原 Rust 安装器继续校验；文件不会作为 Shell 脚本执行。已有节点更新仍使用 `--node-id` 的原有语义。

更换固定地址或密钥时，重新执行保存命令。保存会原子替换合法的既有凭据文件；不覆盖其他类型的私有文件。Ctrl-C/TERM取消时清理本次临时文件，保留原凭据。非交互部署继续使用原三行私有标准输入；`--profile` 不与 `--node-id`、`--update-all`、`--install-manager` 组合。

## 多实例与来源 IP

不同节点 ID隔离配置、服务/容器、版本目录和控制端点。站点下发的用户端口保持不变；Docker 使用 host 网络，所以多实例需使用不同端口或不同本机绑定 IP。以下同机转发示例需分别输入不同节点 ID：

```bash
bash ./deploy.sh program --bind-ipv4 127.0.0.2 --bind-ipv6 off --proxy-protocol required
bash ./deploy.sh docker --bind-ipv4 127.0.0.3 --bind-ipv6 off --proxy-protocol required
```

PROXY protocol 默认 Auto：省略 `PROXY_PROTOCOL` 或设为精确字符串 `"auto"`，同一监听兼容普通 SSR 流量、TCP v1/v2 头和原生 UDP v2 DGRAM 头。可显式使用 `--proxy-protocol off|auto|required`；`off` 写入旧 JSON `false`，`required` 写入旧 JSON `true`。Required 要求每次连接/每个 UDP 请求带对应头；Off 不解析 PROXY 头。Auto 识别完整 PROXY 签名后，格式错误、截断或不支持的头直接拒绝，不降级为普通流量；UDP v1 头不支持。

按维护者确认不设上游白名单，声明 IP可能伪造；SSR账户认证仍独立执行，未认证流量不归属其他用户，PROXY头不计入上传流量。当前不支持 v2 CRC32C TLV，收到该项会拒绝。

UDP响应返回实际传输对端，不带反向PROXY头。上游必须维护返回流量映射，通常每客户端使用独立上游UDP socket；不能直接复用一个上游socket并依赖响应中的PROXY头分流。

首次预检失败会保留私有配置；相同输入可重试，不能直接覆盖已有受管配置。首次监听/PROXY参数不能与 `--node-id` 混用。完整配置、离线包、升级、回滚与旧容器迁移规则见 [部署说明](deploy/nodes/rust-deploy/README.md)。

## 从源码构建

```bash
cargo build --release --locked --manifest-path deploy/nodes/rust-runtime/Cargo.toml
```

静态 Linux amd64 构建需要 `x86_64-unknown-linux-musl` target 与 musl-gcc：

```bash
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
cargo build --release --locked --target x86_64-unknown-linux-musl \
  --manifest-path deploy/nodes/rust-runtime/Cargo.toml
```

重建可部署包见 [组包说明](deploy/nodes/rust-deploy/BUILD.md)。源码中的测试会创建合成 API、用户和凭据；只在独立测试环境执行，不要对生产配置运行。

## 协议、计量与许可

支持范围见 [运行时说明](deploy/nodes/rust-runtime/README.md)。上传只计成功写向目标的字节，未认证流量不归属其他用户；普通流量上报无序号、确认机制或持久重试队列，失败不自动重放。

本仓库保留适配模块的 LICENSE/NOTICE 与 Cargo.lock，见 [许可证说明](LICENSES.md)。不包含站点、客户端源码、原项目历史、真实配置或诊断日志。
