# Rust 节点部署源码

面向 Linux amd64 的自包含程序包部署入口，支持 systemd 程序和本机构建的 scratch Docker 镜像。业务运行、配置验证、HTTPS API、健康端点均由 Rust 程序实现；安装编排使用 Bash，生产镜像没有 Python 或 shell。

仓库中的 `deploy/nodes/rust-deploy/` 是部署源码目录；二进制安装包由组包流程另行生成。本说明和 [组包说明](BUILD.md) 同时随包提供，实际版本、产物路径、摘要和验收结果以该次交付的外层报告为准。

组包脚本位于源码仓库 `deploy/nodes/rust-deploy/build-bundle.sh`；验收矩阵、自动化验收脚本及其说明分别位于源码仓库 `deploy/nodes/rust-deploy/tests/acceptance.md`、`deploy/nodes/rust-deploy/tests/run.py`、`deploy/nodes/rust-deploy/tests/README.md`。这些脚本和 `tests/` 目录不进入二进制安装包，验收矩阵列出的项目也不等于已经全部通过。

## GitHub 一键下载部署

仓库根目录 `deploy.sh` 是公开 Release 的匿名 HTTPS 下载入口，默认固定发布 `v0.1.7`，仓库固定为 `ydali950-design/SRnodes`。它使用 curl，不需要 GitHub CLI、GitHub 登录或 Token；不接受 Token 参数，也不要把 Token 填入脚本。v0.1.7 发布 b421080 运行时和保留节点状态的批量更新安装器，兼容原 Auto、中文菜单和 Y/n 交互。准确源码和程序身份以 Release 的提交及SHA256为准。旧版本验证记录保持其原有范围，不能作为本版 Auto 的验收结果。

无参数默认独立程序/systemd 部署，在 root 会话执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ydali950-design/SRnodes/main/deploy.sh)
```

Docker 部署在命令末尾加 `docker`。需要其他选项时，继续显式指定 `program` 或 `docker`。也可以克隆源码后执行：

```bash
# 在 root 会话中执行，无需 GitHub 登录。
umask 077
git clone https://github.com/ydali950-design/SRnodes.git /root/SRnodes
cd /root/SRnodes
bash ./deploy.sh
# 或部署 Docker 实例：
bash ./deploy.sh docker
```

交互确认统一使用 `[Y/n]`：回车或 y/yes 执行，n/no 取消，不区分大小写；其他输入重新提示。EOF、中断和超长输入不会执行。SR管理脚本v0.1.8将0退出置顶，1–12按节点操作、安装更新、卸载分组单列排列；节点状态和配置路径分行。中文输入标签单独一行，下一行 `> ` 接受输入，支持退格、方向键和 Ctrl-U；UTF-8和Tab字节保留，Tab不触发文件补全。

终端运行时会依次询问 HTTPS 站点根地址、可见输入的 API key 和节点 ID；非终端运行时沿用下面的三行私有标准输入且不回显密钥。密钥仅在交互输入时显示，不额外写入日志、命令参数或环境。`--node-id ID` 升级已有实例不会询问凭据；其他首次设置不能与 `--node-id` 混用。

最新下载入口会在安装前下载固定提交的中文管理脚本、验证 SHA256 和注册路径，节点安装成功后才注册 `/usr/local/bin/SR`。输入 `SR` 打开中文交互菜单，按节点 ID 管理程序和 Docker 实例；可查看状态、启停、重启、最近日志、新增和更新节点。已有节点可单独执行 `bash ./deploy.sh --install-manager`，只安装管理入口，不重新配置或重启节点。

菜单首页分组显示功能、管理脚本版本及节点摘要；状态读取有总时限，异常显示未知。**10. 更新程序** 已选择节点时更新该节点及 SR 管理脚本，保留配置与部署模式，成功后启动当前节点并启用自启动。未选择节点时更新全部已安装受管节点，保留运行/停止、自启动或 Docker 重启策略、配置及 DNS；只有精确卸载标记与后台确实不存在同时成立才跳过。成功后退出旧菜单，重新运行 `SR`。程序内部版本来自实际程序输出，不用安装包版本代替；停止的 Docker 节点不为读取版本而启动。

`bash ./deploy.sh --update-all` 下载一次安装包并复用同一 bundle。管理器发现时保存完整 `managed` 文件 SHA256；安装器在部署锁内再次核对，逐节点事务更新。普通失败或取消立即停止，汇总成功/失败/跳过/未执行，不回滚已经成功的节点。全部成功处理后只注册管理脚本一次；零节点仅更新管理脚本，注册失败不会报告整体成功。内部 `--update-all-bundle` 只接受与已校验管理脚本同级的私有目录，检查普通单链接文件、固定清单及安装器能力；旧 `v0.1.6` 包不支持此能力，入口明确拒绝，不以旧版普通更新代替；`v0.1.7` 包已包含所需安装器。

菜单 **9. 批量添加节点** 先选择程序或 Docker，再由下载入口读取一次站点、一次可见密钥及一次节点ID列表。输入如 `17 18,19`，只接受空格/英文逗号分隔的明确ID；按输入顺序去重，最多100个不同ID，不接受范围、前导零和越界值。整批校验和确认通过后才下载一次已校验安装包，串行安装。普通失败继续下一项；中断和下层130/143退出停止后续任务，最后分别汇总成功、失败、跳过、未执行的ID。

批量命令为 `bash ./deploy.sh program --batch-add` 或 `bash ./deploy.sh docker --batch-add`，仅允许交互终端，不接受三行管道批量输入，也不与显式版本、已有节点更新、旧容器替换或首次监听参数组合。站点、密钥和ID每项输入上限为4096字节；密钥保留原始空白，只通过原有三行stdin传给安装器，不进入argv或环境。批量入口不额外生成凭据文件；安装器仍沿用root私有事务目录生成配置及安全发布流程。

SR 的注册凭据保存在 root 私有目录 `/usr/local/lib/srnodes-manager`；不覆盖无本项目注册凭据的同名文件。节点操作核对原有 `managed`、配置摘要和准确的 systemd 服务或 Docker 身份，并与安装器共用部署锁。新增/更新从官方入口完整下载部署脚本，原始地址失败时使用 GitHub Contents API；不在持有部署锁时调用安装器。旧 Release 的安装包和清单保持不变，离线安装不会自动添加 SR。

菜单11卸载节点须明确确认所选 ID。程序模式优雅停止并移除服务注册，保留原配置、程序版本和日志；Docker 模式优雅停止、关闭自动重启并改名为备份容器，保留日志。备份记录放在该节点私有 `backups` 目录，原 `managed` 和配置不删除，可选择“更新程序”复用配置重新安装。

菜单12为完整卸载：无论是否选中节点，均停止并卸载全部受管节点，清理经过身份验证的服务、程序、配置、版本备份以及当前和备份Docker容器，最后删除SR管理命令。命令行入口为 `SR 完整卸载 确认`；交互确认沿用 `[Y/n]`，回车执行。旧 `SR 卸载管理命令 确认` 保持仅移除管理命令的语义。

完整卸载需要Python3。保留部署锁、注册锁及运行目录，避免替换锁inode绕过并发保护；不清空系统共享journal，不自动认领下载目录，不删除共享或旧后端镜像。配置使用非默认`RUNTIME_DIR`时在预检阶段拒绝操作。中断或失败保留管理入口和卸载记录，排除错误并确认子进程清理后，可再执行同一命令继续；已删除内容不会恢复。INT/TERM取消保护不代表SIGKILL或掉电可完整恢复。

```bash
bash ./deploy.sh program --node-id 17
bash ./deploy.sh docker --node-id 18
# 命令行显式选择发布版本（对应 Release 必须已存在）：
bash ./deploy.sh program --version v0.1.7 --node-id 17
```

下载目录为 `/root/srnodes-releases/release-版本.随机后缀`，权限0700，每次创建新目录，不覆盖旧包。curl 首参数禁用 `.curlrc`，不使用 netrc 或 GitHub Token，不接受 URL 中的用户名，仅允许 HTTPS 和 HTTPS 重定向；最多5次重定向、15秒连接超时、每个文件180秒总超时，归档和摘要分别限制为128MiB和256字节，不自动重试。先校验下载的 `.sha256`，再核验归档固定成员名、唯一性、普通文件类型及大小，逐个固定文件流式解包；不应用归档路径、链接、属主或权限。下载、校验、解包任一步失败都不执行安装器。保留私有包供后续检查及回退。需要 curl 7.61+、系统 CA 证书、GNU tar/awk/coreutils，以及下述安装器依赖；拉取源码另需 Git，脚本不自动安装依赖。

## 多实例与 PROXY protocol

每个实例使用不同 `NODE_ID`。配置、版本目录、服务名、容器名和控制端点均按节点 ID隔离；安装操作串行，已安装实例可以同时运行。同 ID跨站部署仍拒绝，同一逻辑节点不能重复启动。程序与 Docker 可以管理不同节点，但不能同时管理同一节点。

普通用户端口来自站点真实配置，脚本不改端口。Docker 使用 host 网络，因此所有实例共享宿主监听空间。不同实例若有相同端口，必须绑定不同的本机 IP；不能让一个实例绑定 `0.0.0.0`/`::` 后再让另一个抢占同端口。绑定 IP需要在目标主机可用，脚本不改网卡地址、路由或防火墙。

首次安装可增加三个非秘密参数，原三行输入协议不变：

| 参数 | 配置字段和行为 |
| --- | --- |
| `--bind-ipv4 IP` | `BIND_IPV4`，仅IPv4字面地址 |
| `--bind-ipv6 IP` / `off` | `BIND_IPV6`，IPv6字面地址或JSON null |
| `--proxy-protocol off` / `auto` / `required` | `PROXY_PROTOCOL`，分别为JSON false / 精确字符串 `"auto"` / true；省略字段时默认Auto |
| `--outbound-preference ipv4` / `ipv6` | `OUTBOUND_PREFERENCE`，首选出站地址族；省略字段时IPv4优先，另一族仍作为顺序备用 |

以下回环地址是转发器与节点同机时的示例。两次交互输入两个不同节点 ID；各自收到相同端口也可通过不同绑定 IP隔离：

```bash
bash ./deploy.sh program --bind-ipv4 127.0.0.2 --bind-ipv6 off --proxy-protocol required
bash ./deploy.sh docker --bind-ipv4 127.0.0.3 --bind-ipv6 off --proxy-protocol required
```

离线安装包同样可用 `bash ./configured-install.sh program --bind-ipv4 127.0.0.2 --bind-ipv6 off --proxy-protocol required`。不提供参数仍生成原三字段配置，由运行时按缺省 Auto 读取；相同参数重装保持幂等，遗漏或改变已保存参数不会覆盖原配置。升级不修改配置字节或配置摘要，已有显式false/true仍保持Off/Required。已安装配置受完整摘要保护，不能手改后用 `--node-id` 跳过检查。

首次部署可增加 `--outbound-preference ipv6`；仅接受精确小写 `ipv4` / `ipv6`。省略选项时不写入新字段，新旧无字段配置均IPv4优先。该设置同时用于站点API和目标出站，与 `--bind-ipv4` / `--bind-ipv6` 的接入监听地址独立；首选族失败后按传输的安全规则顺序使用另一族，不表示关闭另一族。它属于首次配置选项，不能与 `--node-id` 配置复用或 `--batch-add` 默认批量模式组合，不能借升级覆盖已有配置。

Auto 兼容同一监听上的普通 SSR 流量、TCP PROXY protocol v1/v2和原生UDP v2 DGRAM流量；完整签名识别后的错误、截断或不支持头部直接拒绝，不降级为普通流量。UDP v1不支持。TCP先沿用原10秒握手预算等待首字节，首字节就绪后的探测与读头共用5秒上限，整体仍受同一个10秒截止约束，分片不重新计时。`required` 是严格模式，要求TCP连接和每个UDP请求带对应头；`off` 不解析PROXY头。UDP over TCP按TCP连接模式处理头部。当前按维护者确认不设上游来源白名单：任何能够连接监听端口的来源都可能声明伪造的真实 IP，PROXY头部不是认证。SSR账户认证仍独立执行，未认证流量不归属其他用户。若需限制声明来源，由部署方配置网络访问范围。

原生UDP响应发回实际传输对端，不带反向PROXY头。上游需要维护客户端与上游socket的返回映射，通常每个客户端使用独立上游UDP socket；不能依赖响应中的PROXY头区分共用一个上游socket的多个客户端。当前不支持v2 CRC32C TLV，收到该类型会拒绝。

## 包结构与依赖

包根目录必须包含：

```text
jz-node                 静态链接 Linux amd64 程序，包含 identity 和 dns-init 命令
ca-certificates.crt      受维护来源的 PEM CA bundle
SHA256SUMS              下列五个不可变文件的校验值
install.sh
configured-install.sh   顶部三个空值供使用者填写
Dockerfile
.dockerignore
```

构建方在完整包根生成清单，顺序不限，严格使用 sha256sum 默认的双空格文本格式：

```bash
sha256sum jz-node ca-certificates.crt install.sh Dockerfile .dockerignore > SHA256SUMS
```

`configured-install.sh` 需要填写，因此不纳入安装时强制校验。清单用于检测文件不一致，不能代替可信来源或发布签名。构建方必须验证程序确实为 Linux amd64 静态 ELF；此安装器检查主机架构和文件摘要，不替代构建验证。

目标机需要 root、Bash 4.3+、GNU coreutils、GNU diffutils 的 `cmp`、util-linux 的 `flock`。程序模式需要 systemd 235+；容器模式需要已经安装且可用的 Docker Engine/本地构建功能，固定连接 root 属主的 `/var/run/docker.sock`，不使用远程 Docker context。安装器不联网下载程序、不安装系统依赖、不拉取基础镜像。Docker 客户端存在却无法访问本地服务时，安装器拒绝继续，以免遗漏模式冲突。

将可信包解压到 `/root/jznode-rust-bundle` 等 root 私有目录，目录0700；程序有执行权限；填写后的配置入口0600。包及所有祖先必须为root属主，禁止组/其他用户写；包内必需文件不能为符号链接或多硬链接文件。不要从 `/tmp` 或普通用户可写目录运行。

## 首次安装

推荐用 root 编辑器打开 `configured-install.sh`，仅填写顶部的 `SITE_URL`、`WEBAPI_TOKEN`、`NODE_ID`，保留其余代码。脚本默认全部为空，不包含真实凭据。站点只接受运行时真实配置验证支持的 HTTPS 站点根地址；节点ID为1到2147483647的十进制整数。

```bash
cd /root/jznode-rust-bundle
chmod 600 configured-install.sh
# 使用编辑器填写三个值，然后二选一：
bash ./configured-install.sh program
bash ./configured-install.sh docker
```

配置入口先关闭 xtrace，并取消三个变量的 export 属性，用 **Bash builtin printf** 将三行送到安装器stdin；密钥不进入子进程参数或环境，不记录到安装日志。填好后的脚本本身包含密钥，必须保持私有，不提交、不发到聊天、不打包进镜像。

自动化也可将已有私有输入流送给安装器。协议为严格三行 `WEBAPI_URL`、`WEBAPI_TOKEN`、`NODE_ID`，由 Rust `configure` 直接读取并限制输入长度；不要把值作为命令参数或环境变量。安装器只消费一次stdin。不要在交互式 shell 历史中输入含真实密钥的命令。

```bash
# private-input.txt 已由安全来源创建为root:root/0600，内容为三行。
bash ./install.sh program < /root/private-input.txt
# 或：
bash ./install.sh docker < /root/private-input.txt
```

首次配置在0700事务目录内生成，经 `identity` 得到节点ID/站点摘要，再通过不覆盖目标的硬链接发布为 `/etc/jznode-rust/ID/config.json`，权限0600。已有配置只进行字节比较，不打印或解析密钥；不一致立即失败。配置首次发布后，即使预检/启动失败也会保留，便于使用同一输入重试，不会用错误输入覆盖它。

批量入口给内层安装器增加 `--create-only`。该参数只用于三行stdin首次配置，不能与 `--node-id` 或 `--replace-legacy` 混用。安装器取得原有部署锁、由真实输入解析节点身份后，在创建节点目录和API预检前检查对应路径；只要路径已经存在（包括符号链接、普通文件、空目录或失败残留），就不修改该节点，输出固定脱敏提示并退出20。这个检查由安装器完成，避免菜单预检查与实际安装之间的竞态。跳过不代表健康，已卸载或失败的保留配置也不会被批量重新启用。

安装先确认配置与受管身份，调用 `dns-init` 初始化或校验同目录的 `DNS.toml`，再执行实际 HTTPS `check`，成功后才停止原实例。`check` 只发配置GET、不启动代理或上报流量；沿用站点协议，读取users会更新节点心跳。启动后的 `health` 判断 `ready && !shutting_down`，等待窗口约35秒，单次调用有超时。DNS 初始化最多5秒加终止宽限，API预检最多20秒加终止宽限；停止旧实例45秒的退出宽限另计，35秒不是整个安装命令的总时限。

## 每个节点独立的 DNS.toml

程序和 Docker 部署均使用 `/etc/jznode-rust/ID/DNS.toml`，root:root、权限0600。首次缺失时从原 `config.json` 的有效 `DNS1`、`DNS2` 值生成；原配置未设置时内容如下：

```toml
DNS1 = "1.1.1.1"
DNS2 = "8.8.8.8"
```

这两个值分别为 Cloudflare 与 Google DNS。可改为其他 IPv4/IPv6 DNS 地址，文件只接受顶层 `DNS1`、`DNS2`；字段大小写固定，不填域名、URL或端口。`run`、`check` 优先读取该文件，文件不存在才回退到原 JSON 配置；存在但格式无效时明确失败。`identity`、`health` 保持可用，便于在运行期间排查错误文件。

安装器只创建缺失文件，不覆盖已有内容。DNS 文件独立于 `managed` 的 JSON 摘要，因此修改 DNS 不需要修改 `config.json`，也不会触发 JSON 配置篡改拒绝。安装期间会复核 DNS 文件的权限、inode和摘要；期间变更会终止提交，已开始切换时执行原回滚流程。不要在升级事务期间编辑文件。

DNS 在进程启动时加载，不热更新。同版本健康重装仍保留原实例，因此编辑完成后需重启对应节点，可使用 `SR` 的单节点重启，或以下命令（二选一，ID按实际节点替换）：

```bash
systemctl restart jznode-rust-17.service
docker restart --time 45 jznode-17
```

Docker 将本节点的 DNS 文件只读挂载到容器 `/etc/jznode-rust/DNS.toml`，不放入镜像。升级检查准确的宿主路径、容器路径和只读属性；旧容器没有该挂载，即使程序和CA摘要相同也会重建。不同节点的 DNS 文件互不覆盖。首次生成的文件即使预检失败也保留，修正后用同一入口重试。

## 无密钥升级与版本回退

将新包解压到新的 root 私有目录。已有受管节点升级时只传节点ID，不读取stdin，也不用再次填写站点或密钥：

```bash
cd /root/jznode-rust-bundle
bash ./install.sh program --node-id 17 < /dev/null
# Docker节点使用：
bash ./install.sh docker --node-id 17 < /dev/null
```

安装器校验 `/etc/jznode-rust/ID/managed` 中的节点、站点SHA、部署模式和完整配置摘要。配置摘要只写入0600私有管理文件，不放到容器标签或日志。相同程序版本、配置未变且健康时保留现有进程/容器；不同站点、不同配置、不同部署模式均拒绝。Docker同版快速返回还要求running、非自动删除、unless-stopped策略及准确的本节点 DNS 只读挂载；不符会走正常替换流程。手工修改服务定义或增加 systemd drop-in 后也会拒绝升级，避免覆盖本地规则。已有配置没有成功安装产生的管理文件时，必须重新使用首次三行入口核对。

程序按节点保存为 `/opt/jznode-rust/nodes/ID/releases/<程序SHA>/jz-node`，CA和程序一起固定，`current` 原子切换到对应相对目录。各节点没有共享可覆盖的程序文件。相同程序SHA对应的CA变动会被拒绝，证书更新需发布新的程序版本及完整包。服务名是 `jznode-rust-ID.service`，SIGTERM/停止宽限45秒；运行目录 `/run/jznode-rust` 私有并跨单节点停止保留，主机重启后由systemd重建。

新版本健康失败时，安装器恢复原 `current` 和服务运行/启用状态。Docker升级保留原容器ID，恢复原容器名、重启策略和原运行状态；只移除本次安装标签匹配的新容器。成功后的旧程序版本和停止的备份容器都保留。

需要主动回退 Rust 版本时，从**原先保存的完整旧包**执行相同 `--node-id` 命令，沿用相同预检和健康检查流程。安装器不提供未验证的远程版本下载，也不自动删除旧版本或备份。

## Docker 隔离与旧版迁移

镜像通过当前包在本机构建，只向构建上下文复制程序、CA和Dockerfile；即使当前目录有填写后的配置入口也不会上传它。镜像使用 `FROM scratch`，固定 CA 路径 `/etc/ssl/certs/ca-certificates.crt`，唯一显式环境配置是无密钥的 `SSL_CERT_FILE`。`ENTRYPOINT` 是 `/usr/local/bin/jz-node`，默认执行 `run --config /etc/jznode-rust/config.json`，镜像健康检查使用同一程序的 `health` 命令。

容器名为 `jznode-ID`，使用 host 网络、根文件系统只读、drop ALL/add NET_BIND_SERVICE、no-new-privileges、0700私有tmpfs `/run/jznode-rust`、分别只读挂载的 `config.json` 与 `DNS.toml`、json-file日志最大10m/1个文件、unless-stopped策略和45秒停止宽限。站点/令牌不写到镜像、容器环境、argv或日志。

旧版迁移只能显式指定：

```bash
bash ./configured-install.sh docker --replace-legacy
```

必须先输入同一站点/节点的配置并通过新的 Rust HTTPS 只读预检。安装器仅识别原名 `jznode-ID` 且匹配以下标签的旧容器：`io.jznode.site-sha256`、`io.jznode.node-id`、`io.jznode.traffic-mode=plain-v1`，且无 Rust runtime 标签。站点摘要严格沿用旧脚本：只移除末尾一个 `/`，对剩余原始UTF-8字节做无换行SHA-256；不改变大小写、端口或其他格式。标签不匹配、未识别状态或自动删除容器均拒绝处理。

迁移先把旧容器 restart 设置为no，再停止并改名为 `jznode-ID-backup-随机后缀`；新Rust容器健康后保留旧容器为停止状态。原容器ID、名称、restart策略、原running状态记录在 `/etc/jznode-rust/ID/backups/备份名`，目录0700/记录0600，不包含凭据。备份必须保持 restart=no，避免 Docker 重启后新旧实例同时运行。新容器继承站点/节点标签，并使用 `io.jznode.runtime=rust-v1`。

失败会恢复旧名、原策略和原running状态；不删除旧挂载目录、流量状态或SQLite，不重放旧流量。成功迁移后若要恢复旧实现，先核对私有备份记录、原容器ID和当前Rust容器ID。先把当前Rust容器的restart设为no，停止并按精确ID改为未占用的备份名称，释放原名jznode-ID；再按记录恢复旧容器的名称、restart策略和原running状态。不要直接启动保留的旧容器，也不要仅停止Rust容器后就尝试恢复旧名，因为停止的容器仍占用名称。该跨实现恢复由管理员操作，不能用Rust包升级命令代替，且尚未完成真实旧节点验收。

程序与Docker模式之间不自动转换。同节点已有另一模式时明确拒绝；不会为了安装而误停它。旧名称 `jznode`、`JZ<ID>` 一律拒绝自动处理；同站点/节点身份的其他名称容器如果仍可运行或会自动重启，也会拒绝安装。停止且restart=no的备份允许保留。

## 直接运行程序与命令契约

直接运行不会创建systemd服务，也不能与同节点受管实例同时启动。安装器检查默认 `/run/jznode-rust/ID/control.lock`，拒绝与占用该锁的未受管程序并行。自定RUNTIME_DIR或管理员在检查后并发启动的直接实例无法由该默认锁发现，部署前必须由管理员排除。首次配置的父目录必须由调用方预先建为0700，配置只能通过stdin创建且不覆盖。

```bash
install -d -m 700 /root/jznode-direct
./jz-node configure --config /root/jznode-direct/config.json < /root/private-input.txt
./jz-node dns-init --config /root/jznode-direct/config.json < /dev/null
SSL_CERT_FILE=/root/jznode-rust-bundle/ca-certificates.crt ./jz-node check --config /root/jznode-direct/config.json
SSL_CERT_FILE=/root/jznode-rust-bundle/ca-certificates.crt ./jz-node run --config /root/jznode-direct/config.json
# 在另一终端只读检查：
./jz-node health --config /root/jznode-direct/config.json
./jz-node identity --config /root/jznode-direct/config.json
```

公开CLI：`run|check|health|configure|identity|dns-init --config FILE`、`--version`、`--help`。`identity` 成功严格输出两行：十进制NODE_ID、站点SHA256小写hex；不输出URL/令牌/路径。`dns-init` 不读取stdin，不改原 JSON，不联网，只创建缺失的同目录 DNS 文件或校验已有文件。`check` 不监听节点端口；`health` 只读Unix控制端点。默认 `API_UPDATE_TIME=60`、`BIND_IPV4=0.0.0.0`、`BIND_IPV6=::`（配置可设null）、`RUNTIME_DIR=/run/jznode-rust`。

## 故障边界

安装器串行持有全局私有安装锁，检查root属主、目录权限、非符号链接和对象身份；错误信息固定，不包含输入值、站点、密钥或配置内容。普通错误、SIGINT、SIGTERM触发回滚；如果回滚命令失败，保留事务目录和原实例并明确报告，不继续猜测状态。

SIGKILL、掉电和Docker/systemd不可用不能保证自动回滚。此时保留 `/etc/jznode-rust/.install.*`、旧容器及版本目录供人工核验；不要盲目清理或同时启动备份。管理操作需要root/Docker管理权，root自身的并发破坏不属于权限隔离边界。首次发布的私有配置和已经发布的不可变程序版本不会因安装失败被删除。

## 验收边界

组包、程序部署和 Docker 部署分别验收；静态检查或其中一项通过不能代替其他项。交付报告应记录实际执行命令、逐项结果、故障命中证据、回滚后的健康与 TCP/UDP 验证，以及清理结果。

当前验收未覆盖主机重启、Docker daemon 重启、真实旧 Python 后端的业务迁移、旧 SQLite/流量状态迁移、legacy 专用失败回滚、断电/SIGKILL、生产网络和双节点并行。合成 legacy 容器只验证标签识别与迁移控制流程，不能作为真实旧后端迁移通过的证据。
