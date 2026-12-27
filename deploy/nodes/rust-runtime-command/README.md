# jz-runtime-command

纯库：解析固定 CLI 语法，通过三行标准输入安全创建首次配置，并从已校验配置生成非敏感身份摘要。没有 main、daemon、监听器、API 请求、环境变量读取或日志输出。

## 公开接口

```rust,ignore
pub enum Command {
    Run(std::path::PathBuf),
    Check(std::path::PathBuf),
    Health(std::path::PathBuf),
    Identity(std::path::PathBuf),
    DnsInit(std::path::PathBuf),
    Configure(std::path::PathBuf, ConfigureOptions),
    Version,
    Help,
}

pub fn parse_args(args: &[std::ffi::OsString]) -> Result<Command, CommandError>;
pub fn identity_output(config: &jz_node_runtime_host::RuntimeConfig) -> String;
pub fn initialize_dns(path: &std::path::Path) -> Result<(), CommandError>;
pub fn configure_from_reader(
    path: &std::path::Path,
    input: impl std::io::BufRead,
) -> Result<(), CommandError>;
pub fn configure_with_options(
    path: &std::path::Path,
    input: impl std::io::BufRead,
    options: &ConfigureOptions,
) -> Result<(), CommandError>;
```

`parse_args` 不接收 argv[0]，仅接受：

```text
run --config FILE
check --config FILE
health --config FILE
identity --config FILE
dns-init --config FILE
configure --config FILE [--bind-ipv4 IP] [--bind-ipv6 IP|off] [--proxy-protocol off|auto|required] [--outbound-preference ipv4|ipv6]
--version
--help
```

空参数返回 `Help`。命令和参数严格区分大小写；不接受别名、重复参数、`--config=FILE` 或额外参数。命令与 `--config FILE` 必须在前，三个 configure 专用选项可在后面任意排序。其他命令拒绝这些选项。FILE 不得为空或以 `-` 开头；这样的相对文件名须写成 `./-node.json`。路径保留 `OsString` 原始内容，不做 UTF-8 猜测或大小写转换。`Command` 不实现 `Debug`，避免误输出调用方路径。

`ConfigureOptions` 的既有字段为 `bind_ipv4: Option<Ipv4Addr>`、`bind_ipv6: Option<Option<Ipv6Addr>>`、`proxy_protocol: Option<jz_node_runtime_host::ProxyProtocolMode>`，不携带站点或密钥。IPv4/IPv6 由标准库严格按地址族解析，不接受域名、CIDR、端口或别名；`--bind-ipv6 off` 表示显式禁用IPv6接入监听。`--proxy-protocol required` 生成 `PROXY_PROTOCOL: true`，`off` 生成 `false`，`auto` 生成精确字符串 `"auto"`；不提供该选项则不增加字段，由运行时默认 Auto。选项值区分大小写，不接受别名、额外空格或重复选项。

新增 `outbound_preference: Option<jz_node_runtime_host::OutboundPreference>` 对应 `--outbound-preference ipv4|ipv6`，显式生成 `OUTBOUND_PREFERENCE: "ipv4"` 或 `"ipv6"`，省略时不增加字段。默认及旧配置均IPv4优先，另一族作为顺序备用；此选项与监听绑定独立，`--bind-ipv6 off` 只禁用IPv6接入监听。新选项同样只允许出现在 `configure --config FILE` 之后，重复、错误大小写、空格、别名及其他子命令使用均拒绝。

## 部署身份输出

主程序收到 `Command::Identity(path)` 后，使用 `RuntimeConfig::load_base(path)` 安全加载原 JSON，再以 `print!("{}", identity_output(&config))` 原样输出。不要另加标签、日志或空行；配置加载仍使用 host 的权限、属主与 nofollow 边界，不使用未经文件安全检查的 `from_json` 替代真实加载。identity/health 不读取 DNS.toml，避免手工编辑 DNS 文件出错后无法核对身份或查看已有进程健康。

输出严格为两行，均以 LF 结束：第一行是 `config.core().node_id()` 的十进制数字；第二行是 `config.core().site_url()` 仅去掉末尾一个 `/` 后原始 UTF-8 字节的 SHA-256，以64个小写十六进制字符表示。使用固定版本 RustCrypto `sha2 = 0.10.9`；不自行实现哈希。

不重新解析或规范化URL，不改大小写、显式端口或其他格式。因此同一原始地址有无末尾单个 `/` 结果相同，但大小写或显式 `:443` 不同会生成不同摘要。摘要只用于部署实例身份核对；它不是认证凭据。输出不包含原始地址、Token、文件路径或配置的 Debug 内容。身份函数本身不读取文件、不访问网络，也不启动运行时。

`dns-init --config FILE` 不读 stdin，只在 FILE 同目录不存在精确名称 `DNS.toml` 时，用原 JSON DNS1/DNS2 的有效值（缺省为 1.1.1.1 和 8.8.8.8）创建它。复用既有目录描述符/no-follow、私有 0600 暂存、fsync 和原子 NOREPLACE 发布流程，不修改原 JSON。已有文件必须完整通过 host 的文件安全和 TOML 内容校验，成功后保持其内容、inode、注释及权限。并发发布失败为 AlreadyExists 时重新读取并校验获胜文件；不会覆盖或修复已有文件。该命令只支持 Linux，成功无输出，失败仅固定脱敏类别。

`CommandError` 仅包含固定分类（Host 变体仅包装固定的 HostError），`Display`/`Debug` 不包含输入、路径、API 地址、令牌或底层 I/O 错误：

| 枚举 | Display |
| --- | --- |
| InvalidArguments | runtime_command_arguments_invalid |
| InputIo | runtime_command_input_io_failed |
| InputTooLarge | runtime_command_input_too_large |
| InvalidInput | runtime_command_input_invalid |
| InvalidConfig | runtime_command_configuration_invalid |
| InvalidPath | runtime_command_path_invalid |
| InvalidPermissions | runtime_command_permissions_invalid |
| InvalidFile | runtime_command_file_invalid |
| AlreadyExists | runtime_command_configuration_exists |
| PathConflict | runtime_command_path_conflict |
| ConfigIo | runtime_command_configuration_io_failed |
| Unsupported | runtime_command_unsupported |

## 输入与配置

标准输入前三行依次为 `WEBAPI_URL`、`WEBAPI_TOKEN`、`NODE_ID`。支持 LF 和 CRLF，第三行末尾也可直接 EOF；不 trim 字段，不改变令牌里的空格、引号或反斜线。三行都必须非空，之后只允许空行；额外空格行属于非空输入，予以拒绝。

每行去掉 LF/CRLF 后最多 4096 字节；标准输入总量最多 16 KiB，包含所有换行和尾部空行。非 UTF-8、缺项、额外非空输入、非法整数均返回固定错误。`NODE_ID` 必须十进制数字、非零、无前导零，且通过宿主配置的正有符号 INT 范围限制。不会将 `+17`、`017`、`17.0` 等输入规范化成合法整数。

不提供专用选项时仍仅序列化原有 `WEBAPI_URL`、`WEBAPI_TOKEN`、数值型 `NODE_ID` 三字段。显式选项分别增加 `BIND_IPV4`、`BIND_IPV6`（`off` 对应 JSON null）、`PROXY_PROTOCOL`（off/required 为旧 JSON bool，auto 为精确字符串 `"auto"`），不增加未提供的默认字段；相同输入和选项产生稳定的配置字节。随后调用 `jz_node_runtime_host::RuntimeConfig::from_json` 验证完整配置。旧 `configure_from_reader` 函数沿用三字段行为；新主程序通过 `configure_with_options` 传递已解析选项。输入和待写 JSON 使用预分配的有界 `Zeroizing<Vec<u8>>`，无含令牌的额外 String/JSON Value 中间副本。宿主校验函数内部对象仍按宿主现有生命周期释放。

`OUTBOUND_PREFERENCE` 仅在显式传入时追加于上述字段之后；未传该选项时，既有三字段及既有网络选项输出保持原字节。已有配置仍拒绝覆盖，不能利用出站首选参数改写已保存配置。

## Linux 首次写入

仅 Linux 支持写入；其他平台返回 `Unsupported`，不读取标准输入或访问路径。

安装器必须提前创建由当前 euid 持有、权限恰好 `0700` 的最终父目录。库不创建或修复目录。路径逐级通过 `dirfd` 和 `NOFOLLOW|DIRECTORY` 打开，拒绝符号链接及 `..`；配置目标以 `/` 或 `/.` 结尾时拒绝，不把目录形式的输入改成新文件名。祖先沿用 runtime-host 策略：属主是 root 或当前 euid，group/other 可写时必须有 sticky bit。root 与同一 UID 是受信身份，此策略不隔离这些身份。

先在已验证父目录内以 `CREATE|EXCL|NOFOLLOW` 创建随机临时文件，设置并核验当前 euid、普通文件、单硬链接和 `0600`。写完并 `sync_all` 后重新验证父目录身份，再通过 `renameat_with(..., NOREPLACE)` 原子发布并 fsync 父目录。已有目标不论是文件、符号链接还是目录均原样保留；竞争创建只允许一个发布成功。

失败清理仅删除设备号和 inode 与本次创建身份一致的当前用户普通文件；替换后的文件和无法证明身份的文件保留。进程强制终止可能留下私有临时文件；不会扫描或删除不属于本次调用的遗留文件。不支持 NOREPLACE 的文件系统会返回错误，不退回可覆盖 rename。

## 安装器标准输入示例

以下是首次安装时的 Bash 片段；`jz-node` 由主程序提供，本库不生成该可执行文件。父目录已存在时 `mkdir` 会失败，安装器应单独核对现有目录，不覆盖配置。

```bash
#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077
mkdir --mode=0700 -- /etc/jznode-rust
trap 'unset jz_api_url jz_api_token jz_node_id' EXIT
IFS= read -r -p 'WEBAPI_URL: ' jz_api_url
IFS= read -r -s -p 'WEBAPI_TOKEN: ' jz_api_token
builtin printf '\n'
IFS= read -r -p 'NODE_ID: ' jz_node_id
builtin printf '%s\n' "$jz_api_url" "$jz_api_token" "$jz_node_id" |
    /usr/local/bin/jz-node configure --config /etc/jznode-rust/node.json
```

令牌只经标准输入传递；使用 Bash 内置 `printf`，不将令牌放入外部进程参数或 export 环境变量。不要启用 shell xtrace，不要把真实值写入脚本或仓库。

## 验证边界

本机只执行静态检查和编译，不运行测试或服务：

```sh
cargo fmt --manifest-path deploy/nodes/rust-runtime-command/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-runtime-command/Cargo.toml --all-targets --locked --offline
cargo clippy --manifest-path deploy/nodes/rust-runtime-command/Cargo.toml --all-targets --locked --offline -- -D warnings
cargo check --manifest-path deploy/nodes/rust-runtime-command/Cargo.toml --target x86_64-unknown-linux-gnu --all-targets --locked --offline
cargo clippy --manifest-path deploy/nodes/rust-runtime-command/Cargo.toml --target x86_64-unknown-linux-gnu --all-targets --locked --offline -- -D warnings
```

授权 Linux 测试环境由主任务执行：

```sh
cargo test --manifest-path deploy/nodes/rust-runtime-command/Cargo.toml --locked --offline
```

测试只使用临时目录和合成数据；覆盖 CLI 精确语法和脱敏、身份输出与官方SHA-256已知fixture、单末尾斜杠、大小写/显式端口保留、输入限额、真实配置验证、0600、已有配置保留、符号链接、目录权限、竞争发布和同 inode 清理。identity新增四项测试源码，需由主任务在授权测试机执行；编译通过不代表运行通过。
