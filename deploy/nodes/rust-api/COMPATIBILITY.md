# 固定镜像兼容边界

基线为 `ydali950/jz-slim@sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531`。已校验 manifest 和每个镜像层摘要，静态提取 `/root/ssrmu` 的85个文件；没有运行镜像代码。参考源码由维护者在独立测试环境中准备，不包含在本仓库或安装包内；参考测试使用各模块 manifest 中的逐文件摘要验证输入。

## 数据面

固定源码 `shadowsocks/encrypt.py:36` 汇总47个 cipher 名称；`shadowsocks/obfs.py:29` 汇总34个 protocol/obfs 共享名称。它们是源码注册范围，不是实测支持清单，也不能作为任意组合的笛卡尔积。下表模块路径相对于 `ssrmu/shadowsocks/`。

| 模块 | 注册范围 |
|---|---|
| `crypto/openssl.py:316` | AES CBC/CFB/OFB/CTR/CFB8/CFB1/GCM/OCB；以及 `bf-cfb`、Camellia CFB、`cast5-cfb`、`des-cfb`、`idea-cfb`、`rc2-cfb`、`rc4`、`seed-cfb` |
| `crypto/rc4_md5.py:36` | `rc4-md5`, `rc4-md5-6` |
| `crypto/sodium.py:320` | `salsa20`, `xsalsa20`, `chacha20`, `xchacha20`, `chacha20-ietf`, `chacha20-poly1305`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`, `sodium:aes-256-gcm` |
| `crypto/table.py:83` | `none`, `table` |
| `obfsplugin/auth.py:55` | `auth_sha1`、`auth_sha1_v2`、`auth_sha1_v4` 及其 `_compatible`；`auth_aes128_md5`, `auth_aes128_sha1` |
| `obfsplugin/auth_chain.py:58` | `auth_chain_a` 到 `auth_chain_f` |
| `obfsplugin/http_simple.py:43` | `http_simple`, `http_post`, `random_head` 及其 `_compatible` |
| `obfsplugin/obfs_tls.py:41` | `tls1.2_ticket_auth`, `tls1.2_ticket_fastauth` 及其 `_compatible` |
| `obfsplugin/plain.py:30` | `plain`, `origin` |
| `obfsplugin/simple_obfs_http.py:37` / `simple_obfs_tls.py:41` | `simple_obfs_http`, `simple_obfs_tls` 及其 `_compatible` |
| `obfsplugin/verify.py:51` | `verify_simple`, `verify_deflate`, `verify_sha1`, `verify_sha1_compatible` |

具体密码套件只调用已有库实现，后续工作仅验证协议功能兼容，不自行设计密码原语。

站点 `app/Utils/URL.php:613` 普通节点取账户配置，`:624` 的 `mu_only == 2` 则取节点 `method` 中五个逗号字段；`app/Controllers/LinkController.php:2187` 生成最终 SSR YAML。客户端并没有固定唯一组合，不能从一项测试推断所有用户配置。

旧集成测试使用 `aes-256-cfb + auth_aes128_md5 + tls1.2_ticket_auth`。当前 Rust 运行时的支持范围见 [运行时说明](../rust-runtime/README.md)，不得将旧镜像的注册算法列表当作当前支持清单。

需要保留或单独验收的既有行为：

- `web_transfer.py:234` 自动合成 SSR 多用户承载，以及 `:257` 检测 `#` 后生成 `aes-128-gcm + origin + simple_obfs_http` 的 SS 分支。
- TCP/UDP、IPv4/IPv6 计数合并，多用户 UID 到端口归属；端口回收前尾流量采样、旧计数清理和重新绑定顺序。
- 账户更新失败与流量上报失败隔离；现有 ping 失败会跳过同步循环的问题不能迁移成节点转发阻塞。
- 禁用/到期/额度状态、IP/端口限制、审计规则、速度限制、用户新增删除、连接清理、DNS与退出顺序。
- 站点 `app/Services/Config.php:130` 可选 `des-ede3-cfb`，固定镜像没有注册此精确名称。不能把站点可选列表直接当旧核心支持清单。

## 流量数值

`database/schema.sql` 的用户ID为 signed INT，u/d 为 signed BIGINT。Rust发送端需限制正用户ID和非负计数字段范围。普通 `UserController::applyTraffic` 还会计算现有累计值、倍率和整批总和；客户端单字段校验不能保证这些服务端累加不溢出。服务端累计校验不属于已完成的修复，不能用截断或自动重放掩盖失败。

## 源码许可记录

主要 `shadowsocks` 模块文件头和根 LICENSE 声明 Apache-2.0；`server_pool.py`、`asyncmgr.py` 和 `utils/autoban.py` 有 MIT 文件头；`gnupg` 目录包含 GPL-3.0-or-later 文件头；`shadowsocks/crypto/aead.py`、`shadowsocks/crypto/hkdf.py` 使用非标准 `Void License` 文件头。未将这些源码整体复制进 Rust 工程。后续移植需逐文件保留适用声明，不能统一标注为单一 Apache 来源。

## 交付门槛

控制/API已完成Linux隔离44项测试，包括TLS负例、Unix信号退出、JSON对象边界、非UTF8参数和运行时退出。AES-128/192/256-CFB和认证CBC头部已通过8项单测及1项包含90组旧源码/OpenSSL参考数据的测试；tls1.2_ticket_auth已通过26项单测和固定旧客户端字节互操作；auth_aes128_md5已通过19项单测及193次固定旧参考TCP/UDP双向交换。五模块合计98项Rust测试，参考交换另计。另完成真实DNS不回复下4项CLI修复前后对照。上述为模块阶段结果。当前已有完整监听/转发运行时及程序/Docker受控部署验收；最新结果见仓库根目录 [VALIDATION.md](../../../VALIDATION.md)。

当前发布供受控部署。即时发送互操作和真实旧节点迁移仍未闭环，不能将安装包可用解释为正式替换验收通过。

## 运行时接入契约

- 每个连接固定同一配置快照中的cipher key、obfs、auth、SNI映射和业务归属。模块返回的generation只是快照标记，运行时必须在DNS/连接/排队之后、实际转发/计费/关闭之前复核当前资格和连接令牌。
- 上行顺序为obfs接收、CFB解密、auth验证、地址解析和策略检查，再建立目标连接。只有CFB已收齐16字节IV后才能创建auth会话；不能补零或混用下行IV。
- obfs每次输入上限256KiB，返回值还可能带前次缓存。其ciphertext必须重新按64KiB分块交CFB，再交auth。认证解码返回的payload也可能带前次缓存，不能以本次read长度假定输出上限。
- 下行auth编码会增加帧开销，必须对编码结果重新按64KiB分块交CFB。CFB第一次输出还增加16字节IV，再交obfs。不能把64KiB业务数据编码后直接塞进64KiB上限的CFB接口。
- obfs的sendback已是完整线上握手，直接排入客户端写队列；auth的send_back必须生成auth空响应，再走CFB和obfs。握手先于认证回应，认证回应先于后续业务下行。
- 每个连接仅由一个串行发送者维护auth序号、CFB状态、obfs发送状态和写队列。socket短写只重试已编码字节的剩余切片，不能再次编码同一业务数据。
- 客户端输入EOF与整个连接关闭不同。完整输入结束后仍应允许目标返回响应；截断外层记录/IV/认证帧需要逐层检测。模块的输入结束API及对应测试必须验收后接入。
- UDP不经过obfs：整包CFB解密后由auth验证，才允许解析目标和转发；响应auth使用端口key，再以独立IV加密。模块的65535字节内部界限不等于IPv4/IPv6实际socket可发送长度，运行时需另行限制。
- PlainTraffic清理接口以port/user_id定位，不持有运行时代次。必须在对应旧代已停止且尾流量采样完成后串行清理；旧任务不能删除新代基线。多用户计数先按真实用户归并，不能将同一承载端口重复作为多个独立port快照。

旧TCP上传在send之前计数，短写/EAGAIN重试会重复累计；共享端口未归属计数也会并入随后用户。已用原始函数在隔离测试机合成复现。当前 Rust 上传按已确认口径只统计成功写向目标的字节，未认证数据不计给其他用户；这项行为变更已明确记录，不是隐含的语言重写差异。
