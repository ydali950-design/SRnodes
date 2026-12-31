# Rust SSR 密码库适配

本模块只实现已固定旧服务端的传输加解密与 `auth_aes128_md5`、`auth_aes128_sha1` 首包单块 CBC。实际密码原语使用 RustCrypto，未实现节点监听、认证放行、流量上报或配置刷新。已支持的配置名称严格为 `aes-128-cfb`、`aes-192-cfb`、`aes-256-cfb`、`chacha20-ietf`，不做名称转换或算法回退。

## 公开接口

```rust
StreamMethod::parse(name: &str) -> Result<StreamMethod, CipherError>
StreamMethod::name(self) -> &'static str
StreamMethod::key_len(self) -> usize
StreamMethod::iv_len(self) -> usize

CipherKey::from_password(method: StreamMethod, password: &[u8]) -> Result<CipherKey, CipherError>
CipherKey::from_bytes(method: StreamMethod, bytes: &[u8]) -> Result<CipherKey, CipherError>
CipherKey::method(&self) -> StreamMethod
CipherKey::as_bytes(&self) -> &[u8]

TcpEncryptor::new(key: &CipherKey) -> Result<TcpEncryptor, CipherError>
TcpEncryptor::with_iv(key: &CipherKey, iv: &[u8]) -> Result<TcpEncryptor, CipherError>
TcpEncryptor::iv(&self) -> &[u8]
TcpEncryptor::encrypt(&mut self, input: &[u8]) -> Result<Vec<u8>, CipherError>

TcpDecryptor::new(key: &CipherKey) -> TcpDecryptor
TcpDecryptor::recv_iv(&self) -> Option<&[u8]>
TcpDecryptor::decrypt(&mut self, input: &[u8]) -> Result<Vec<u8>, CipherError>

encrypt_udp(key: &CipherKey, payload: &[u8]) -> Result<Vec<u8>, CipherError>
decrypt_udp(key: &CipherKey, packet: &[u8]) -> Result<DecryptedDatagram, CipherError>
// DecryptedDatagram { pub iv: Vec<u8>, pub payload: Vec<u8> }

aes128_cbc_encrypt_block(user_key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], CipherError>
aes128_cbc_decrypt_block(user_key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], CipherError>
aes128_cbc_encrypt_block_with_salt(user_key: &[u8], block: &[u8; 16], salt: &[u8]) -> Result<[u8; 16], CipherError>
aes128_cbc_decrypt_block_with_salt(user_key: &[u8], block: &[u8; 16], salt: &[u8]) -> Result<[u8; 16], CipherError>
```

`StreamMethod` 枚举为 `Aes128Cfb`、`Aes192Cfb`、`Aes256Cfb`、`ChaCha20Ietf`。旧名 `AesCfbMethod` 保留为类型别名，仅用于原调用兼容；新代码使用 `StreamMethod`。`IV_LEN=16` 只表示旧 AES IV 长度；通用代码必须使用 `iv_len()`。

`CipherKey::from_password` 采用旧 `EVP_BytesToKey` 的 MD5、无 salt、一次迭代规则，只保留密钥部分。`from_bytes` 仅接受长度精确匹配所选算法的已派生密钥。

TCP 每个方向必须使用独立对象。首次非空加密输出携带精确算法 IV（AES 为 16 字节，ChaCha20 IETF 为 12 字节），空输入不发送 IV，不消耗流状态。解密支持 IV 与正文在任意位置拆分；IV 未收完整时输出为空。调用方遇到 EOF 且 `recv_iv()` 为 `None`，应诊断为 IV 不完整，不能视为认证完成。`with_iv` 供固定互操作数据使用，实际新连接使用 `new` 获取系统随机 IV。

UDP 每包重新生成 IV 并重建密码状态，空载荷仍输出该算法的完整 IV。解密返回 IV 供后续 auth 层验证。少于该算法 IV 长度时拒绝；只有 IV 的包在本层返回空载荷，由 auth 层判断其是否符合协议。解密成功本身不代表认证成功，不能据此转发。

`chacha20-ietf` 使用固定版本 RustCrypto `chacha20 0.9.1`，32 字节密钥、12 字节 nonce、初始块计数器为 0。库保持 64 字节块内偏移，等价于固定旧 `SodiumCrypto.update` 的字节计数及补齐规则。使用 `try_apply_keystream`，库报告计数器耗尽时返回固定 `ssr_cipher_stream_exhausted`；不回绕、不重新初始化、也不切换算法。运行时须关闭该方向连接。nonce 不补零到 16 字节，auth 继续使用完整原始 12 字节。

两项 CBC 函数专用于 `auth_aes128_md5`：将 `user_key` 标准 Base64 编码后拼接精确字节 `auth_aes128_md5`，用旧派生方式取得 16 字节 AES 密钥，使用全零 IV，处理一个 16 字节无填充块。`user_key` 仅接受 16、24、32 字节；多用户模式的 MD5 用户密钥应由 auth 层生成。

新增 `_with_salt` 接口只接受精确字节 `auth_aes128_md5` 或 `auth_aes128_sha1`；其它值返回 `ssr_cipher_auth_salt_unsupported`。SHA1 salt 分支接受 16、20、24、32 字节，其中 20 字节是 SHA1 用户口令摘要，另外三种长度供普通端口密钥使用。两协议的 Base64、全零 IV 和旧 EVP-MD5 密钥派生规则相同。原 CBC 接口保持 MD5 salt 及原长度限制。新增单测和 SHA1 独立互通应在隔离测试机执行，历史 AES 通过记录不代表本次新增路径已验收。

## 长度与日志边界

| 项目 | 上限或规则 |
| --- | --- |
| 口令输入 | 4096 字节，保留旧实现允许空口令的行为 |
| 单次 TCP 输入 | 65536 字节，超限时拒绝且不推进状态 |
| 单次 TCP 加密输出 | 首次最多 65552 字节，其后最多 65536 字节 |
| TCP 内部跨调用缓存 | 仅 16 字节 IV 和固定大小的密码状态，不累计正文 |
| UDP 完整包 | 最多 65535 字节，其中明文最多 AES 65519 字节、ChaCha20 IETF 65523 字节 |
| CBC 输入及输出 | 精确 16 字节 |

UDP 上限是本模块的内存边界，relay 还必须遵守实际套接字、IP 版本和协议头的报文长度限制。TCP 接收方按每次 65536 字节以内读取，不应将最大首包输出整体作为一次解密输入。

所有公开错误只包含固定类别。密钥对象、TCP 状态和解密数据对象没有 `Debug`/序列化实现。本模块不记录日志。调用方不得输出密钥、IV、口令、正文或订阅内容。保存的密钥及支持此功能的库内密码状态启用释放时清理；返回的明文由调用方负责生命周期管理。

## 旧代码依据

来源、固定镜像摘要和许可见 `NOTICE.md`。核对的代码为 `shadowsocks/encrypt.py`、`shadowsocks/crypto/openssl.py`、`shadowsocks/crypto/sodium.py` 和 `shadowsocks/obfsplugin/auth.py`。

旧 `auth.py` 服务端明确使用全零 IV 解码 CBC 首块。该源码的 Python 客户端在调用 `Encryptor` 时把全零 IV 放到了第三个参数，但当前构造函数第三个参数为 `crypto_path`，真正 IV 参数是第四个。因此，未修正调用参数的 Python 客户端不能直接作为本模块 CBC 的独立正确输出。

## 验证

开发机只执行静态检查，不运行产品或测试程序：

```powershell
cargo fmt --manifest-path deploy/nodes/rust-ssr-cipher/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-ssr-cipher/Cargo.toml --locked --offline --all-targets
cargo clippy --manifest-path deploy/nodes/rust-ssr-cipher/Cargo.toml --locked --offline --all-targets -- -D warnings
```

远端受控 Linux 测试机执行：

```sh
cargo test --manifest-path deploy/nodes/rust-ssr-cipher/Cargo.toml --locked
JZ_SSR_CIPHER_FIXTURES=/absolute/path/server-cipher-fixtures.json \
  cargo test --manifest-path deploy/nodes/rust-ssr-cipher/Cargo.toml --locked \
  --test reference_fixtures pinned_server_reference_fixtures -- --ignored --exact
```

本轮之前的 AES 版本记录：8 项单元测试覆盖独立 CFB 已知向量、三种密钥长度、所有双段拆分位置、逐字节 IV/正文、空输入、超限拒绝后状态保留、最大分片、UDP 整包及 CBC 单块往返。8项单测已在授权Linux独立测试机通过；主任务另显式执行参考测试，使用固定旧EVP函数加OpenSSL生成81组CFB与9组CBC数据，全部通过。参考测试默认忽略，重跑时仍必须提供外部fixture并执行上面的第二条命令；没有把默认跳过计为通过。本机未运行测试。

外部 fixture 顶层精确字段为 `cfb` 和 `cbc`，示意结构如下；省略号须替换为测试数据的十六进制文本：

```json
{
  "cfb": [
    {
      "method": "aes-256-cfb",
      "password_hex": "...",
      "key_hex": "...",
      "iv_hex": "...",
      "plaintext_hex": "...",
      "ciphertext_hex": "..."
    }
  ],
  "cbc": [
    {
      "user_key_hex": "...",
      "plaintext_hex": "...",
      "ciphertext_hex": "..."
    }
  ]
}
```

文件最多 1 MiB。CFB 至少提供三种已支持方法各一项，密文不带 IV，单项明文不超过 65519 字节。CBC 至少提供 16 字节和 32 字节 `user_key` 各一项，明文/密文均为 16 字节。数据应由固定旧服务端的派生函数及独立 OpenSSL 调用生成，并只使用合成口令，不能从本模块输出反向构造期望值。


## 本轮 ChaCha20 IETF 交付状态

本轮新增 3 项密码层单测，并把分片、UDP 和方法解析回归扩展为四种方法。RFC 8439 A.1 的 counter=0/1 向量验证 128 字节跨块输出；包含分片 nonce、空调用、超限后状态保持和库计数器耗尽拒绝。现有 AES 独立 JSON fixture 保持原格式并已编译。本轮只执行 fmt、check、clippy，不能把历史 AES 测试通过写作新方法已运行通过。

12 字节 nonce 的完整 cipher/auth 双向参考见相邻 `rust-ssr-auth/tests/upstream_interop.py`。由主任务在隔离 Linux 执行，依赖系统 libsodium；此脚本从固定哈希的旧 `sodium.py` 提取原 `SodiumCrypto` 类，使用其分片处理调用 libsodium，参考期望不来自本 Rust 模块。

官方接口与向量依据：
- https://docs.rs/chacha20/0.9.1/chacha20/
- https://doc.libsodium.org/advanced/stream_ciphers/chacha20
- https://www.rfc-editor.org/rfc/rfc8439.txt
