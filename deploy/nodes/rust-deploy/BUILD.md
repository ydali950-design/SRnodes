# Linux amd64 发布组包

源码仓库中的 `deploy/nodes/rust-deploy/build-bundle.sh` 把已经构建完成的静态 `jz-node`、维护中的 CA bundle 和同一源码目录的部署文件组成程序/systemd 与 Docker 共用的发布包。脚本不编译、不运行 `jz-node`、不联网、不构建 Docker 镜像。二进制安装包带有本说明，但不包含组包脚本或 `tests/` 目录；重新组包需要对应版本的源码。

仓库根目录 `deploy.sh` 是独立的 GitHub 下载入口，不进入二进制归档，也不参与包内五项不可变文件清单。它下载固定仓库的发布包及摘要，核验固定成员后调用包内 `install.sh`。发布新版本时同步核对下载入口默认标签和实际 Release；不能先用旧程序生成包含新监听/PROXY参数的包并宣称功能可用。

配置模板仍只允许三个原始空赋值 `SITE_URL=''`、`WEBAPI_TOKEN=''`、`NODE_ID=''`。绑定 IP与PROXY设置通过首次安装命令参数进入Rust配置校验，不在模板新增实际部署地址，也不在组包时填入任何秘密。归档固定成员清单保持不变，便于下载入口严格核验。

本版安装器要求同包程序支持 `dns-init --config FILE` 以及同目录 `DNS.toml` 的读取与校验。DNS 文件由目标机按节点初始化，不加入模板、镜像或归档固定成员。组包不会执行程序，必须由发布前的运行时和安装验收确认此命令已实现，不能将新安装器与缺少该命令的旧二进制组合发布。

## 调用契约

```text
build-bundle.sh --binary ABS_FILE --ca-bundle ABS_FILE --output ABS_NEW_DIR
```

三个参数各出现一次，顺序不限。不支持位置参数、默认输入、隐式配置搜索或覆盖选项。`--help` 必须单独使用。

在 Linux amd64 上用 root 执行，依赖 Bash 4+、GNU coreutils、GNU grep/sed/awk、GNU binutils `readelf`、OpenSSL、GNU tar 和 gzip。目标机安装依赖另见同目录 `README.md`，包括 Bash 4.3+、GNU diffutils 的 `cmp` 和 util-linux 的 `flock`；`cmp` 不属于 coreutils。仅执行组包的构建机不需要 systemd 或 Docker 正在运行。

脚本本身必须通过绝对路径调用。输入文件、脚本及它读取的源码文件必须为 root 所有、单硬链接的普通文件，无组/其他用户写权限；文件和所有祖先目录都不得为符号链接。祖先目录必须为 root 所有且无组/其他用户写权限，因此不能从 `/tmp` 或普通用户可写的目录组包。拒绝包含 `.`、`..` 路径分量、重复斜杠、末尾斜杠或换行/回车/制表符的输入参数。输出父目录须提前存在，输出本身必须完全不存在，也不能直接位于 `/` 下。

以下只是参数示例，路径需要替换为本次已验证的实际文件；不含站点地址、令牌或节点配置：

```bash
/bin/bash /root/release-source/deploy/nodes/rust-deploy/build-bundle.sh \
  --binary /root/release-input/jz-node \
  --ca-bundle /etc/ssl/certs/ca-certificates.crt \
  --output /root/jz-release-new
```

`--binary` 接收本次已完成测试的 Linux amd64 静态构建产物。组包时对复制后的文件使用 `readelf -hW/-lW/-dW`，要求 ELF64、小端、AMD64、EXEC/DYN 类型、至少一个 LOAD 段、无 INTERP 段且无 NEEDED 动态依赖。静态 PIE 可通过。不会使用 `ldd`、`--version` 或任何方式执行输入程序。ELF 结构检查不替代该版本的业务测试、发行来源验证或系统兼容性验收。

`--ca-bundle` 必须由发布维护者提供正在维护的真实 PEM CA bundle，例如构建环境由系统包管理器维护的证书集合；不得临时生成自签证书代替。脚本允许证书块之间的空行和 `#` 注释，拒绝私钥、其他 PEM 类型和非证书内容，并使用 OpenSSL 解析证书。该检查只验证格式，无法离线证明输入发布者、更新状态或信任策略。若实际系统证书文件是符号链接，应先经维护者确认其来源，再复制为 root 私有目录中的普通文件传入。

## 输出与安装契约

输出目录及内部包目录均为 root 所有、`0700`；普通文件为 `0600`，`jz-node` 为 `0700`。压缩包保存数字属主 `0:0`。只有最后输出成功提示且 archive SHA256 校验文件已生成，才视为组包完成。

```text
ABS_NEW_DIR/
├── jznode-rust-bundle/
│   ├── jz-node
│   ├── ca-certificates.crt
│   ├── install.sh
│   ├── configured-install.sh
│   ├── Dockerfile
│   ├── .dockerignore
│   ├── SHA256SUMS
│   ├── README.md
│   └── BUILD.md
├── jz-node-linux-amd64.tar.gz
└── jz-node-linux-amd64.tar.gz.sha256
```

源码只按上面的固定文件名逐一读取，文本统一为 LF。tar 同样使用固定成员清单且禁止递归，清除 `TAR_OPTIONS`、`GZIP` 环境选项，不遍历目录；不会读取或复制 `jznode-configured.sh`、运行配置、`.env` 或其他私有文件。`configured-install.sh` 中 `SITE_URL=''`、`WEBAPI_TOKEN=''`、`NODE_ID=''` 三行须各存在一次且完全为空；任何一项已填写则在创建输出前拒绝。只有已通过检查的模板文本快照才会写入包内，脚本不执行或 source 此模板。

`SHA256SUMS` 严格只有以下五项，采用 `sha256sum` 的小写 64 位摘要、两个空格、固定相对文件名格式，并在组包结束前逐项复核：

```text
jz-node
ca-certificates.crt
install.sh
Dockerfile
.dockerignore
```

配置入口故意不进入安装器的五项不可变清单，方便用户解包后填写；整个 tar.gz 的独立 SHA256 同时覆盖空模板和随包文档。摘要用于一致性检查，不能代替可信分发或签名。解包后应保持 root 私有目录权限，再依照 `README.md` 使用 `configured-install.sh program` 或 `configured-install.sh docker`。

任何阶段失败后不删除、复用或覆盖已创建的输出。失败现场只保留在私有目录中；排查后使用另一个全新目录重试。不要发布缺少成功提示或 SHA256 文件的部分产物。脚本不对抗同时修改这些 root 所有输入的另一项 root 作业；发布时应冻结输入快照。

## 实施计划与验证记录

本任务按 `karpathy-guidelines`、`planning-with-files`、`grilling` 执行；计划和记录只维护于此文档，避免改动其他实现任务的计划文件。

1. 已核对 `install.sh`、`configured-install.sh`、`Dockerfile`、`.dockerignore` 和 `README.md`：五项清单、三个空字段、固定 CA 路径以及 root 私有目录要求直接沿用现有契约。
2. 已读取主任务保存的 GNU readelf 2.44 静态 PIE 实测输出：ELF64 / little endian / `DYN` / `Advanced Micro Devices X86-64`，无 INTERP 和 NEEDED。校验字段按该证据实现。
3. 已实现固定输入/输出、路径与权限校验、证书解析、空模板检查、LF 源码复制、固定五项清单及 tar.gz 校验文件。
4. 本机只执行静态语法及差异检查，不运行组包脚本、产品程序或测试。组包正向与负向验收、程序部署和 Docker 部署由外层执行者在隔离的 Linux 环境分别执行；具体命令、产物摘要、逐项结果与未覆盖范围以该次交付的外层报告为准，不以源码文档中的阶段性记录替代。

静态检查命令：

```bash
bash -n deploy/nodes/rust-deploy/build-bundle.sh
git diff --check
```

远端验收使用专用 root 私有输入目录和从未存在的输出目录，每个失败用例使用独立目录，且不安装、不上报站点：

| 场景 | 预期 |
| --- | --- |
| 已验证的静态 amd64 程序 + 系统维护 CA bundle | 组包成功；程序未被执行 |
| 动态 ELF、有 INTERP/NEEDED、错误架构、非 ELF 或无 LOAD 段 | 拒绝，不能产生完成声明 |
| 缺失参数、重复参数、未知参数、相对输入路径 | 拒绝 |
| 已存在输出、输出为符号链接、输入或任一祖先为符号链接 | 拒绝，不覆盖原内容 |
| `/tmp`、非 root 所有或组/其他用户可写的输入/祖先目录 | 拒绝 |
| 空证书、损坏证书、私钥或其他 PEM 类型 | 拒绝 |
| 模板三个字段中任意一个已填写、缺失或重复赋值 | 拒绝，不执行模板 |
| 包内文本、五项清单、目录/文件权限、tar 成员清单 | LF；恰好五项且逐项通过；只含上面的固定文件 |
| 再次使用同一输出目录 | 拒绝，首次产物摘要保持不变 |
| tar.gz 独立 SHA256 校验，安全私有目录中解包 | 校验通过，内层 `SHA256SUMS` 再次通过 |

完成组包验收仍不代表 systemd/Docker 部署验收已完成。部署矩阵位于源码仓库 `deploy/nodes/rust-deploy/tests/acceptance.md`，自动化脚本与使用说明位于源码仓库 `deploy/nodes/rust-deploy/tests/run.py` 和 `deploy/nodes/rust-deploy/tests/README.md`，均不包含在二进制安装包中。

主机/Docker daemon 重启、真实旧 Python 后端及旧 SQLite/流量状态迁移仍未验收；合成 legacy 容器的迁移控制测试不能证明这些项目通过。其他未覆盖项见随包 `README.md` 和该次交付的外层报告。
