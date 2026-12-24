# Rust 普通上报控制面基础

这是 SSR 全 Rust 迁移的控制面库，尚不是可替换当前节点的完整服务。它不包含 SSR 监听、加密、混淆、TCP/UDP 转发、账户同步循环或 HTTP 客户端。

保持当前普通上报：`POST /mod_mu/users/traffic`，查询参数由调用方添加 `node_id`、`key`，请求正文只有 `data` 数组及其中的 `u`、`d`、`user_id`。没有序号、确认队列、SQLite 或失败自动重放。当前库不会发出任何网络请求。

## 已核对的来源

- 站点 `app/Controllers/Mod_Mu/UserController.php::addTraffic/applyTraffic`：请求字段与成功响应 `{"ret":1,"data":"ok"}`。
- 固定 `ydali950/jz-slim` 镜像的实际 `web_transfer.py::push_db_all_user/update_all_user`：采样增量、请求前推进基线、空数组提交、同一用户多行保持。
- `deploy/nodes/jznode.sh`：`WEBAPI_URL`、`WEBAPI_TOKEN`、`NODE_ID`；普通上报不依赖 `JZ_TRAFFIC_STATE_DIR`。
- `database/schema.sql`：第511行 `ss_node.id`、第599行 `user.id`、第671/674行 `user_traffic_log.user_id/node_id` 为有符号 INT；第605/606行及第672/673行 `u/d` 为有符号 BIGINT。

## 公开 API

- `NodeConfig::from_values(&BTreeMap<String, String>)` / `from_env()` 读取三个现有配置；只提供 `site_url()`、`webapi_token()`、`node_id()`。配置不实现 `Debug` 或 `Serialize`，错误不包含输入内容。站点限定为 HTTPS 根地址，节点 ID 是无前导零的正整数，范围为 `1..=2147483647`，对应数据库有符号 INT。
- `TrafficRequest { data: Vec<TrafficRow> }` 与 `TrafficRow { u, d, user_id }` 在内存中使用 `u64`。调用方必须通过 `from_json()` / `to_json()` 读写请求：除拒绝字符串数字、负数、浮点数、重复字段及未知请求字段外，两种方法都会核验 `u/d` 范围为 `0..=9223372036854775807`、`user_id` 范围为 `1..=2147483647`。直接调用 serde 不替代这两个入口的数值校验。
- `parse_traffic_response(status, body)` 核对 HTTP 2xx 与 `ret=1/data="ok"`；错误正文、域名、口令不会进入错误字符串。
- `PlainTraffic::capture(snapshot)` 先校验整批快照的端口、用户归属及相同数值边界，通过后返回本次请求并立即推进内存基线。`report_once(snapshot, send)` 每次只调用一次发送闭包，无效快照不调用发送闭包；发送失败不会回退基线，也不会保留待报请求。
- `forget_stopped_port(port, user_id)` 只用于转发端口已经停止且尾流量已采样的生命周期边界；必须由调用方证明此顺序。错误归属被拒绝。

调用方必须保证同一个 `PlainTraffic` 实例只服务一个转发进程，并串行化快照采样、端口删除和用户映射变更。相同端口换用户必须先完成旧端口停止/尾流量采样；否则返回 `traffic_user_port_binding_changed`。不能把旧实例累积计数交给新实例，否则会重复上报。

## 兼容性边界

当前保留原 Python 的计数回退算术：总计数未增加则跳过；任一方向回退但总量增加时，提交当前整份计数并加到已有基线。该行为不是修正后的新计费策略，真实转发生命周期应通过明确停止/移除端口重建计数边界。整数加法改为检查溢出，且无效快照不会部分修改内存基线。

单字段范围检查不代表服务端计费算术已全面防溢出。`u+d` 总和、同次多行累计、流量倍率运算，以及数据库已有值与新流量相加，都可能超出服务端数值范围；本库没有数据库当前值与事务控制权，不能完整解决这些情况，服务端仍需在实际运算与写入边界单独验证。

失败提交与突然退出不保证补报。不能把请求只发送一次描述成服务端计费成功。需要结合后续 HTTP/TLS、SSR 数据面、停用账户、用户换端口和客户端联调验证。

## 验证

```sh
cargo fmt --manifest-path deploy/nodes/rust-control/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-control/Cargo.toml --all-targets --locked --offline
cargo test --manifest-path deploy/nodes/rust-control/Cargo.toml --locked --offline
```

本任务本地只运行格式及编译检查；遵照用户要求，单元测试执行交给独立 Linux 测试机。库中测试覆盖请求字段、数据库数值边界、成功/拒绝响应、失败不重放、快照原子性、端口归属、原计数回退语义与内部累加溢出。
