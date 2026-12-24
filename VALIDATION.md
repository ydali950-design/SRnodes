# 验证记录

本版本在独立Linux测试机的隔离环境中测试，网络仅回环，使用合成API、用户和凭据。没有向正式站点上报。原始私有诊断文件及测试环境地址不上传本仓库。

| 范围 | 结果 |
|---|---:|
| 完整运行时稳定路径 | 33项通过 |
| 实际systemd部署与回滚 | 13项通过 |
| 实际Docker部署与回滚 | 21项通过 |
| 组包校验 | 19项通过 |
| 最终诊断解析/mock回归 | 40项通过 |

部署测试涵盖首装、权限、重复执行不重启、输入冲突和配置篡改拒绝、真实失败升级及回滚后的TCP/UDP。测试直接以私有stdin调用install.sh，未把configured-install.sh首装入口写成已运行验收。Docker还验证了只读根、capabilities、无新权限、私有tmpfs、只读配置、无Python/shell及合成旧容器迁移。

即时发送测试仍未全部通过：100次AES专项85次成功，14条外层异常和1条认证拒绝；认证拒绝样本在两种分片方式下均被固定旧参考与Rust拒绝。后续40次AES为28次成功，12条外层异常在两种分片下也均被双方混淆层拒绝。零内核抓包丢失、无对照工具异常。正常结果与拒绝结果分别保留，不能解释为正式替换验收通过。

已完成6.3 Astra与6.2 Astra极高模式的独立静态审计及交付复核；审计不能证明没有其他缺陷。测试后已核对环境恢复，未改变生产节点。

## 复测入口

```bash
cargo test --locked --manifest-path deploy/nodes/rust-runtime-daemon/Cargo.toml
python3 -m unittest discover -s deploy/nodes/rust-runtime-acceptance -p 'test_*.py'
```

完整运行时及部署测试必须先建立隔离环境，不能直接在生产机执行。参见 [运行时验收说明](deploy/nodes/rust-runtime-acceptance/README.md)、[部署验收说明](deploy/nodes/rust-deploy/tests/README.md)。
