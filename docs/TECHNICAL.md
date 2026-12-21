# 技术与修复说明

## 0.8 的核心故障

加入其他设备房间时，原版窄字符串赋值函数 `0x4CBFB0` 曾被错误映射到起义宽字符串函数 `0x4D2AF0`。

错误链：

```text
0x4CBFB0 → 0x4D2AF0
→ 宽字符串复制器 0x4D2270 将源长度按宽字符计算
→ msvcr80.memcpy 向窄字符串缓冲区复制过长数据
→ 后继堆块 size 字段被覆盖
→ 后续堆 unlink 访问错误并卡死
```

正确映射：

```text
0x4CBFB0 → 0x4D27D0
```

真正的宽字符串映射保持不变：

```text
0x4CC2D0 → 0x4D2AF0
```

## 实机异常证据

异常写入现场：

```text
写入模块：msvcr80.memcpy
写入后 EIP：0x78DC5110
业务调用者：0x004D2287
上层：0x004D1CBC → 0x004D2B28
复制长度：0x10
```

堆头变化：

```text
写入前：00 38 30 38 3d 00 00 80
写入后：00 38 30 38 36 2c 54 54
```

后继块 size 从 `0x8000003D` 变为 `0x54542C36`。两个 4 字节硬件写断点已验证，DR7 为 `0x00DD0005`。

## 实机验证

修复实验版完成了：

1. A 卡台式机加入 N 卡台式机房间；
2. 成功进入房间，原先同一步骤必现卡死；
3. 第一局成功开始；
4. 结算后第二局成功开始；
5. 验证期间游戏持续运行，额外断点为 0。

正式版与实机验证使用相同的修复大厅模块：

- 修复模块：`2ac0462c4c36cf034ec942b5b4a349852afe96655e31dfd50a3486ed3b2e7710`
- 完整加载镜像：`6ea54cb085aa77878c837c14659e798d61a8acafcfdffd67d469bce7a05b214c`

正式版不包含全量堆事件诊断环。正式 EXE 已进行便携源码自检和单文件自检，但尚未重新完成一次正式版双机全流程回归。

## 地址与版本

支持的游戏主程序 SHA-256：

`19b3542a7d2f7a050b16b2ea5e4ba0231b13c3fb7fcdb2c3e89767d4d354430b`

实际使用的 Apt SHA-256：

`3a4cd06eb9ed23cd0c07b181c47ee9885e5736d8bf73e8bdd8430f29645cae31`

正式 0.8 EXE SHA-256：

`32c17dc07a8836f1330d2b1e042f386d7cf463ffa706acfff7dc4004133330db`

## 源码组成

- `build_lan_lobby_port_experiment.py`：原版 LAN 函数移植、精确原生匹配和 0.8 字符串映射。
- `lan_manager_port_installer.py`：管理器移植模块部署。
- `lan_lobby_port_experiment_installer.py`：真实大厅完整镜像与部署。
- `lan_native_room.py`：真实房间和本地槽位。
- `lan_session_controller.py`：轻量 UDP 会话。
- `lan_ui_controller.py`：Apt 查询、消息和 LAN 回调。
- `lan_results_fix.py`：LAN 结算继续返回大厅。
- `player_config.py`：联机名规范化、原子保存与档案回退。
- `verify_source.py`：无游戏自检。

## 边界

0.8 针对已经实锤的字符串映射错误。录像加载、挑战模式、外部大厅、其他界面问题或尚未抓到的异常，不在本版已验证范围内。
