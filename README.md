# RA3 Uprising LAN Patch 0.8

《红色警戒 3：起义时刻》1.0 的局域网遭遇战恢复与稳定性修复补丁。

**本项目由姬免兔独立完成，社区无参考资料。**

通过与原版的对比扫描,确定起义时刻底层仍埋藏着大量且核心的网络协议,本项目通过原生函数移植、Apt 页面资源适配和运行时部署，恢复起义时刻的 LAN 建房、加入、玩家配置和开局能力。0.8 的重点是修复加入其他设备房间时由窄／宽字符串错映射引起的卡死、黑屏和堆破坏。

## 0.8 修复内容

- 将原版窄字符串赋值 `0x4CBFB0` 正确映射到起义窄字符串函数 `0x4D27D0`。
- 保留真正宽字符串 `0x4CC2D0 → 0x4D2AF0` 的映射。
- 共修正 9 处窄字符串原生引用，保留 6 处真正的宽字符串引用。
- 保留 LAN 结算“继续”返回大厅的既有修复。
- 支持保存联机名、档案名回退和双机不同名。

## 当前验证状态

- 修复实验版已完成：加入其他设备房间、第一局开始、结算后第二局开始。
- 正式版使用与实机验证相同的修复大厅模块。
- 正式源码自检与正式单文件程序自检均通过。
- 正式 0.8 单文件程序尚未重新完成一次完整的双机全流程回归，发布前应补做。

本仓库不包含外部大厅的未完成研究，也不宣称挑战模式、录像加载或其他未验证问题已经解决。

## 安装与使用

1. 准备受支持的《红色警戒 3：起义时刻》1.0 游戏目录。
2. 将构建得到的 `起义联机0.8.exe` 放到游戏根目录。
3. 确认根目录同时存在：
   - `Data/ra3ep1_1.0.game`
   - `RA3EP1_chinese_t_1.0.SkuDef`
   - `Data/Apt.big`
4. 两台电脑使用同一版本的 0.8 程序，并设置不同的联机名。
5. 启动程序，选择窗口化或全屏启动。

不要从网络下载来路不明的游戏主程序。程序会校验游戏版本，不支持时停止操作。

## 从源码验证与构建

需要 Windows、Python 3.10 或更高版本，以及可联网安装 Python 依赖的环境。

```bash
python -m pip install -r requirements.txt
python src/verify_source.py
python src/build.py
```

构建结果输出到仓库根目录：`起义联机0.8.exe`。

源码自检和构建过程不会启动游戏，也不会主动修改游戏文件。只有实际运行补丁并选择启动时，才会进入游戏部署流程。

详细说明见：

- [构建说明](docs/BUILD.md)
- [测试与验收](docs/TESTING.md)
- [技术与修复说明](docs/TECHNICAL.md)
- [已知问题](docs/KNOWN_ISSUES.md)
- [验证记录](VALIDATION.json)
- [贡献指南](CONTRIBUTING.md)
- [安全与边界](SECURITY.md)

## 源码结构

```text
src/
  launcher.py                         图形启动器与版本校验
  lan_return_injector.py              游戏进程部署基础设施
  lan_lobby_port_experiment_installer.py  大厅镜像部署
  build_lan_lobby_port_experiment.py  原版 LAN 函数移植与地址映射
  lan_native_room.py                  原生房间和玩家槽位
  lan_session_controller.py           UDP 会话
  lan_ui_controller.py                LAN UI 回调与查询
  lan_results_fix.py                  LAN 结算返回修复
  player_config.py                    联机名校验与保存
  verify_source.py                    便携源码自检
  build.py                            单文件程序构建
  analysis/                           RefPack 与 Apt 分析工具
  data/                               构建与运行所需的数据模块
  vendor/keystone/                    随包保留的 Keystone Python 绑定
  *.bin / *.json / *_disassembly.txt  冻结模块、清单与反汇编证据
```

## 许可证与数据边界

本项目自有源码采用 [MIT License](LICENSE)。

第三方组件与数据说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。本项目与 Electronic Arts 无隶属关系，不包含游戏主程序、完整 `Apt.big`、玩家档案或账号信息。

仓库中的部分数据文件用于适配用户合法持有的游戏资源，不应将它们视为 MIT 授权的游戏素材。发布衍生版本前，请确认自己有权分发这些数据；不能确认时，应改为在用户本机生成。

## 反馈与贡献

提交问题时请附上：

- 0.8 程序版本和哈希；
- 游戏主程序哈希；
- 主机与副机的操作顺序；
- 实际画面、是否黑屏／卡死以及日志；
- 是否双方使用同一版本。

不要上传完整游戏文件、玩家档案或包含私人信息的调试现场。


---

## 免责声明

本项目不分发任何 EA 游戏资产，仅作技术研究与兼容性参考；游戏相关版权与商标归 Electronic Arts Inc. 所有。详见 [DISCLAIMER.md](DISCLAIMER.md)。

