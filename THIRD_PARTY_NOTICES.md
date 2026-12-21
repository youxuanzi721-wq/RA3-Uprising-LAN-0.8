# 第三方声明

## Keystone Engine

`src/vendor/keystone` 保留 Keystone Engine 的 Python 绑定和配套 DLL。

原始版权：

```text
Copyright (c) 2016, Nguyen Anh Quynh.
All rights reserved.
```

原始许可全文保留在：

`src/vendor/keystone_engine-0.9.2.dist-info/LICENSE.TXT`

其许可允许在保留版权、许可条件和免责声明的前提下使用与再分发。

## Capstone

Capstone 用作反汇编和静态验证依赖，通过 `requirements.txt` 安装。其版权和许可由 Capstone 上游包提供，本仓库不将 Capstone 上游代码声明为本项目自有代码。

## PyInstaller

PyInstaller 仅作为构建工具使用，通过 `requirements.txt` 安装。构建工具的上游许可不由本仓库代替声明。

## 游戏与资源

《红色警戒 3》和《红色警戒 3：起义时刻》属于 Electronic Arts。本项目与 Electronic Arts 无隶属关系。

仓库不包含游戏主程序、完整 `Apt.big` 或玩家档案。

`src/data` 和冻结模块中可能包含由用户合法持有的游戏资源生成或用于适配这些数据的内容。MIT 许可证只覆盖本项目自有源码，不将游戏资产或第三方权利转授给下载者。发布者应确认有权分发相应数据；无法确认时，应改为在用户本机生成，而不是直接分发游戏资产。
