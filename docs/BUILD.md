# 构建说明

## 环境

- Windows 10／11，x64。
- Python 3.10 或更高版本；当前验证使用 Python 3.12。
- 游戏为《红色警戒 3：起义时刻》1.0 x86。
- 需要安装 `requirements.txt` 中的 Capstone、Keystone Engine 和 PyInstaller。

当前验证依赖版本：

```text
capstone==5.0.9
keystone-engine==0.9.2
PyInstaller==6.22.3
```

`src/vendor/keystone` 中保留了配套 Python 绑定和 DLL，便于复查。Capstone 与 PyInstaller 仍通过 Python 环境安装。

## 安装依赖

在仓库根目录执行：

```bash
python -m pip install -r requirements.txt
```

若当前 Python 已配置项目虚拟环境，应优先使用该环境。不要把构建依赖安装进游戏目录。

## 源码自检

```bash
python src/verify_source.py
```

自检覆盖：

- 房间源码与冻结模块一致；
- 管理器模块哈希与映射；
- 大厅冻结镜像可确定性重建；
- 联机名保存、重开、非法输入和双机不同名；
- UTF-8 与 UTF-16LE 编码；
- 结算返回资源和受支持的游戏输入版本。

自检不启动游戏，不修改 `Apt.big`。

## 构建单文件程序

```bash
python src/build.py
```

输出：

```text
仓库根目录/起义联机0.8.exe
```

该命令只运行 PyInstaller，不启动游戏，不修改游戏文件。

## 构建前后检查

1. 先执行源码自检。
2. 构建成功后记录 EXE 的 SHA-256。
3. 对照正式版当前 EXE 哈希：
   `32c17dc07a8836f1330d2b1e042f386d7cf463ffa706acfff7dc4004133330db`。
4. 新构建产物只有在验证内容一致时，才能视为同一版本。
5. 新机器或新 Python 环境不要直接宣称字节级一致；应记录实际哈希并重新验收。

## 数据文件

`src/data` 与冻结的 `.bin` 文件是构建输入，不应被 `.gitignore` 排除。

其中部分适配数据由游戏资源生成。发布者应确认拥有相应游戏并有权分发这些数据。不能确认时，应在发布前改为本机生成流程，而不是直接分发游戏资产。

## 常见问题

- `No module named capstone`：依赖未安装，先执行依赖安装。
- PyInstaller 构建成功但游戏拒绝启动：检查游戏主程序哈希，不要跳过版本守卫。
- 构建后的哈希不同：先记录差异，不要直接覆盖正式版；比较源码、构建依赖和生成模块。
- 没有游戏文件：源码自检仍可执行，但实机验收无法进行。
