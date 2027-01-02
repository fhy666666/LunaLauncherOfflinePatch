# LunaLauncherOfflinePatch

A patch that allow you add an offline account without having an Microsoft account in LunaLauncher.

“lunalauncher在添加离线账号前强制添加microsoft账号，我有microsoft账号但是我也有反骨，如何在Lunalauncher安装完毕的情况下强行注入离线账号”

“得到离线账户后依然要求microsoft登录，源码我放在了E:\LunaLauncher\LunaLauncherSourceCode，将“正版验证”都删掉，我讨厌正版验证”

“将这个.py改成适合发在github上，给所有人用的形式”

“弹了个黑框就没了，我要能看到运行结果”

...各位，需要注意的是，这是我用deepseek+xqc式编程提示词做出来的，如果有非常难崩的bug还请多包涵，或者让deepseek再改改，反正LunaLauncher是开源的，能省一点token是一点。

我们都热爱并支持正版，只是我们充满了反骨，偏不想提前拉一个Microsoft账号出来，对吧？

以下就是Deepseek给我生成的了。

# LunaLauncherOfflinePatch

面向 **Windows x64 版 LunaLauncher** 的本地补丁工具，用于移除启动器端的 Microsoft 账号 / Minecraft 游戏所有权门槛，让离线账号可以直接添加并启动。

脚本只修改本机的 `lunalauncher.exe` 和 `lunalauncher-cli.exe`，不触碰 Minecraft 游戏文件、存档、账号数据或网络服务。

> English: A dependency-free Python script that removes LunaLauncher's Microsoft-account / Minecraft-ownership gates from the local Windows x64 binaries. Tested on `12.0.0-20261219`.

## 支持版本

| LunaLauncher 版本 | `lunalauncher.exe` | `lunalauncher-cli.exe` | 状态 |
|---|---|---|---|
| `12.0.0-20261219` | 支持 | 支持 | 已测试 |
| `12.0.0-20261229` | 支持 | 支持 | 已测试 |
| `v12.0.0-20270102r3` | 支持 | 支持 | 已测试 |

脚本不再按版本号限制：写入前用函数字节特征定位补丁点并核对状态，版本字符串只用于显示和备份目录名。若更新后函数布局变化到特征无法匹配，脚本会报错并保持文件不变。

## 要求

- Windows 10 / 11 x64
- Python 3.9+（无需安装任何第三方包）
- 修改前 Launcher 必须完全退出

## 使用

### 双击使用（Windows）

- 双击 `check.bat`：查看补丁状态，结果会停在窗口中
- 双击 `apply.bat`：备份并应用补丁，结果会停在窗口中
- 双击 `restore.bat`：从备份还原，结果会停在窗口中

直接双击 `patch_license.py` 也可以：默认执行 `--check`，并且脚本会自动等待回车后再关闭窗口，因此输出和报错都能看到。

### 命令行使用

```powershell
# 查看当前补丁状态（默认动作，不写入任何文件）
python patch_license.py --check

# 备份原文件并应用补丁
python patch_license.py --apply

# 从备份还原
python patch_license.py --restore
```

脚本会尝试自动定位安装目录，包括便携安装 `<盘符>:\LunaLauncher`、`%LOCALAPPDATA%\Programs\LunaLauncher`、`Program Files` 等常见位置。也可以手动指定：

```powershell
python patch_license.py --apply --launcher-dir "E:\LunaLauncher"
```

可用选项：

| 选项 | 说明 |
|---|---|
| `--check` | 只显示状态（默认） |
| `--apply` | 备份并应用补丁 |
| `--restore` | 从备份恢复原始文件 |
| `--dry-run` | 配合 `--apply`，只显示将要执行的操作 |
| `--launcher-dir PATH` | 指定 LunaLauncher 安装目录 |
| `--backup-dir PATH` | 指定备份根目录 |
| `--force` | 跳过“启动器正在运行”的检查 |
| `--pause` | 结束前等待回车，便于查看输出（无参数双击运行时会自动启用） |
| `--version` | 显示工具版本与支持的 Launcher 版本 |

如果 LunaLauncher 安装在 `Program Files` 下，请以管理员身份打开终端再执行。执行前请先退出 Launcher 及其后台进程（如 `lunalauncher-cli.exe`、`luna-neo-ui.exe`）。

## 补丁内容

针对 `12.0.0-20261219`：

| 位置 | 修改 |
|---|---|
| `AccountList::anyAccountIsValid` | 恒返回 `true`，不再要求存在拥有 Minecraft 的 Microsoft 账号 |
| `AccountList::canAddOfflineAccount` | 恒返回 `true` |
| `AccountList::createOfflineAccount` 内联门禁 | 直接跳过 Microsoft / 所有权检查 |
| `LaunchController::decideLaunchMode` | 跳过 MSA、`ownsMinecraft`、账号在线状态检查，保留 Normal / Offline 启动模式语义并返回 `Continue` |

对应的源码级修改可参考上游源码中的 `AccountList.cpp`、`LaunchController.cpp`、`AccountListPage.cpp` 等文件。

## 备份与还原

首次应用补丁时，原文件会自动保存到：

```
<launcher-dir>\license-patch-backup\<version>\<binary>.orig
```

例如：

```
E:\LunaLauncher\license-patch-backup\12.0.0-20261219\lunalauncher.exe.orig
E:\LunaLauncher\license-patch-backup\12.0.0-20261219\lunalauncher-cli.exe.orig
```

执行 `--restore` 会将这些原始文件写回安装目录。恢复前同样需要退出 Launcher。

## 注意事项

- 该补丁修改本地二进制文件，数字签名会失效；个别安全软件可能提示或拦截。
- 在线模式服务器仍会在服务端校验正版会话；离线账号适用于离线模式或关闭 `online-mode` 的服务器。
- 脚本不会联网，所有操作都在本地完成。
- LunaLauncher 的更新或修复安装会覆盖这两个 exe；更新后请重新执行 `--check` / `--apply`。
- 备份目录里保留的是原版文件；升级 Launcher 后不要用旧版本备份去还原新版本二进制。

## 适配新版本

脚本通过字节特征定位四个补丁点，不依赖固定偏移；启动器小版本更新通常可以直接使用。若特征匹配失败，需要按新版本更新脚本中的签名（`_ANY_SIG`、`_CAN_SIG`、`_GATE_*`、`_DECIDE_*`）。欢迎提交 Pull Request。

## License

MIT，见 [LICENSE](LICENSE)。

