# keyring-terminal

在 Linux 的 SSH 或本地终端中，运行 `unlock` 就能解锁当前用户的 GNOME 登录密钥环。输入密码时终端不回显。解锁后，重新执行刚才失败的命令。已经解锁时，`unlock` 只确认状态。使用 `unlock -h` 或 `unlock --help` 查看帮助，不连接密钥环或要求密码。

[终端启动脚本](remind.sh)在交互式 Bash 和 Zsh 中检查锁定状态。[提醒服务](keyring-reminder.service)在程序请求解锁时向发起请求的终端发送提示。同一终端的两种提醒共享 60 秒冷却时间。其他终端独立计时。

## 命令

| 命令 | 行为 |
| --- | --- |
| `unlock` | 解锁当前 login 集合，必要时安全地读取密码。 |
| `unlock --status` | 只读查询当前 login 集合是否锁定。 |
| `unlock --lock` | 锁定现有 login 集合，已锁定时保持不变。 |
| `unlock -h` / `unlock --help` | 显示帮助。 |

状态查询成功时返回 0，无论当前是否锁定；查询失败返回 1。
锁定使用 Secret Service 标准 Lock 接口，确认实际状态后才返回成功。
两者不创建加密会话、不自动启动密钥环服务、不请求密码；
若服务要求交互提示，锁定命令返回错误，不会弹窗。

## 构建和安装

需要 Linux、Rust 2024 工具链（本机使用 Rust 1.95）、C 链接器、pkg-config 和 GLib/GIO 开发文件。运行时需要 `libsecret-1.so.0`、GNOME Keyring、用户会话 D-Bus、systemd 用户服务、`systemd-ask-password`、`busctl` 和 `timeout`。密钥环服务程序的路径须为 `/usr/bin/gnome-keyring-daemon`，并且已有 `login` 集合。

在仓库根目录执行下面的命令。请先确认 `~/.local/bin` 在 PATH 中，且下列安装路径没有与其他工具重名。

```bash
./install.sh
systemctl --user enable --now "$HOME/.local/share/keyring-terminal/keyring-reminder.service"
```

[安装脚本](install.sh)会构建两个 Rust 程序并覆盖以下用户文件。它不会修改 Shell 配置或自行启停服务。

- `~/.local/bin/unlock`
- `~/.local/share/keyring-terminal/` 下的 `keyring-reminder`、`remind.sh` 和 `keyring-reminder.service`

要在新终端显示提醒，将下行加入 `~/.zshrc` 或 `~/.bashrc`。如果 Bash 登录会话没有加载 `~/.bashrc`，也将它加入实际使用的 Bash 登录启动文件。已有此行时无需重复添加。

```bash
if [[ $- == *i* ]]; then . "$HOME/.local/share/keyring-terminal/remind.sh"; fi
```

## 更新和检查

在仓库里修改源码。已安装的程序和服务配置会保持原状，直到重新安装并重启提醒服务。

```bash
cargo fmt --check
cargo clippy --locked --release --all-targets -- -D warnings
cargo test --locked --release
./install.sh
systemctl --user daemon-reload
systemctl --user restart keyring-reminder.service
systemctl --user is-active keyring-reminder.service
journalctl --user -u keyring-reminder.service -b -n 10
```

服务启动后应处于 `active` 状态。日志中的 `Ready for Secret Service unlock requests` 表示已经订阅请求。可以用以下命令只读检查密钥环，`b true` 表示锁定，`b false` 表示已解锁。

```bash
busctl --user get-property org.freedesktop.secrets \
  /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked
```

## 兼容性和隐私

- [解锁程序](src/main.rs)通过加密的 libsecret 会话调用 GNOME 私有接口 `UnlockWithMasterPassword`。GNOME 升级后该接口可能变化。仅在交互终端按提示输入密码，请勿将密码写进命令行。
- [监听器](src/bin/keyring-reminder.rs)需要用户总线允许 `BecomeMonitor`。它只订阅 Secret Service 的 `Unlock` 和 `Prompt` 调用，按消息头定位进程，并另行查询锁定状态。它不读取凭据内容。
- 监听器仅向能够确认归属的用户伪终端发送消息。没有控制终端、退出过快或无法检查进程归属的程序可能收不到提醒。去重记录保存在 `$XDG_RUNTIME_DIR/keyring-reminder/` 中，包含会话编号和单调时钟时间。
- 要单独关闭访问时提醒，运行 `systemctl --user disable --now keyring-reminder.service`。终端启动检查和手动解锁仍可使用。

## 提醒链路的隔离验收

Linux CI 使用独立 D-Bus 总线、合成的 Secret Service 和真实 PTY 验证提醒，
不会访问真实密钥环、读取密码或修改当前用户的终端配置。
本地复测需要系统 Python 的 PyGObject（Debian/Ubuntu: `python3-gi`）和
`dbus-daemon`，以及上述 Rust 构建依赖：

```bash
cargo build --locked --release --bins
/usr/bin/python3 tests/reminder_e2e.py
```

覆盖启动与访问提醒共用冷却时间、Unlock 与 Prompt 请求分别触发、
不同 PTY 会话的独立计时、已解锁静默、无控制终端请求忽略和服务不可用提示。
同时验证只读状态、锁定幂等、拒绝交互提示及服务异常。
实际密码解锁、真实 GNOME Keyring 版本兼容性及用户会话的 systemd 服务
仍需在目标 Linux 上单独验收；隔离测试不会尝试这些操作。
