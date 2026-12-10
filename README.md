# skills-mngr

管理 Linux 上 `~/.agents/skills` 的顶层条目。守护进程运行时，普通目录扫描只列出已批准的条目，普通文件打开和属性查询也会拒绝访问未批准的条目。新条目默认待审，拒绝的条目保持隐藏。条目被删除、重建或被同名条目替换后，目录监视器会清除原来的决定。

## 构建和验证

需要 Go 1.25 或更新版本。项目包含生成好的 eBPF 对象。修改 `bpf/` 后，安装支持 BPF 目标的 Clang，再运行 `make generate`。

```sh
make
make test
sudo ./bin/skills-mngr selftest
```

运行需要 x86-64 Linux、可读的内核 BTF、已启用的 BPF LSM 和 root 权限。启动自检会用临时条目验证当前目录上的过滤行为。端到端自检会清空并重建当前目录下的 `.sandbox`，再于结束时删除它，可用 `--sandbox` 指向另一个专用测试目录。

## 日常使用

```sh
sudo ./bin/skills-mngr daemon
```

启动后在同一个终端输入 `list` 查看状态，`pending` 查看待审条目，`review` 逐项审批。也可以直接输入 `allow 名称`、`deny 名称`、`log` 或 `status`。输入 `quit` 或按 Ctrl+C 后，目录恢复完整可见，审批决定仍然保存在策略文件里。用 sudo 启动时，默认目录和策略对应发起 sudo 的用户。

如需在其他终端查询，可以在启动时追加 `--socket --socket-read-only`，然后运行 `./bin/skills-mngr list` 或 `./bin/skills-mngr status`。只传 `--socket` 时，同 UID 的进程也能发出审批请求。使用自定义 socket 时，客户端参数放在条目名称之前，例如 `./bin/skills-mngr allow --socket /run/skills-mngr/custom.sock 名称`。

## 已知限制

- 过滤面向运行期间的目录发现和普通路径访问。已知路径可能通过 `open(O_PATH)`、`chdir` 等操作暴露条目是否存在。 `readlink` 检查针对实际符号链接，普通文件和目录并不经过该链接钩子。
- 守护进程启动前已经打开的文件，以及通过目录外的其他路径可读的同一份内容，仍可能被访问。需要隔离不受信任的进程时，应另外限制其文件系统访问。
- 新建目录的普通文件写入也受打开检查约束。需要向待审目录写入文件时，可先在受管目录外完成安装，再移入审批。
