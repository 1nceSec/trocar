# skills/

你的方法论放这里：**每个子目录一份 `SKILL.md`**，引擎启动时按目录名排序全部拼进系统提示词。

```
skills/
  my-hunt/SKILL.md      挖洞打法
  my-redteam/SKILL.md   红队打法
```

`SKILL.md` 的 frontmatter 会被去掉，正文原样进提示词。想让某一段在引擎定期「重落地」时被重读，把它写成 `## 速查卡` 一节，并用一行 `---` 结束这一节——引擎取**第一份**带速查卡的 skill 的这一段。

仓库里不带任何 skill，这时用的是引擎内置的核心纪律（`trocar/methodology.py` 的 `DEFAULT_CORE`）：只有板怎么记、怎么和门禁配合、什么时候收工，不含打法。

## 还能叠什么

仓库根目录（或 `--root <目录>`）下这些都是可选的，给了就替换内置的，没给就用内置的：

| 文件 | 作用 |
|---|---|
| `AGENTS.md` | 身份与模式路由表。表格行 `\| 用户信号 \| \`mode\` \|` 会被引擎解析成选模式的触发词 |
| `modes/<mode>.md` | 某个 mode 的完整滤镜（报什么、路线图、门禁配合）；给了就整个替换该 mode 的内置版本 |
| `rules/boundaries.md` | 红线 |

不带这些文件，引擎照样能跑：内置的身份、四个 mode 的路线图与门禁口径、通用红线都在 `trocar/methodology.py` 里。

只想要引擎、方法论放在仓库之外：`python -m trocar run --root /path/to/my-specs --mode hunt --target …`，或设 `TROCAR_ROOT`。
