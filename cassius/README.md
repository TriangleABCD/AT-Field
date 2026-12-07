# Cassius —— TVM 侧的测试负载

名字取自《新世纪福音战士》的**卡西乌斯之枪**：`longinus` 是宿主侧那根枪，`cassius`
是与之成对的另一根——从 guest 侧去验 AT Field 的承诺。命名约定见
`docs/decisions/2026-10-29-naming-at-field.md`。

## 定位

- **将来**：一个由 AT Field 单步创建（`covh_promote_to_tvm`）出来的 TVM 里的负载，
  以 **VS-mode** 运行。内存由 TSM 从机密池分配、拷贝；G-stage 由 TSM 建；宿主看不到它的页。
- **现在**：只有骨架。`promote` / `run_tvm_vcpu` 还没实现，所以它**没有自动启动路径**，
  只能被人工跳进来冒烟（验证 gp/sp/.bss/UART 与链接布局）。

## 链接地址 = 将来的 GPA

链在 `0x9000_0000`（见 `cassius.lds`），刻意选在：
宿主 RAM 内、避开固件（`0x8000_0000`）与 longinus（`0x8020_0000`）、低于机密区起点
（`0x1_8000_0000`）。

将来 promote 的描述符里 `regions[0] = { gpa: 0x9000_0000, size: <镜像大小> }`，
TSM 把这段内容拷进机密池，并用**同样的 GPA** 建 G-stage 树（identity 映射）——
所以"链接地址 = guest 看到的地址"，guest 不需要自己开页表（`vsatp = 0`）。

## 构建

```bash
cd AT-Field/cassius && cargo build --release
# 或者在 run_cove 里：./build.sh（会把它提取成 images/cassius.bin）
```

`run_cove/run.sh` 目前只用 `-device loader` 把镜像**装进** `0x9000_0000`（不执行），
等 promote 接上之后由 TSM 从那里读。

## 待办

- [ ] `promote` 接上后，用描述符描述这段镜像并进入 VS 启动；
- [ ] 检查 1：读写自己的页；
- [ ] 检查 2：访问未映射 GPA → guest 页错误 → exit 交给宿主；
- [ ] 检查 3：COVG 调用；
- [ ] 检查 4：被定时器抢占。
