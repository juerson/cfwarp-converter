# cfwarp-converter

cfwarp转换工具集，将 Cloudflare WARP 官方的 WireGuard（AmneziaWG ） 和 Masque 协议接口转换到第三方代理软件中使用。

一对一转换的部分旧代码在分支：https://github.com/juerson/cfwarp-converter/tree/sing

### 一、支持

| 客户端 / 内核 | WireGuard | MASQUE | [AWG (AmneziaWG)](# "基于 WireGuard 协议而升级，详情：https://github.com/amnezia-vpn/amneziawg-go") | 前三列任意支持项 + OpenVPN |
| --- | :---: | :---: | :---: | :---: |
| Throne for PC / Android | ✅ | ✅ | ✅ | ❌ |
| [NekoBox by qr243vbi](# "v5.11.28.3 版本为基准") | ✅ | ❌ | ✅ | ❌ |
| [NekoBox For PC](# "v4.0.1-v4.2.7 老版本") / Android     |     ✅     | ❌ | ❌ | ❌ |
| v2rayN / v2rayNG | ✅ | ✅ | ❌ | ❌ |
| [Hiddify](# "新版支持") for PC / Android | ✅ | ✅ | ✅ | [❌](# "没有用到 OpenVPN") |
| [sing-box 内核](# "包括桌面端 SFW 和安卓端 SFA") | ✅ | ❌ | ❌ | ✅ |
| sing-box-lx 内核 | ✅ | ✅ | ✅ | ✅ |
| [mihomo 内核](# "包括对应的桌面端和移动端，比如：Clash Verge rev、Clash Party、FlClash 等") | ✅ | ✅ | ✅ | ✅ |
| [clash-rs 内核](# "包括桌面端 clash-nyanpasu 里面有一个 clash-rs 内核可切换使用") | ✅ | ❌ | ❌ | ❌ |

##### 1、sing-box 内核代表

+ [Throne for PC](https://github.com/throneproj/Throne)（支持 AmneziaWG 和 Masque 协议）
+ [Throne for Android](https://github.com/throneproj/ThroneForAndroid) （支持 AmneziaWG 和 Masque 协议）
+ [NekoBox for Android](https://github.com/MatsuriDayo/NekoBoxForAndroid)（暂不支持 AmneziaWG 和 Masque 协议）
+ [NekoBox by qr243vbi](https://github.com/qr243vbi/nekobox/releases/tag/5.11.28.3)（支持 AmneziaWG）
+ [NekoBox by MatsuriDayo（原作者版本）](https://github.com/MatsuriDayo/nekoray) 和接力者 [throneproj](https://github.com/throneproj/Throne/releases/tag/4.2.7) v4.2.7之前的低版本（不推荐使用它）
+ [Hiddify app](https://github.com/hiddify/hiddify-app) （支持 AmneziaWG 和 Masque 协议）
+ [sing-box](https://github.com/SagerNet/sing-box) SFW桌面程序或内核裸跑，运行命令：**sing-box run -c config.json** （暂不支持 AmneziaWG 和 Masque 协议）
+ [sing-box-lx](https://github.com/Leadaxe/sing-box-lx) 内核裸跑，运行命令：**sing-box run -c config.json**（支持 AmneziaWG 和 Masque 协议）
+ ……

##### 2、xray 内核代表

+ [v2rayN](https://github.com/2dust/v2rayN)（暂不支持 AmneziaWG 协议；8.x 支持 Masque）
+ [v2rayNG](https://github.com/2dust/v2rayNG)（暂不支持 AmneziaWG 协议；2.4.3+ 支持 Masque）
+ ……

##### 3、mihomo 内核代表

+ [Clash Party](https://github.com/mihomo-party-org/clash-party)
+ [Clash Verge rev](https://github.com/clash-verge-rev/clash-verge-rev)
+ [Clash Meta for Android](https://github.com/MetaCubeX/ClashMetaForAndroid)
+ [FlClash](https://github.com/chen08209/FlClash)
+ [Clash Mi](https://github.com/KaringX/clashmi)
+ [Pandora-Box](https://github.com/snakem982/Pandora-Box)
+ [Chimera](https://github.com/MFSGA/Chimera)
+ [mihomo](https://github.com/MetaCubeX/mihomo) 内核裸跑，运行命令：**mihomo.exe -f config.yaml -d .**
+ 上面列举的，如果使用最新版本的，其内核mihomo都会更新，理论上都支持 AmneziaWG 和 Masque 协议
+ ……

##### 4、clash-rs 内核代表

+ [clash-rs](https://github.com/ibigbug/clash-rs) 内核裸跑，运行命令：**clash-rs.exe -f config.yaml -d .**
+ [clash-nyanpasu](https://github.com/LibNyanpasu/clash-nyanpasu) 客户端，切换 clash-rs 内核跑


#### 温馨提示：

- 1、如果你使用的代理软件，不在上面所列范围，也可能能使用，取决要执行的内核是否支持WireGuard、Masque、AmneziaWG、OpenVPN，是否要节点转换(代理软件内置节点转换，是否丢失字段，转换失败)，自己动脑判断/处理。

- 2、WireGuard 协议的升级 AmneziaWG 协议，加入了垃圾数据包进行混淆，提高抗DPI识别能力，连接使用成功率很高，目前发现只有几个失败的，使用 WireGuard 协议的，推荐添加CLI命令 `--amnezia` 参数转换为 AmneziaWG 协议使用，或者网页端操作获取订阅URL。

- 3、支持 OpenVPN 通过 WireGuard 拨号进行链式代理（有的直连被墙，无法连通），获取免费的日本家宽IP地址，节点有的不可用有的速度慢，只能用刀刃上，节点可能失效，还要不定时更新一下订阅（重新拉取订阅内容）。**OpenVPN 来源：**[Link](https://www.vpngate.net/cn/)

- 4、数据源`ip.txt` 和 `result.csv` ，需借助其它工具优选。注意，转换时，**不要用错 txt/csv 数据(具体还看你替换的数据)**，避免用错导致测试延迟、连接都失效。

- 5、使用过程，如果发现测试延迟都失败，可以考虑更换测试延迟的URL，例如：

  ```txt
  https://cp.cloudflare.com/generate_204
  https://www.gstatic.com/generate_204
  https://www.google.com/generate_204
  ```

- 6、裸核跑代理的，可以在浏览器中打开对应的控制面板切换节点

  **sing-box(-lx) 裸核**

  （1）访问本地版 http://127.0.0.1:9091 或者访问官网 https://sing-box-dashboard.sagernet.org/
  填URL： http://127.0.0.1:9091

  （2）访问本地版 http://127.0.0.1:9090 或者访问官网 https://metacubex.github.io/metacubexd/ 
  填后端地址：http://127.0.0.1:9090

  正式使用代理，要在操作系统的网络中，填代理地址：127.0.0.1:2080

  **mihomo / clash-rs 裸核**

  （1）访问本地版 http://127.0.0.1:9093/ui/ 点 metacubexd 或者访问官网 https://metacubex.github.io/metacubexd/ 
  填后端地址：http://127.0.0.1:9093

  正式使用代理，要在操作系统的网络中，填代理地址：127.0.0.1:10801

  注意：**clash-rs** API服务需要secret密码，自己在配置文件中修改，或转换前在`配置文件\clash-rs.yaml`中修改 `secret: "clashrs-9093"`。

- 7、v2rayN/v2rayNG 的 masque 链接会带上服务器证书指纹（v2rayN 的 CertSha / v2rayNG 分享链接里的 pcs 参数，即服务器证书 DER 的 SHA-256，只能在线 QUIC 握手抓取、无法离线推导），用于证书固定（pinning）：固定逻辑为「缓存未过期（7 天，看 `配置文件\masque-cert-sha.json` 的 updated）直接复用 → 过期/文件不在就自动重抓并更新缓存 → 重抓失败就报错停止生成（避免产出不可用链接）」。指纹不是必须固定：团队版和消费者版的 `consumer-masque` / `zt-masque` 等 SNI 由 Cloudflare 共用同一张证书，自动抓到的值一致；如果不想固定，可以删除 `masque-cert-sha.json` 中对应条目并让客户端留空，改走系统 CA 校验，证书轮换时也不会失效。`--cert-sha` 只覆盖本次生成、不写入缓存（避免手误填错的值长期污染缓存），也不做连通性验证（v2rayNG 节点编辑页可以抓到指纹）。


### 二、使用

以Windows为例，执行下面命令，其它系统自己探索。

```cmd
# 检查本机是否安装python，没有就安装，不懂就问AI怎么安装python
python --version
python3 --version

# 创建虚拟环境，项目依赖隔离
python -m venv venv

# 激活虚拟环境
venv\Scripts\activate
.\venv\Scripts\Activate.ps1 # 使用 PowerShell

# 升级 pip，避免安装依赖时，提示要升级 pip
python -m pip install --upgrade pip

# 安装依赖
pip install -r requirements.txt
pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple # 如果下载速度较慢，可以使用国内镜像源

# (可选)注册(执行一次即可，更换成自己唯一的 WireGuard、MASQUE 私钥才执行，避免滥用)
python register.py
# (可选)CLI命令 -- 查看帮助
python main.py -h
# (可选)开启本地http服务，网页上可以选客户端操作，获取订阅URL
python main.py server
# (可选)开启本地http服务，并提供给局域网其它设备订阅（跨设备使用）
python main.py server --host 0.0.0.0
```

前面执行一遍，下次再使用，就执行：

```cmd
# 激活虚拟环境(上次执行命令，已经将依赖安装好)
venv\Scripts\activate

# (可选)注册(执行一次即可，更换成自己唯一的 WireGuard、MASQUE 私钥才执行，避免滥用)
python register.py
# (可选)CLI命令 -- 查看帮助
python main.py -h
# (可选)MASQUE 分享链接：v2rayn=PC 端 v2rayn://masque/<json>，v2rayng=安卓端 masque://
python main.py v2rayn --protocol masque --limit 30
python main.py v2rayng --protocol masque --limit 30
...
```

#### 可选：Cloudflare Zero Trust（WARP Teams）

默认 `python register.py` 注册的是消费者版 WARP。如果组织允许自建 WARP 设备，可额外传入团队名（`<team>.cloudflareaccess.com` 中的 `<team>`）：

```cmd
# 方式一：Access Service Token（非交互，适合脚本或计划任务）
set CF_CLIENT_ID=xxxxxxxxxxxxxxxx
set CF_CLIENT_SECRET=yyyyyyyyyyyyyyyy
python register.py --type masque --team your-team
# 或者 python register.py --type wireguard --team your-team
# 也可以直接用参数传入（等价于上面的环境变量）
python register.py --type masque --team your-team --access-client-id xxxxxxxx --access-client-secret yyyyyyyy

# 方式二：浏览器登录后粘贴回调（不传 Service Token 时会提示）
python register.py --type masque --team your-team
# 或者 python register.py --type wireguard --team your-team
# 浏览器打开 https://your-team.cloudflareaccess.com/warp 完成登录，
# 把跳转的 com.cloudflare.warp://.../auth?token=... 粘贴回终端

# 也可以直接传回调地址或 Access JWT
python register.py --type wireguard --team your-team --access-jwt "com.cloudflare.warp://..."
```

说明：

- 不传 `--team` 时，`register.py` 的行为与原来完全一致，仍注册消费者版 WARP。

- **Service Token 在哪拿、怎么放行**：
  
  1. Zero Trust → `Access controls` → `Service credentials` → `Service Tokens` → `Create Service Token`。`Client Secret` 只在创建成功时显示一次。
  2. 同一个控制台 → `Access controls` → `Policies` → 新建策略：**Action 选 `Service Auth`（不是 `Allow`）**，Include → 选择器 `Service Token` → 选中刚创建的 Token → 保存。
  3. 把这个策略加到设备注册权限：`Team & Resources` → `Devices` → `Management` → `Device enrollment` → `Device enrollment permissions` → `Manage` → `Policies` 标签（`add existing policy` 下拉框）→ 添加第 2 步的策略 → `Save`。
  4. 验证：用团队版凭证执行一次 `register.py`，在 `Team & Resources` → `Devices` 里新设备的 `Email` 显示为 `non_identity@<team>.cloudflareaccess.com`，说明走的是 Service Token。
  - 注意：它不在 `Access controls` → `Applications` 的普通应用列表里，而是 WARP 设备注册专用权限；用浏览器登录拿 `--access-jwt` 时不需要这一步。
  
- 注册结果会在配置里写入显式标记，`main.py` 只按标记决定默认端点，不再靠 `server_name` 猜测账号类型：
  - `配置文件/masque-config.json` 的 `"warp_mode": "consumer" | "zero_trust"`；
  - `配置文件/wg-config.conf` 首行的 `# warp-mode: consumer | zero_trust`。
  - 旧配置没有标记时：MASQUE 若带 `zero_trust` 团队名或端点 IPv4 在 `162.159.197.0/24` 内，按团队版处理（IPv6 网段与消费者版重叠，不参与判断）；WireGuard 若 `Endpoint` 落在 `162.159.193.0/24` 内，按团队版处理。
  
- 团队版默认端点（仅当没有显式传 `--source` / `--file` 时生效）：
  - WireGuard：`162.159.193.0/24` 全部主机 × 支持端口 `2408/500/1701/4500`，随机打乱后作为数据源；
  - MASQUE：`162.159.197.0/24` 中实测可用的 `162.159.197.1`、`162.159.197.2` × 支持端口，随机打乱后作为数据源（IPv6 暂未纳入）。
- 端点数据源由统一策略处理，所有转换器（v2rayN/v2rayNG/mihomo/sing-box/Throne/Hiddify/NekoRay/SN/NyameBox/clash-rs）一致：**显式 `--source`/`--file` > 团队版官方端点 > 消费版协议默认文件（wg=result.csv、masque=ip.txt）**。
- MASQUE 证书指纹（`CertSha` / `pcs`）只由 v2rayN / v2rayNG 写入；其他转换器忽略它，按普通 TLS 处理（与消费版一致）。
  
- 需要自定义优选 IP 时照常传 `--source` / `--file`，会覆盖上面的默认端点。

- `server_name` 只作为 TLS SNI 使用（默认 `zt-masque.cloudflareclient.com`），不再参与账号类型判断；若某个域名在你的网络下不稳定，可直接编辑该字段切换（`consumer-masque.cloudflareclient.com`、`notifications.cloudflareclient.com`、`api.devices.cloudflareclient.com` 等均可尝试）。

- Zero Trust WireGuard 会直接写入 `配置文件/wg-config.conf`，无需额外参数。

- 可用 `--device-name NAME` 指定设备名称；如果 Service Token 方式注册 MASQUE 失败，可改用浏览器回调 `--access-jwt`。Access JWT 有效期很短，报 `token is expired` / `code 1039` 时重新获取即可。

- 该功能依赖 Cloudflare 未公开接口，可能随客户端版本变化，请仅用于自己有权使用的组织。

- 入口IP：https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/#warp-ingress-ip

- 参考图片见：[Zero Trust 注册截图](images/Zero%20Trust/) 文件夹。

注意：注册wg和masque账号的，请勿滥用，不要使劲薅。

### 三、截图

![](images/[wiregruad]throme-pc.png)

![](images/[masque]throme-pc.png)

![](images/[wireguard]NyameBox(lblis%20amnezia).png)

![](images/[wireguard]Clash%20Verge.png)

![](images/[masque]clash-party.png)

更多截图见：[images](images/) 目录。

### 四、忠告

非官方承认的工具，非法接入，大量并发连接，可能导致短/长时间所有都不能连接 Cloudflare WARP 服务器使用，或者本地网络提供商发现异常阻断，敏感期网络提供商阻断IP段，也有可能，**能否使用看你当地网络情况。**

