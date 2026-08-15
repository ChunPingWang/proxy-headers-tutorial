# Proxy 標頭完整教學(實作驗證版)

> 一份**從問題出發、每個行為都實際驗證過**的反向代理標頭教材。
> 所有輸出均以 **nginx:alpine + traefik/whoami**(Docker,2026-08-15)實測取得,附完整可跟做的 Lab。
>
> 適合:後端工程師、DevOps / SRE、任何被「後端拿到的 client IP 都是代理 IP」「issuer/redirect 網址錯亂」咬過的人。

---

## 目錄

- [第 0 章:問題 — 反向代理讓後端「失明」](#第-0-章問題--反向代理讓後端失明)
- [第 1 章:動手 Lab 環境](#第-1-章動手-lab-環境)
- [第 2 章:X-Forwarded-* 家族逐一解剖](#第-2-章x-forwarded--家族逐一解剖)
- [第 3 章:RFC 7239 標準 Forwarded 標頭](#第-3-章rfc-7239-標準-forwarded-標頭)
- [第 4 章:安全 — X-Forwarded-For 是可以偽造的](#第-4-章安全--x-forwarded-for-是可以偽造的)
- [第 5 章:hop-by-hop 與 end-to-end 標頭](#第-5-章hop-by-hop-與-end-to-end-標頭)
- [第 6 章:應用端如何正確吃這些標頭](#第-6-章應用端如何正確吃這些標頭)
- [第 7 章:清理與速查表](#第-7-章清理與速查表)
- [附錄:常見錯誤 FAQ](#附錄常見錯誤-faq)

---

## 第 0 章:問題 — 反向代理讓後端「失明」

現代部署裡,請求幾乎不會直達你的應用 — 前面總有 Load Balancer、Ingress、CDN 或 nginx:

```mermaid
flowchart LR
    C["使用者<br/>1.2.3.4<br/>https://app.example.com"]
    P["反向代理 / LB<br/>(TLS 在這裡終結)"]
    B["你的後端<br/>看到的卻是…"]
    C -->|"https"| P
    P -->|"http(內網)"| B
```

TCP 連線在代理處被「斷開重接」,所以後端從連線本身只能看到**代理**的資訊。實測(代理不加任何標頭時,後端 whoami 看到的原始請求):

```text
RemoteAddr: 172.22.0.3:44528   ← 代理的 IP,不是使用者的
Host: echo                     ← 代理設定裡的 upstream 名稱,不是 app.example.com
(協定)http                     ← TLS 已在代理終結,後端只看到 http
```

三個關鍵事實全部遺失:**誰**(client IP)、**用什麼網址**(Host)、**走什麼協定**(https)。後果:

- 存取日誌、稽核、rate limiting、地理判斷全部失真(全世界的請求都來自「同一個 IP」)
- 應用產生的絕對網址(redirect、OIDC issuer、密碼重設信連結)錯亂成內網位址
- 「是否 HTTPS」的判斷失效 → secure cookie、HSTS、`https` redirect 邏輯壞掉

**Proxy 標頭就是為了把這三件事「轉述」給後端**而存在的約定。

---

## 第 1 章:動手 Lab 環境

需求:Docker。本 repo 附了 [`nginx.conf`](./nginx.conf),內含三組 server(8090 標準全套 / 8091 RFC 7239 / 8092 對照組)。

```bash
git clone git@github.com:ChunPingWang/webpage-header-tutorial.git
cd webpage-header-tutorial

docker network create hdr-lab
# whoami:把收到的請求標頭原樣回顯,是觀察代理行為的完美後端
docker run -d --name echo --network hdr-lab traefik/whoami
docker run -d --name proxy --network hdr-lab \
  -p 8090:8090 -p 8091:8091 -p 8092:8092 \
  -v "$PWD/nginx.conf":/etc/nginx/nginx.conf:ro nginx:alpine
```

驗證環境:

```bash
curl -s http://localhost:8092/   # 對照組:後端看到的「失明」原始樣貌
```

---

## 第 2 章:X-Forwarded-* 家族逐一解剖

打 8090(標準全套設定),✅ 實測後端收到:

```text
Host: localhost
X-Forwarded-For: 172.22.0.1
X-Forwarded-Host: localhost
X-Forwarded-Port: 8090
X-Forwarded-Proto: http
X-Real-Ip: 172.22.0.1
```

| 標頭 | 回答什麼 | 值的來源(nginx 變數) | 注意 |
|------|---------|----------------------|------|
| `X-Forwarded-For`(XFF) | 原始 client IP **鏈** | `$proxy_add_x_forwarded_for` | 是**逗號分隔的鏈**,每經過一層代理 append 一個(見第 4 章) |
| `X-Real-IP` | 「這一層代理」看到的對端 IP | `$remote_addr` | 單一值、非標準但普遍;只有**第一層**代理設它才有意義 |
| `X-Forwarded-Proto` | 使用者實際用的協定 | `$scheme` | TLS 終結後,後端判斷 https 的唯一依據 |
| `X-Forwarded-Host` | 使用者實際打的網域 | `$host` | 應用產生絕對網址(redirect、issuer)靠它 |
| `X-Forwarded-Port` | 使用者實際連的埠 | `$server_port` | 非 80/443 部署時重要 |
| `X-Forwarded-Prefix` | 代理剝掉的路徑前綴 | 需手動設 | Gateway 把 `/api/foo` 改寫成 `/foo` 轉發時,後端重組網址要用 |

多層代理時 XFF 的長相(每層 append 它看到的對端):

```mermaid
sequenceDiagram
    autonumber
    participant C as Client 1.2.3.4
    participant CDN as CDN(10.0.0.1)
    participant LB as LB(10.0.0.2)
    participant B as 後端

    C->>CDN: (無 XFF)
    CDN->>LB: X-Forwarded-For: 1.2.3.4
    LB->>B: X-Forwarded-For: 1.2.3.4, 10.0.0.1
    Note over B: RemoteAddr = 10.0.0.2<br/>鏈上最後一個可信值的「左邊那個」才是 client
```

---

## 第 3 章:RFC 7239 標準 Forwarded 標頭

`X-Forwarded-*` 是事實標準(de facto)但從未標準化;RFC 7239(2014)定義了統一的 `Forwarded` 標頭,把四件事收進一個結構化的值:

```text
Forwarded: for=1.2.3.4;proto=https;host=app.example.com;by=10.0.0.1
```

打 Lab 的 8091,✅ 實測後端收到:

```text
Forwarded: for=172.22.0.1;proto=http;host=localhost
```

多層代理時以逗號串接(`Forwarded: for=1.2.3.4, for=10.0.0.1`),語意與 XFF 鏈相同。

**現實建議**:RFC 7239 更嚴謹(支援 IPv6 加引號、obfuscated identifier),但**生態支援遠不如 X-Forwarded-***(nginx 無內建變數、多數框架預設不解析)。除非整條鏈路你都控制,否則實務上仍以 `X-Forwarded-*` 為主 — 知道 `Forwarded` 存在、看得懂它即可。

---

## 第 4 章:安全 — X-Forwarded-For 是可以偽造的

XFF 是**請求標頭**,client 想送什麼就送什麼。實測:client 偽造 `X-Forwarded-For: 6.6.6.6` 後打 8090,後端收到:

```text
X-Forwarded-For: 6.6.6.6, 172.22.0.1
```

nginx 的 `$proxy_add_x_forwarded_for` 是「**收到什麼就往後 append**」— 偽造值 `6.6.6.6` 原封不動留在鏈的最左邊。如果你的程式天真地取「第一個值」當 client IP,攻擊者就能:

- 繞過以 IP 為 key 的 rate limiting / 封鎖名單
- 污染稽核日誌(嫁禍任意 IP)
- 繞過「內網 IP 才能存取」的判斷(偽造 `127.0.0.1`)

**正確的取用規則(信任邊界)**:

```text
X-Forwarded-For: <client 聲稱的垃圾…>, <真 client>, <代理1>, <代理2>
                                        ↑
                 從最右邊開始,剝掉「你自己管的、已知的」代理 IP,
                 遇到的第一個不可信 IP 才是 client。
```

工程上的三種落實方式:

1. **在最外層代理直接覆蓋**(不 append):nginx 設 `proxy_set_header X-Forwarded-For $remote_addr;` — 進入你網段的第一層就把 client 的偽造值丟掉
2. **框架設定信任代理數/網段**:如 Spring 的 `ForwardedHeaderFilter` 搭配前置過濾、Express 的 `app.set('trust proxy', 1)`、Traefik/Envoy 的 `trustedIPs`
3. **雲端 LB 語意**:AWS ALB / GCP LB 是 append;Cloudflare 另給 `CF-Connecting-IP`(單一值,只在請求確實來自 Cloudflare 網段時可信)

> 鐵律:**任何 proxy 標頭,只有在「請求確實經過你信任的代理」時才可信。** 判斷依據永遠是 TCP 層的 `RemoteAddr` 是否為已知代理,而不是標頭自己說了什麼。

---

## 第 5 章:hop-by-hop 與 end-to-end 標頭

HTTP 標頭分兩類(RFC 9110):**end-to-end**(一路轉發到底,如 `Authorization`、`X-Forwarded-*`)與 **hop-by-hop**(只作用於「這一段連線」,代理**必須**吃掉不轉發):

`Connection`、`Keep-Alive`、`Transfer-Encoding`、`TE`、`Upgrade`、`Proxy-Authorization` …

✅ 實測:client 對 8090 同時送 `Connection: close` 與 `Keep-Alive: timeout=5`,後端收到的這兩個標頭數量為 **0** — nginx 依規範全部吃掉,並用自己的連線策略對後端說話。

**為什麼要懂這個**:

- 你無法「叫代理把 Connection 轉發給後端」— 這不是設定問題,是協定語意
- 經典攻擊面:若代理錯誤地轉發了 `Transfer-Encoding` 或對 `Content-Length` 與 `Transfer-Encoding` 的處理與後端不一致,就是 **HTTP Request Smuggling** 的溫床 — 保持代理與後端軟體版本更新,別自製轉發邏輯
- `Via` 標頭(end-to-end)是代理「簽到」用的,squid 等會自動加;nginx 預設不加

---

## 第 6 章:應用端如何正確吃這些標頭

代理送了標頭只是完成一半 — **應用端要明確設定才會採用**(預設不信任是對的!):

### nginx(轉發端,本 Lab 的設定)

見 [`nginx.conf`](./nginx.conf) 的 8090 server 區塊。

### Spring Boot(接收端)

```properties
# 讓 HttpServletRequest 的 getScheme()/getRemoteAddr()/絕對網址依 Forwarded/X-Forwarded-* 重建
server.forward-headers-strategy=framework
```

- `framework`:啟用 `ForwardedHeaderFilter`,支援 `Forwarded` 與 `X-Forwarded-*`
- `native`:交給內嵌容器(Tomcat 的 RemoteIpValve),可再配 `server.tomcat.remoteip.trusted-proxies` 設信任網段

### Keycloak(接收端,IAM 場景)

```bash
# TLS 在前方終結時
kc.sh start --proxy-headers=xforwarded --hostname=sso.example.com
```

沒設的後果:token 的 `iss` 變成內網位址,所有驗證方核對 issuer 直接失敗 — 詳見 [keycloak-poc](https://github.com/ChunPingWang/keycloak-poc) 教材 M1 §1.5 與 M6。

### Kubernetes ingress-nginx(轉發端)

```yaml
# ConfigMap
use-forwarded-headers: "true"   # 只有 ingress 前面還有一層可信 LB 時才開!
compute-full-forwarded-for: "true"
```

`use-forwarded-headers: true` 的意思是「信任進來的 XFF 並往後 append」— 若 ingress 直接面對網際網路,開了它就等於接受任意偽造(第 4 章)。

---

## 第 7 章:清理與速查表

```bash
docker rm -f echo proxy && docker network rm hdr-lab
```

| 標頭 | 方向 | 一句話 |
|------|------|--------|
| `X-Forwarded-For` | 請求 | client IP 鏈,只能信「從右數、剝掉已知代理」後的值 |
| `X-Real-IP` | 請求 | 第一層代理看到的單一 IP(非標準) |
| `X-Forwarded-Proto` | 請求 | 原始協定(https 判斷的依據) |
| `X-Forwarded-Host` / `-Port` | 請求 | 原始網域/埠(重組絕對網址用) |
| `X-Forwarded-Prefix` | 請求 | 被剝掉的路徑前綴 |
| `Forwarded` | 請求 | RFC 7239 標準版,語意同上,生態支援較弱 |
| `Via` | 請求/回應 | 代理簽到軌跡 |
| `Connection` / `Keep-Alive` 等 | — | hop-by-hop,代理必吃掉,轉發不到後端 |

---

## 附錄:常見錯誤 FAQ

**Q:後端日誌裡所有請求都來自同一個 IP?**
A:你在讀 `RemoteAddr` 而不是解析 XFF,或代理根本沒設 `proxy_set_header X-Forwarded-For`。用本 Lab 的 8092(對照組)可重現這個症狀。

**Q:應用 redirect 到了 `http://內網名稱:8080/...`?**
A:代理沒送 `X-Forwarded-Proto`/`X-Forwarded-Host`,或應用端沒開啟解析(Spring 的 `forward-headers-strategy`、Keycloak 的 `proxy-headers`)。兩邊都要設。

**Q:直接取 XFF 第一個值當 client IP 安全嗎?**
A:不安全 — 第 4 章實測證明最左值可被任意偽造。從右邊剝掉已知代理才正確。

**Q:該用 `Forwarded` 還是 `X-Forwarded-*`?**
A:讀懂兩者,實務預設 `X-Forwarded-*`(生態支援);全鏈路自控時可考慮 RFC 7239。

**Q:為什麼我在 client 設的 `Connection: close` 後端看不到?**
A:hop-by-hop 標頭(第 5 章)只作用於相鄰兩點之間,代理依規範必須移除 — 這是協定行為,不是 bug。

---

*教材驗證與撰寫:2026-08-15,基於 nginx:alpine(Docker)與 traefik/whoami 實測。姊妹作:[keycloak-poc](https://github.com/ChunPingWang/keycloak-poc)(IAM 場景中 proxy 標頭與 issuer 的關係)。*
