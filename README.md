# qx-scripts

QuantumultX / Surge 重写脚本。对象：**不背单词**（`cn.com.langeasy.LangEasyLexis`，5.11.10 实测）。

| 文件 | 作用 |
|---|---|
| `hgdj-antidetect.js` | 反检测：抹掉越狱/篡改标记，拦截上报接口 |
| `hgdj-qx.js` | （红果短剧站点用）会员/金币伪造，配套另一个站点 |

---

## hgdj-antidetect.js

处理三类风险面：

1. **请求阶段**：删除 header 里命中 `jail / cydia / frida / hook / tweak / crack / cheat / tamper / integrity / risk` 的字段，query 里同类参数改写为 `0`
2. **请求阶段**：命中上报路径（`/log/logReport`、`/apm_logs`、`/apm`、`/statistics` …）或上报域名（`log.stkouyu.com`、`umeng.com` 系）时，直接返回伪造的 `200 OK`，请求不再发往服务器
3. **响应阶段**：递归清洗 JSON，`is_jailbroken`/`jail`/`cracked` → `false`，`integrity`/`riskLevel` → `0`，白名单字段（`riskCountry`）保持原值

### 引用

```
[rewrite_local]
^https?:\/\/(api\.beingfine\.cn|app\.bbdc\.cn|dev715\.beingfine\.cn|dev715\.learnywhere\.cn)\/ url script-request-header https://raw.githubusercontent.com/hch-hch-hch/qx-scripts/main/hgdj-antidetect.js
^https?:\/\/(api\.beingfine\.cn|app\.bbdc\.cn|dev715\.beingfine\.cn|dev715\.learnywhere\.cn)\/ url script-response-body https://raw.githubusercontent.com/hch-hch-hch/qx-scripts/main/hgdj-antidetect.js
^https?:\/\/(log|log1)\.stkouyu\.com url script-request-header https://raw.githubusercontent.com/hch-hch-hch/qx-scripts/main/hgdj-antidetect.js

[mitm]
hostname = api.beingfine.cn, app.bbdc.cn, dev715.beingfine.cn, dev715.learnywhere.cn, log.stkouyu.com, log1.stkouyu.com
```

GitHub raw 被墙时换 jsDelivr：

```
https://cdn.jsdelivr.net/gh/hch-hch-hch/qx-scripts@main/hgdj-antidetect.js
```

### 调参

脚本顶部 `CONFIG`：

- `DEBUG: true` → 控制台打印命中的 URL 与清洗前后的长度
- `BLOCK_REPORT: false` → 只改字段、不拦请求（想看服务端真实回包时用）
- `FAKE_RESPONSE.body` → 伪造响应体，按目标接口实际 schema 调整

### 已知边界

- 上报体若带整体签名（`sign = HMAC(参数)`），只改字段不改签名会被服务端判定篡改，需要按抓包结果重算签名
- 非 HTTP 通道（私有 TCP、DNS 隧道）`[rewrite_local]` 看不到
- 本地留痕（Keychain、`/private/umTest_Jailbreak.txt`）不经网络，脚本无法处理
