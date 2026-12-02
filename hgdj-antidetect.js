/*
 * 不背单词 · 反检测（圈X / Surge 通用）
 * ------------------------------------------------------------------
 * 作用：把「越狱 / 篡改 / 完整性」这类标记在网络层抹平，并让上报接口吃白果。
 *  1) 请求阶段：清掉/改写越狱相关 header 与 query
 *  2) 请求阶段：命中上报类接口直接伪造 200 成功响应，不再转发
 *  3) 响应阶段：递归清洗 JSON 里的 jail / crack / risk 等字段
 * 不改包、不碰签名，风控只看到「干净流量」。
 * ------------------------------------------------------------------
 * 文件名必须是 .js（QX 生成文件时要带后缀）
 */

const CONFIG = {
  DEBUG: false,

  // 1. 上报类接口：直接伪造成功，不发给服务器
  BLOCK_REPORT: true,
  REPORT_PATH: /\/(log|logs|report|track|stat|stats|statistics|apm|event|events|collect|upload_log|logReport|apm_logs)\b/i,
  REPORT_HOST: /(^|\.)(log|log1|errnewlog|errnewlogos|cnlogs)\.|(^|\.)umeng\.com$|(^|\.)stkouyu\.com$|(^|\.)21cn\.com$/i,
  FAKE_RESPONSE: {
    status: 'HTTP/1.1 200 OK',
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
    body: '{"code":0,"message":"ok","msg":"ok","data":null,"success":true}',
  },

  // 2. 这些 key 一律改写为「正常值」
  FLAG_KEYS: [
    'is_jail', 'is_jailbroken', 'isJailbroken', 'jailbroken', 'jailbreak', 'jail',
    'deviceJailBreakString', 'header_is_jailbroken', 'isDeviceJailBreak',
    'currentDeviceIsJailbroken', 'device_jailbreak', 'root', 'is_root', 'isRoot',
    'hasCydia', 'hooked', 'isHooked', 'frida', 'hasFrida', 'substrate',
    'debugger', 'isDebugger', 'tampered', 'isTampered', 'cracked', 'isCracked',
    'cheat', 'isCheat', 'risk', 'riskLevel', 'risk_level', 'abnormal',
    'integrity', 'integrity_check', 'IntegrityCk', 'signatureValid', 'codeSignValid',
    'vip_bypass', 'unlocked', 'isUnlocked', 'patched',
  ],

  // 3. 正则兜底：key 命中这些词就一起改
  FLAG_PATTERN: /(jail|cydia|substrate|frida|inject|hook|tweak|crack|cheat|tamper|integrity|abnormal|risk)/i,

  // 4. 保留原值的白名单（防止误伤正常业务字段）
  KEEP_KEYS: ['riskCountry', 'riskArea'],
};

// ------------------------------------------------------------------
const isObj = (v) => v !== null && typeof v === 'object';

function benign(v) {
  if (typeof v === 'boolean') return false;
  if (typeof v === 'number') return 0;
  if (typeof v === 'string') return v === '' ? '' : '0';
  if (Array.isArray(v)) return [];
  return v;
}

function shouldFlag(key) {
  if (CONFIG.KEEP_KEYS.indexOf(key) >= 0) return false;
  if (CONFIG.FLAG_KEYS.indexOf(key) >= 0) return true;
  return CONFIG.FLAG_PATTERN.test(key);
}

function scrub(node, depth) {
  if (depth > 12 || !isObj(node)) return node;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) node[i] = scrub(node[i], depth + 1);
    return node;
  }
  Object.keys(node).forEach((k) => {
    if (shouldFlag(k)) {
      node[k] = benign(node[k]);
    } else if (isObj(node[k])) {
      node[k] = scrub(node[k], depth + 1);
    }
  });
  return node;
}

function scrubHeaders(headers) {
  const out = {};
  Object.keys(headers || {}).forEach((k) => {
    if (shouldFlag(k)) return; // 头直接删，避免服务端读空值也报警
    out[k] = headers[k];
  });
  return out;
}

function scrubQuery(url) {
  if (!/\?/.test(url)) return url;
  const [base, qs] = url.split('?');
  const parts = qs.split('&').filter(Boolean).map((kv) => {
    const idx = kv.indexOf('=');
    const rawK = idx < 0 ? kv : kv.slice(0, idx);
    const k = decodeURIComponent(rawK);
    if (shouldFlag(k)) {
      const v = idx < 0 ? '' : decodeURIComponent(kv.slice(idx + 1));
      return rawK + '=' + encodeURIComponent(benign(v));
    }
    return kv;
  });
  return base + '?' + parts.join('&');
}

function hitReport(url, headers) {
  if (!CONFIG.BLOCK_REPORT) return false;
  const host = (headers && (headers.Host || headers.host)) || '';
  if (CONFIG.REPORT_HOST.test(host)) return true;
  const path = url.replace(/^https?:\/\/[^/]+/i, '');
  return CONFIG.REPORT_PATH.test(path);
}

// ------------------------------------------------------------------
(() => {
  const done = typeof $done === 'function' ? $done : () => {};

  // ---------- 请求阶段 ----------
  if (typeof $response === 'undefined') {
    const req = typeof $request !== 'undefined' ? $request : {};
    const url = req.url || '';
    const headers = scrubHeaders(req.headers);

    if (hitReport(url, req.headers)) {
      if (CONFIG.DEBUG) console.log('[反检测] 拦截上报: ' + url);
      done(CONFIG.FAKE_RESPONSE);
      return;
    }

    const newUrl = scrubQuery(url);
    if (CONFIG.DEBUG) console.log('[反检测] 请求放行: ' + newUrl);
    done({ headers: headers, url: newUrl !== url ? newUrl : undefined });
    return;
  }

  // ---------- 响应阶段 ----------
  const body = typeof $response.body === 'string' ? $response.body : '';
  if (!body) {
    done({});
    return;
  }
  let obj;
  try {
    obj = JSON.parse(body);
  } catch (e) {
    done({ body: body });
    return;
  }
  const cleaned = scrub(obj, 0);
  const out = JSON.stringify(cleaned);
  if (CONFIG.DEBUG && out !== body) console.log('[反检测] 响应已清洗 ' + out.length + 'B');
  done({ body: out });
})();
