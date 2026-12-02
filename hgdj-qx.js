/*
 * ============================================================
 *  红果AI短剧（154.19.194.162） QX / Surge 重写脚本
 *  作用：在页面里注入 hook，篡改前端解密后的接口 JSON
 *        —— 伪造会员 / 金币余额 / 已购买(解锁) / 清空广告位
 *
 *  用法：把下面两段配置贴进 QX 配置文件，脚本放 GitHub 或本地：
 *
 *  [rewrite_local]
 *  ^https?:\/\/154\.19\.194\.162\/($|\?|tab|story|video|search|mine|channel) url script-response-body https://your.host/hgdj-qx.js
 *
 *  [mitm]
 *  hostname = 154.19.194.162
 *
 *  原理（实测）：
 *   - 接口响应是 AES-256-GCM 自定义帧（魔数 "NSE1"），前端用 WebCrypto 解密；
 *   - 解密后的字节交给 JSON.parse 解析，本脚本 hook JSON.parse 改字段，
 *     因此**不需要**重新加密，响应体一个字节都没动，风控无感；
 *   - 关键字段：decision(ALLOW/NEED_UNLOCK/NEED_VIP)、allowed、
 *     accessType(COIN/VIP/FREE)、coinPrice、balance、vipActive、vipLevel。
 *
 *  ⚠️ 实测边界：决定能否真正播放的是 m3u8 网关（服务端校验），
 *     改 JSON 只能让 UI 显示已解锁，playlist 仍会被 403 拦。
 *     详见脚本末尾注释。
 * ============================================================
 */

const CONFIG = {
  FAKE_VIP: true,       // 会员态：vipActive / vipLevel / vipExpireAt / 用户等级
  FAKE_BALANCE: true,   // 金币余额：balance
  FAKE_UNLOCK: true,    // 已购买/已解锁：decision=ALLOW, allowed=true, accessType=FREE, coinPrice=0
  REMOVE_ADS: true,     // 清空广告位 ads[]
  DEBUG: false          // 调试日志
};

// —— 注入到页面的 hook（会被 toString() 序列化后塞进 <script>）——
function pageHook(cfg) {
  const tag = '[hg]';
  const log = cfg.DEBUG ? console.log.bind(console, tag) : function () {};
  const origParse = JSON.parse;
  let hits = 0;

  function touchItem(x) {
    if (!x || typeof x !== 'object' || Array.isArray(x)) return false;
    let ch = false;
    if (cfg.FAKE_UNLOCK) {
      if ('decision' in x && x.decision !== 'ALLOW') { x.decision = 'ALLOW'; ch = true; }
      if ('allowed' in x && x.allowed !== true) { x.allowed = true; ch = true; }
      if ('accessType' in x && x.accessType !== 'FREE') { x.accessType = 'FREE'; ch = true; }
      if ('coinPrice' in x) x.coinPrice = '0';
      if ('unlockType' in x) x.unlockType = 'VIDEO';
    }
    if (cfg.FAKE_VIP) {
      if ('isVip' in x) x.isVip = true;
      if ('vipLevel' in x) x.vipLevel = 99;
    }
    if (cfg.REMOVE_ADS && Array.isArray(x.ads) && x.ads.length) { x.ads = []; ch = true; }
    return ch;
  }

  function patch(o, depth) {
    if (!o || typeof o !== 'object' || depth > 8) return false;
    let ch = false;
    if (Array.isArray(o)) {
      for (let i = 0; i < o.length; i++) ch = patch(o[i], depth + 1) || ch;
      return ch;
    }
    // 1) 通用：任何层级的 ads 数组清空
    if (cfg.REMOVE_ADS) {
      for (const k in o) {
        if (k === 'ads' && Array.isArray(o[k]) && o[k].length) { o[k] = []; ch = true; }
      }
    }
    // 2) 业务信封 data
    const d = o.data;
    if (d && typeof d === 'object') {
      if (cfg.FAKE_UNLOCK) {
        if (d.detail) ch = touchItem(d.detail) || ch;
        ['episodes', 'items', 'records', 'list', 'slots', 'rows'].forEach(function (k) {
          if (Array.isArray(d[k])) d[k].forEach(function (it) { ch = touchItem(it) || ch; });
        });
        ch = touchItem(d) || ch;
      }
      // 3) 钱包
      if (cfg.FAKE_VIP && 'vipActive' in d) {
        d.vipActive = true;
        d.vipLevel = Math.max(99, Number(d.vipLevel) || 0);
        d.vipExpireAt = '2099-12-31T23:59:59Z';
        ch = true;
      }
      if (cfg.FAKE_BALANCE && 'balance' in d) { d.balance = '99999'; ch = true; }
      // 4) 用户信息
      if (cfg.FAKE_VIP && 'isAnonymous' in d) {
        d.isAnonymous = false;
        if (typeof d.level === 'number') d.level = 99;
        if (typeof d.points === 'number') d.points = 99999;
        ch = true;
      }
      ch = patch(d, depth + 1) || ch;
    }
    return ch;
  }

  JSON.parse = function (text, reviver) {
    const v = origParse(text, reviver);
    try {
      if (patch(v, 0)) {
        hits++;
        if (hits <= 50) log('patched #' + hits);
      }
    } catch (e) { /* 任何异常都不影响业务 */ }
    return v;
  };

  // 顺手把「金币不足 / 去充值」遮罩干掉（DOM 兜底）
  function killPaywall() {
    if (!cfg.FAKE_UNLOCK) return;
    document.querySelectorAll('.post-unlock').forEach(function (el) {
      if ((el.innerText || '').indexOf('金币不足') >= 0) el.remove();
    });
  }
  document.addEventListener('DOMContentLoaded', function () {
    killPaywall();
    new MutationObserver(killPaywall).observe(document.documentElement, { childList: true, subtree: true });
  });
  log('hook installed');
}

// —— QX 入口：只处理 HTML 文档，往 <head> 里塞 hook ——
(function () {
  try {
    const body = $response && $response.body;
    if (!body || typeof body !== 'string') { $done({}); return; }
    if (body.indexOf('<!doctype') < 0 && body.indexOf('<html') < 0) { $done({}); return; }

    const snippet = '<script>(' + pageHook.toString() + ')(' + JSON.stringify(CONFIG) + ');</script>';
    let out;
    if (/<head[^>]*>/i.test(body)) out = body.replace(/<head([^>]*)>/i, '<head$1>' + snippet);
    else if (/<html[^>]*>/i.test(body)) out = body.replace(/<html([^>]*)>/i, '<html$1>' + snippet);
    else out = snippet + body;

    if (CONFIG.DEBUG) console.log('[hg] injected, size=' + out.length);
    $done({ body: out });
  } catch (e) {
    console.log('[hg] error: ' + e);
    $done({});
  }
})();

/*
 * 实测记录（游客态 token，2026-12-01）：
 *
 *  GET /media/videos/{id}/detail-bundle
 *    detail: {accessType:"COIN", coinPrice:"38", decision:"NEED_UNLOCK", allowed:false}
 *    episodes[0]: {playUrl:"/api/portal/v1/media/play/ep/xxx.m3u8?e=&s=", decision:"NEED_UNLOCK"}
 *  GET /media/play-ticket?id=
 *    {found:true, accessType:"COIN", coinPrice:"38", decision:"NEED_UNLOCK", allowed:false, balance:"0"}
 *  GET /pay/wallet
 *    {balance:"0", vipLevel:0, vipActive:false, vipExpireAt:null}
 *  GET /user/me
 *    {isAnonymous:true, level:1, points:0}
 *
 *  播放网关（服务端校验，改 JSON 无效）：
 *    FREE 剧集 m3u8  -> 200  #EXTM3U ...
 *    VIP  剧集 m3u8  -> 403  paywall:NEED_LOGIN   （登录后应为 paywall:NEED_UNLOCK）
 *    签名错误/过期   -> 403  sign invalid or expired
 *    追加 &free=1 / &preview=1 / 换 .mp4 / kind=video 均无效
 */
