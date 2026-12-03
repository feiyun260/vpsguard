"use strict";

const $ = id => document.getElementById(id);
const copy = {
  theme: ["主题", "Theme"], system: ["跟随主机", "System"], light: ["浅色", "Light"], dark: ["深色", "Dark"],
  console: ["运维控制台", "Operations console"], fleet: ["节点看板", "Fleet dashboard"],
  checking: ["正在检查登录状态…", "Checking session…"], retry: ["重试", "Retry"],
  signIn: ["登录 VPSGuard", "Sign in to VPSGuard"], loginIntro: ["查看节点状态、告警与操作记录。", "View node health, alerts, and audit history."],
  username: ["用户名", "Username"], password: ["密码", "Password"], show: ["显示", "Show"], hide: ["隐藏", "Hide"],
  remember: ["记住登录状态（7 天）", "Stay signed in (7 days)"], rememberNote: ["7 天为默认值，实际时长由主机配置决定。", "Seven days by default; the host can configure a different duration."],
  submitLogin: ["登录", "Sign in"], tokenLogin: ["使用只读令牌登录", "Sign in with a read token"], token: ["只读令牌", "Read token"], tokenUser: ["令牌会话", "Token session"],
  badPassword: ["用户名或密码不正确。", "Incorrect username or password."], badToken: ["只读令牌不正确。", "Incorrect read token."],
  locked: ["尝试次数过多。请在 {0} 秒后重试。", "Too many attempts. Try again in {0} seconds."],
  lockedUnknown: ["尝试次数过多，请稍后重试。", "Too many attempts. Try again later."],
  lockEnded: ["现在可以重试登录。", "You can try signing in again."],
  loginError: ["无法登录，请重试。", "Could not sign in. Try again."], sessionError: ["无法检查登录状态，请重试。", "Could not check the session. Try again."],
  expired: ["会话已过期，请重新登录。", "Your session expired. Sign in again."], logout: ["退出登录", "Sign out"], logoutError: ["未能退出登录，请重试。", "Could not sign out. Try again."],
  auto: ["自动刷新 · 15 秒", "Auto-refresh · 15 s"], refresh: ["立即刷新", "Refresh now"],
  pending: ["等待首次刷新", "Waiting for first refresh"], updated: ["更新于 {0}", "Updated {0}"], loadError: ["未能获取最新数据，请刷新重试。", "Could not load the latest data. Refresh to try again."],
  onlineNodes: ["在线节点", "Online nodes"], offlineNodes: ["离线节点", "Offline nodes"], recentAlerts: ["近期告警", "Recent alerts"], activeBans: ["活跃封禁", "Active bans"],
  reporting: ["心跳正常", "Reporting on time"], missing: ["心跳超时", "Heartbeat overdue"], notExpired: ["已上报且未到期", "Reported and not expired"], p0: ["{0} 条 P0 告警", "P0 alerts: {0}"],
  sections: ["看板分区", "Dashboard sections"], nodes: ["总览与节点", "Overview & nodes"], nodeList: ["节点列表", "Node list"], alerts: ["告警记录", "Alert history"], audit: ["操作审计", "Audit log"], retention: ["日志清理策略", "Log retention"],
  latest: ["最新 5 条告警", "Latest 5 alerts"], allAlerts: ["查看全部告警", "View all alerts"], all: ["全部", "All"], keyword: ["关键词", "Keyword"], search: ["规则、节点、IP 或详情", "Rule, node, IP, or details"],
  time: ["时间", "Time"], severity: ["级别", "Severity"], rule: ["规则", "Rule"], node: ["节点", "Node"], source: ["来源 IP", "Source IP"], details: ["详情", "Details"],
  status: ["状态", "Status"], heartbeat: ["最近心跳", "Last heartbeat"], online: ["在线", "Online"], offline: ["离线", "Offline"],
  ip: ["IP 地址", "IP address"], reason: ["原因", "Reason"], backend: ["防火墙后端", "Firewall backend"], expires: ["到期时间", "Expires"],
  noNodes: ["还没有节点上报。", "No nodes have reported yet."], noAlerts: ["还没有告警记录。", "No alerts have been received."], noMatches: ["没有符合筛选条件的告警。", "No alerts match these filters."], noBans: ["当前没有未到期的封禁。", "There are no unexpired bans in the latest reports."],
  auditLevel: ["审计级别", "Audit level"], securityForever: ["安全高危（永久保留）", "High-risk security (kept indefinitely)"], normalActions: ["普通操作", "Normal operations"], security: ["安全高危", "High risk"], normal: ["普通", "Normal"],
  action: ["操作", "Action"], actor: ["操作者", "Actor"], result: ["结果", "Result"], success: ["成功", "Success"], failure: ["失败", "Failed"], rateLimited: ["已锁定", "Locked"],
  noAudit: ["没有符合条件的审计记录。", "No audit entries for this level."], auditScope: ["最多显示 200 条未归档的审计记录。", "Shows up to 200 unarchived audit entries."],
  securityLogs: ["当前安全日志", "Current security logs"], normalLogs: ["普通日志", "Normal logs"], archives: ["归档文件 (.gz)", "Archives (.gz)"], logStats: ["{0} 条 · {1}", "{0} entries · {1}"], archiveStats: ["{0} 个 · {1}", "{0} files · {1}"],
  protectionPending: ["安全日志策略为只读，后台不可清空。", "Security retention is read-only and cannot be cleared from the dashboard."],
  protection: ["安全/入侵高危日志永久保留：已受底层只读配置锁定（后台不可清空）", "High-risk security and intrusion logs are kept indefinitely by read-only host policy (cannot be cleared from the dashboard)."],
  securityLimits: ["单文件 gzip 归档阈值：{0} MB · 总容量上限：{1} MB · .gz 归档：{2}；达到上限后不删除旧日志，新日志可能停止写入。", "Per-file gzip threshold: {0} MB · Total cap: {1} MB · .gz archives: {2}. At capacity, new writes may stop; existing logs are not deleted."],
  noCleanup: ["本次 Hub 运行尚未执行清理。", "No cleanup has run since the Hub started."],
  cleanupSummary: ["上次清理：{0} · 移除 {1} 条 · 释放 {2}", "Last cleanup: {0} · {1} removed · {2} freed"],
  normalDays: ["普通日志保留天数", "Normal log retention (days)"], normalMax: ["普通日志最大体积 (MB)", "Normal log size limit (MB)"],
  interval: ["自动清理周期", "Cleanup interval"], intervalNote: ["支持 5m 至 168h，例如 30m 或 1h。", "Use a duration from 5m to 168h, e.g. 30m or 1h."],
  save: ["保存策略", "Save policy"], cleanup: ["立即清理普通日志", "Clean normal logs now"],
  saved: ["普通日志策略已保存。", "Normal log policy saved."], invalidPolicy: ["策略不符合范围要求，请检查后重试。", "Policy values are out of range. Check them and retry."],
  saveError: ["未能保存策略，请重试。", "Could not save the policy. Try again."], cleanupError: ["未能执行清理请求，请重试。", "Cleanup request failed. Try again."],
  cleaned: ["清理已执行：移除 {0} 条，释放 {1}。", "Cleanup ran: {0} removed, {1} freed."],
  notifications: ["通知渠道", "Notifications"],
  notifyGuardTitle: ["看台统一代发全部节点告警与离线通知", "Centralized Hub notifications for all node alerts and offline events"],
  notifyGuardNote: ["默认仅允许公网 HTTPS 地址（拦截内网与云元数据地址），已保存密钥脱敏隐藏，内置 5 分钟冷却去重与每小时发送上限熔断。", "Public HTTPS URLs only by default (blocks private/metadata IPs). Saved secrets are masked, with 5-minute dedup and hourly rate fuse."],
  localAllowHint: ["本机只读白名单额外放行：{0}", "Host allowlisted local prefixes: {0}"],
  addChannel: ["新增通知渠道", "Add notification channel"], editChannel: ["编辑通知渠道：{0}", "Edit channel: {0}"],
  cancelEdit: ["取消编辑", "Cancel edit"], channelType: ["渠道类型", "Channel type"], channelName: ["渠道名称", "Channel name"],
  channelNamePh: ["例如：运维飞书群 / 紧急短信", "e.g. Ops Feishu / Urgent SMS"],
  maxPerHour: ["每小时上限（条）", "Max per hour"], channelUrl: ["Webhook / 接口地址", "Webhook / Endpoint URL"],
  channelUrlPh: ["https://hooks.example.com/...", "https://hooks.example.com/..."],
  keepSavedUrl: ["留空则沿用已保存地址：{0}", "Leave blank to keep saved URL: {0}"],
  feishuSecret: ["飞书加签密钥（可选）", "Feishu signing secret (optional)"],
  optionalSecretPh: ["留空表示不启用或沿用已存密钥", "Leave blank to disable or keep saved secret"],
  clearSecret: ["清除已存密钥", "Clear saved secret"],
  tgToken: ["Bot Token", "Bot Token"], tgChat: ["Chat ID", "Chat ID"],
  smsFormat: ["短信请求格式", "SMS payload format"],
  smsBody: ["请求体模板（可选，支持 {{message}} / {{node}} / {{severity}} / {{rule}}）", "Body template (optional; supports {{message}} / {{node}} / {{severity}} / {{rule}})"],
  extraHeaders: ["自定义请求头（可选，每行 Key: Value）", "Custom headers (optional, one Key: Value per line)"],
  recvSeverities: ["接收级别", "Severities"], channelEnabled: ["启用此渠道", "Enable channel"],
  saveChannel: ["保存渠道", "Save channel"], updateChannel: ["更新渠道", "Update channel"],
  kindFeishu: ["飞书机器人", "Feishu bot"], kindFeishuApp: ["飞书自建应用 (App)", "Feishu App"], kindDingtalk: ["钉钉机器人", "DingTalk bot"],
  feishuAppId: ["App ID", "App ID"], feishuAppSecret: ["App Secret", "App Secret"], feishuReceiveId: ["接收会话 ID (oc_.../ou_...)", "Receive ID (oc_.../ou_...)"],
  kindWecom: ["企业微信机器人", "WeCom bot"], kindSms: ["短信接口 (HTTP)", "SMS HTTP"],
  kindTelegram: ["Telegram 机器人", "Telegram bot"], kindSlack: ["Slack", "Slack"],
  kindWebhook: ["自定义 Webhook", "Generic Webhook"],
  colTarget: ["目标（脱敏）", "Target (masked)"], colLimit: ["小时用量", "Hourly"], colLastSend: ["最近发送", "Last delivery"], colOps: ["操作", "Actions"],
  noChannels: ["还没有配置通知渠道。在下方添加一个飞书或短信渠道，即可统一接收全部节点告警。", "No notification channels yet. Add a channel below to receive fleet alerts centrally."],
  chEnabled: ["已启用", "Enabled"], chDisabled: ["已停用", "Disabled"],
  stOk: ["正常", "OK"], stErr: ["失败", "Error"], stLimited: ["已熔断", "Rate limited"], stIdle: ["待触发", "Idle"],
  btnTest: ["测试", "Test"], btnEdit: ["编辑", "Edit"], btnDisable: ["停用", "Disable"], btnEnable: ["启用", "Enable"], btnDelete: ["删除", "Delete"],
  notifySaved: ["通知渠道已保存。", "Notification channel saved."], notifyDeleted: ["通知渠道已删除。", "Notification channel deleted."],
  notifySaveErr: ["保存通知渠道失败：{0}", "Could not save channel: {0}"],
  notifyNeedSev: ["请至少勾选一个告警级别（P0 / P1 / P2）。", "Select at least one severity (P0 / P1 / P2)."],
  notifyNeedTarget: ["请填写有效的接口地址或 Telegram 凭据。", "Enter a valid target URL or Telegram credentials."],
  notifyTestOk: ["测试消息发送成功（{0}）。", "Test message sent successfully ({0})."],
  notifyTestFail: ["测试消息发送失败（{0}）：{1}", "Test message failed ({0}): {1}"],
  notifyReadOnlyToken: ["当前为只读令牌会话，仅管理员密码登录可新增或修改通知渠道。", "Read-token sessions can view masked channels only; sign in with an admin password to edit."],
  confirmDeleteNotify: ["确定要删除通知渠道「{0}」吗？", "Delete notification channel \"{0}\"?"],
  loading: ["正在加载…", "Loading…"], unavailable: ["数据暂不可用。", "Data unavailable."],
};
const rules = new Map(Object.entries({SQLI:["SQL 注入","SQL injection"],RCE:["远程代码执行","Remote code execution"],ADMIN_BRUTE:["后台爆破","Admin brute force"],SSH_BRUTE:["SSH 爆破","SSH brute force"],SSH_UNKNOWN_KEY:["未知 SSH 密钥","Unknown SSH key"],SSH_PASSWORD_LOGIN:["密码登录告警","SSH password login"],SSH_KEY_ADDED:["新增 SSH 公钥","SSH key added"],WEBSHELL_DROP:["疑似木马落地","Possible web shell"],SCAN_404:["高频扫描","High-frequency scanning"],SENSITIVE_PROBE:["敏感路径探测","Sensitive path probe"],NODE_OFFLINE:["节点离线","Node offline"],BAN_FUSE:["封禁熔断","Ban fuse"]}));
const actions = new Map(Object.entries({LOGIN_SUCCESS:["登录成功","Login succeeded"],LOGIN_FAIL:["登录失败","Login failed"],LOGIN_LOCKED:["触发防爆破锁定","Login lockout"],LOGOUT:["退出登录","Sign out"],OVERVIEW_VIEW:["查看看台","View dashboard"],RETENTION_UPDATED:["修改日志清理策略","Update retention policy"],MANUAL_CLEANUP:["手动执行日志清理","Run manual cleanup"],NOTIFY_CHANNEL_CREATED:["新增通知渠道","Create notification channel"],NOTIFY_CHANNEL_UPDATED:["修改通知渠道","Update notification channel"],NOTIFY_CHANNEL_DELETED:["删除通知渠道","Delete notification channel"],NOTIFY_TEST:["测试通知渠道","Test notification channel"],CLI_BAN:["命令行封禁","CLI ban"],CLI_UNBAN:["命令行解封","CLI unban"],CLI_CLEANUP:["命令行清理","CLI cleanup"]}));

function preference(key, allowed, fallback) {
  try { const value = localStorage.getItem(key); if (allowed.includes(value)) return value; } catch { /* storage disabled */ }
  return fallback;
}
function persist(key, value) { try { localStorage.setItem(key, value); } catch { /* storage disabled */ } }
let lang = preference("vpsguard_lang", ["zh-CN", "en"], "zh-CN");
const localeIndex = () => lang === "en" ? 1 : 0;
const t = (key, ...args) => copy[key][localeIndex()].replace(/\{(\d+)\}/g, (_, i) => args[i]);
const number = n => new Intl.NumberFormat(lang).format(n);
const date = value => new Intl.DateTimeFormat(lang, {dateStyle:"short", timeStyle:"medium"}).format(new Date(value));
function relative(value) {
  const seconds = Math.max(0, Math.floor((Date.now()-Date.parse(value))/1000));
  const [unit, divisor] = [["day",86400],["hour",3600],["minute",60],["second",1]].find(([,size])=>seconds>=size) ?? ["second",1];
  return new Intl.RelativeTimeFormat(lang,{numeric:"always"}).format(-Math.floor(seconds/divisor),unit);
}
function bytes(value) { let size=value, unit=0, units=["B","KiB","MiB","GiB"]; while(size>=1024&&unit<units.length-1){size/=1024;unit++;} return `${new Intl.NumberFormat(lang,{maximumFractionDigits:1}).format(size)} ${units[unit]}`; }

const api = {session:"/api/v1/session",login:"/api/v1/login",logout:"/api/v1/logout",overview:"/api/v1/overview",audit:"/api/v1/audit",retention:"/api/v1/settings/retention",cleanup:"/api/v1/settings/retention/cleanup",notifications:"/api/v1/settings/notifications"};
async function request(path,{method="GET",body,signal}={}) {
  const headers={}; if(method!=="GET")headers["X-VPSGuard-Action"]="1"; if(body!==undefined)headers["Content-Type"]="application/json";
  const res=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:"same-origin",cache:"no-store",signal});
  if(!res.ok){const retry=res.headers.get("Retry-After");const seconds=retry===null?0:/^\d+$/.test(retry)?Number(retry):Math.ceil((Date.parse(retry)-Date.now())/1000);let detail="";try{detail=(await res.text()).trim();}catch{}throw Object.assign(new Error(detail||`HTTP ${res.status}`),{status:res.status,seconds,detail});}
  return [api.login,api.logout].includes(path)?null:res.json();
}
let session, overview, audit, retention, notificationsData, updated, refreshRequest, panelRequest;
let activeTab="nodes",retentionDirty=false,writing=false,signingOut=false,loginBusy=false,lockUntil=0,editingChannelId=null;
const notices=new Map();
function renderNotice(id){const el=$(id),state=notices.get(id);el.hidden=!state;el.textContent=state?t(state.key,...state.args.map(a=>typeof a==="function"?a():a)):"";if(state)el.className=`notice ${state.tone}`;}
function notice(id,key,tone="danger",...args){if(key)notices.set(id,{key,tone,args});else notices.delete(id);renderNotice(id);}
function element(tag,text,cls){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;if(cls)el.className=cls;return el;}
function timestamp(value,isRelative=false){const el=element("time",isRelative?relative(value):date(value),"timestamp");el.dateTime=value;if(isRelative)el.title=date(value);return el;}
const pill=(text,tone)=>element("span",text,`pill ${tone}`),mono=text=>element("span",text||"—","mono");
function stacked(title,subtitle){const el=element("span");el.append(element("strong",title));if(subtitle)el.append(element("span",subtitle,"sub mono"));return el;}
function named(names,code){return names.has(code)?stacked(names.get(code)[localeIndex()],code):mono(code);}
function table(id,heading,columns,rows,empty){const root=$(id),scroll=element("div",undefined,"table-scroll");scroll.tabIndex=0;scroll.setAttribute("role","region");scroll.setAttribute("aria-label",t(heading));const grid=element("table"),header=grid.createTHead().insertRow();for(const column of columns){const th=element("th",t(column));th.scope="col";header.append(th);}const body=grid.createTBody();if(!rows.length){const cell=body.insertRow().insertCell();cell.colSpan=columns.length;cell.className="empty";cell.textContent=t(empty);}for(const row of rows){const tr=body.insertRow();for(const item of row)tr.insertCell().append(item instanceof Node?item:item||"—");}scroll.append(grid);const old=root.firstElementChild,position=old?.scrollLeft??0,focused=document.activeElement===old;root.replaceChildren(scroll);scroll.scrollLeft=position;if(focused&&!root.closest("[hidden]"))scroll.focus({preventScroll:true});}
function nodeText(node){return node.alias||node.node_id;}
function renderOverview(){
  $("updated").textContent=updated?t("updated",date(updated)):t("pending");const {nodes,events}=overview??{nodes:[],events:[]},now=Date.now(),byID=new Map(nodes.map(n=>[n.node_id,n])),bansByNode=new Map(nodes.map(n=>[n.node_id,(n.bans??[]).filter(b=>Date.parse(b.expires_at)>now&&!b.dry_run)])),online=nodes.filter(n=>n.online).length,bans=nodes.flatMap(n=>bansByNode.get(n.node_id).map(ban=>({node:n,ban})));
  for(const [id,count] of Object.entries({online,offline:nodes.length-online,alert:events.length,ban:bans.length}))$(`${id}-count`).textContent=overview?number(count):"—";
  $("p0-count").textContent=overview?t("p0",number(events.filter(e=>e.severity==="P0").length)):"—";
  const alertRows=rows=>rows.map(e=>[timestamp(e.at),pill(e.severity,{P0:"danger",P1:"warn",P2:"info"}[e.severity]??"neutral"),named(rules,e.rule),byID.has(e.node_id)?nodeText(byID.get(e.node_id)):e.node_id,mono(e.target_ip),e.message]);
  const columns=["time","severity","rule","node","source","details"],empty=key=>overview?key:refreshRequest?"loading":"unavailable";
  if(activeTab==="nodes"){
    table("nodes-table","nodeList",["node","status","heartbeat","activeBans"],nodes.map(n=>[stacked(nodeText(n),n.alias&&n.alias!==n.node_id?n.node_id:""),pill(t(n.online?"online":"offline"),n.online?"ok":"warn"),timestamp(n.last_seen,true),mono(number(bansByNode.get(n.node_id).length))]),empty("noNodes"));
    table("preview-table","latest",columns,alertRows(events.slice(0,5)),empty("noAlerts"));
  }else if(activeTab==="alerts"){
    const select=$("node"),selected=select.value,options=[new Option(t("all"),""),...Array.from(new Set([...byID.keys(),...events.map(e=>e.node_id).filter(Boolean)]),id=>{const alias=byID.get(id)?.alias;return new Option(alias&&alias!==id?`${alias} · ${id}`:id,id);})];
    if(options.length!==select.options.length||options.some((o,i)=>o.value!==select.options[i].value||o.text!==select.options[i].text)){select.replaceChildren(...options);select.value=options.some(o=>o.value===selected)?selected:"";}
    const keyword=$("keyword").value.trim().toLocaleLowerCase(lang),severity=$("severity").value,filtered=events.filter(e=>(!severity||e.severity===severity)&&(!select.value||select.value===e.node_id)&&[e.rule,...(rules.get(e.rule)??[]),e.node_id,byID.get(e.node_id)?.alias,e.target_ip,e.message].join(" ").toLocaleLowerCase(lang).includes(keyword));
    table("alerts-table","alerts",columns,alertRows(filtered),empty(events.length?"noMatches":"noAlerts"));
  }else if(activeTab==="bans")table("bans-table","activeBans",["node","ip","reason","backend","expires"],bans.map(({node,ban})=>[nodeText(node),mono(ban.ip),ban.reason,mono(ban.backend),timestamp(ban.expires_at)]),empty("noBans"));
}
function renderAudit(){if(!audit)return;const e=$("audit-level").value,stats=audit.stats??{},archiveBytes=stats.archives_bytes??0;$("audit-stats").hidden=false;$("audit-stats").replaceChildren(...[["securityLogs",stats.security_count??0,stats.security_bytes??0], ["normalLogs",stats.normal_count??0,stats.normal_bytes??0]].map(([label,count,size])=>{const cell=element("div");cell.append(element("span",t(label)),element("strong",t("logStats",number(count),bytes(size))));return cell;}),(()=>{const cell=element("div");cell.append(element("span",t("archives")),element("strong",t("archiveStats",number(stats.archives_count??0),bytes(archiveBytes))));return cell;})());const rows=(audit.entries??[]).filter(row=>e==="all"||row.level===e).map(row=>[timestamp(row.at),pill(t(row.level==="security"?"security":"normal"),row.level==="security"?"danger":"neutral"),named(actions,row.action),row.actor,mono(row.source_ip),pill(t(({success:"success",failure:"failure",locked:"rateLimited"})[row.result]??"normal"),row.result==="success"?"ok":row.result==="failure"||row.result==="locked"?"danger":"neutral"),row.detail]);table("audit-table","audit",["time","severity","action","actor","source","result","details"],rows,"noAudit");}
function renderRetention(){if(!retention)return;const p=retention.policy,s=retention.stats??{},archives=s.archives_count??0;$("security-title").textContent=t("protection");$("security-stats").textContent=t("securityLimits",p.security_rotate_mb,p.security_max_total_mb,`${number(archives)} · ${bytes(s.archives_bytes??0)}`);$("last-cleanup").textContent=retention.last_cleanup_at? t("cleanupSummary",date(retention.last_cleanup_at),number(retention.last_cleanup_removed??0),bytes(retention.last_cleanup_freed_bytes??0)):t("noCleanup");if(!retentionDirty){$("normal-days").value=p.normal_days;$("normal-max").value=p.normal_max_mb;$("interval").value=p.cleanup_interval;}}
function channelKind(ch){if(ch.type==="feishu"&&ch.format==="app")return "feishu_app";if(ch.type==="webhook"&&["dingtalk","wecom","slack"].includes(ch.format))return ch.format;return ch.type;}
function channelKindLabel(kind){const map={feishu:"kindFeishu",feishu_app:"kindFeishuApp",dingtalk:"kindDingtalk",wecom:"kindWecom",sms:"kindSms",telegram:"kindTelegram",slack:"kindSlack",webhook:"kindWebhook"};return t(map[kind]??"kindWebhook");}
function canWriteNotifications(){return !(session?.password_login_enabled&&session?.auth_method!=="password");}
function syncNotifyFormFields(applyDefaults=false){
  const kind=$("nf-kind").value;
  $("nf-url-wrap").hidden=kind==="telegram"||kind==="feishu_app";
  $("nf-secret-wrap").hidden=kind!=="feishu";
  $("nf-tg-wrap").hidden=kind!=="telegram";
  $("nf-feishu-app-wrap").hidden=kind!=="feishu_app";
  $("nf-sms-wrap").hidden=kind!=="sms";
  if(applyDefaults&&!editingChannelId){
    const isSms=kind==="sms";
    $("nf-sev-p0").checked=true;$("nf-sev-p1").checked=!isSms;$("nf-sev-p2").checked=false;
    $("nf-max").value=isSms?20:60;
  }
}
function resetNotifyForm(){
  editingChannelId=null;
  $("nf-heading").textContent=t("addChannel");
  $("nf-submit").textContent=t("saveChannel");
  $("nf-cancel").hidden=true;
  $("nf-kind").value="feishu";
  $("nf-name").value="";
  $("nf-url").value="";$("nf-url-hint").hidden=true;
  $("nf-secret").value="";$("nf-clear-secret").checked=false;$("nf-clear-secret-wrap").hidden=true;
  $("nf-tg-token").value="";$("nf-tg-chat").value="";
  $("nf-fa-id").value="";$("nf-fa-secret").value="";$("nf-fa-chat").value="";
  $("nf-sms-format").value="json";$("nf-sms-body").value="";$("nf-headers").value="";
  $("nf-enabled").checked=true;
  syncNotifyFormFields(true);
}
function editNotifyChannel(ch){
  editingChannelId=ch.id;
  const kind=channelKind(ch);
  $("nf-heading").textContent=t("editChannel",ch.name||ch.id);
  $("nf-submit").textContent=t("updateChannel");
  $("nf-cancel").hidden=false;
  $("nf-kind").value=kind;
  $("nf-name").value=ch.name||"";
  $("nf-max").value=ch.max_per_hour||60;
  $("nf-url").value="";
  if(ch.url_masked){$("nf-url-hint").textContent=t("keepSavedUrl",ch.url_masked);$("nf-url-hint").hidden=false;}else{$("nf-url-hint").hidden=true;}
  $("nf-secret").value="";$("nf-clear-secret").checked=false;$("nf-clear-secret-wrap").hidden=kind!=="feishu"||!ch.secret_set;
  $("nf-tg-token").value="";$("nf-tg-chat").value=ch.chat_id||"";
  $("nf-fa-id").value="";$("nf-fa-secret").value="";$("nf-fa-chat").value=ch.chat_id||"";
  $("nf-sms-format").value=ch.format||"json";
  $("nf-sms-body").value=ch.body||"";
  $("nf-headers").value=ch.headers_masked?Object.entries(ch.headers_masked).map(([k,v])=>`${k}: ${v}`).join("\n"):"";
  const sevs=new Set(ch.severities??[]);
  $("nf-sev-p0").checked=sevs.has("P0");$("nf-sev-p1").checked=sevs.has("P1");$("nf-sev-p2").checked=sevs.has("P2");
  $("nf-enabled").checked=ch.enabled!==false;
  syncNotifyFormFields(false);
  $("notify-form").scrollIntoView({behavior:"smooth",block:"nearest"});
}
function renderNotifications(){
  if(!notificationsData)return;
  const writable=canWriteNotifications();
  const allow=notificationsData.allow_local_prefixes??[];
  $("notify-local-allow").hidden=!allow.length;
  if(allow.length)$("notify-local-allow").textContent=t("localAllowHint",allow.join(" , "));
  if(!writable&&!notices.has("notify-message"))notice("notify-message","notifyReadOnlyToken","info");
  $("notify-form").hidden=!writable;
  const rows=(notificationsData.channels??[]).map(ch=>{
    const kind=channelKind(ch);
    const sevs=element("span",undefined,"row-actions");
    for(const s of (ch.severities??[]))sevs.append(pill(s,{P0:"danger",P1:"warn",P2:"info"}[s]??"neutral"));
    const statusMap={ok:["stOk","ok"],error:["stErr","danger"],rate_limited:["stLimited","warn"]};
    const [stKey,stTone]=statusMap[ch.last_status]??["stIdle","neutral"];
    const statusCell=element("span");
    statusCell.append(pill(t(stKey),stTone));
    if(ch.last_sent_at)statusCell.append(element("span",relative(ch.last_sent_at),"sub"));
    if(ch.last_error)statusCell.append(element("span",ch.last_error,"sub"));
    const targetText=ch.type==="telegram"||kind==="feishu_app"?`Chat ${ch.chat_id}`:(ch.url_masked||"—");
    const ops=element("div",undefined,"row-actions");
    if(writable){
      const bTest=element("button",t("btnTest"));bTest.type="button";bTest.addEventListener("click",()=>runNotifyTest(ch,bTest));
      const bEdit=element("button",t("btnEdit"));bEdit.type="button";bEdit.addEventListener("click",()=>editNotifyChannel(ch));
      const bTog=element("button",t(ch.enabled?"btnDisable":"btnEnable"));bTog.type="button";bTog.addEventListener("click",()=>toggleNotifyChannel(ch,bTog));
      const bDel=element("button",t("btnDelete"));bDel.type="button";bDel.addEventListener("click",()=>deleteNotifyChannel(ch,bDel));
      ops.append(bTest,bEdit,bTog,bDel);
    }else ops.append(mono("—"));
    return [
      stacked(ch.name||ch.id,ch.enabled?t("chEnabled"):t("chDisabled")),
      channelKindLabel(kind),
      mono(targetText),
      sevs,
      mono(`${number(ch.sent_this_hour??0)} / ${number(ch.max_per_hour??0)}`),
      statusCell,
      ops,
    ];
  });
  table("notify-table","notifications",["channelName","channelType","colTarget","recvSeverities","colLimit","colLastSend","colOps"],rows,"noChannels");
  if(!editingChannelId){$("nf-heading").textContent=t("addChannel");$("nf-submit").textContent=t("saveChannel");}
}
async function runNotifyTest(ch,btn){
  if(writing)return;writing=true;btn.disabled=true;notice("notify-message");
  try{
    const res=await request(`${api.notifications}/${encodeURIComponent(ch.id)}/test`,{method:"POST",body:{}});
    if(res?.ok)notice("notify-message","notifyTestOk","ok",ch.name||ch.id);
    else notice("notify-message","notifyTestFail","danger",ch.name||ch.id,res?.error||"error");
    notificationsData=await request(api.notifications);render();
  }catch(e){notice("notify-message","notifyTestFail","danger",ch.name||ch.id,e.detail||e.message);}
  finally{writing=false;btn.disabled=false;}
}
async function toggleNotifyChannel(ch,btn){
  if(writing)return;writing=true;btn.disabled=true;notice("notify-message");
  try{
    notificationsData=await request(`${api.notifications}/${encodeURIComponent(ch.id)}`,{method:"PUT",body:{name:ch.name,type:ch.type,format:ch.format,chat_id:ch.chat_id,body:ch.body,severities:ch.severities,max_per_hour:ch.max_per_hour,enabled:!ch.enabled}});
    notice("notify-message","notifySaved","ok");render();
  }catch(e){notice("notify-message","notifySaveErr","danger",e.detail||e.message);}
  finally{writing=false;btn.disabled=false;}
}
async function deleteNotifyChannel(ch,btn){
  if(writing||!window.confirm(t("confirmDeleteNotify",ch.name||ch.id)))return;
  writing=true;btn.disabled=true;notice("notify-message");
  try{
    notificationsData=await request(`${api.notifications}/${encodeURIComponent(ch.id)}`,{method:"DELETE"});
    if(editingChannelId===ch.id)resetNotifyForm();
    notice("notify-message","notifyDeleted","ok");render();
  }catch(e){notice("notify-message","notifySaveErr","danger",e.detail||e.message);}
  finally{writing=false;btn.disabled=false;}
}
function render(){if(!session?.authenticated)return;renderOverview();if(activeTab==="audit")renderAudit();if(activeTab==="notifications")renderNotifications();if(activeTab==="retention")renderRetention();renderNotice("dashboard-message");renderNotice("notify-message");renderNotice("retention-message");}
function setLoginDisabled(disabled){for(const btn of document.querySelectorAll('#password-form [type="submit"], #token-form [type="submit"]'))btn.disabled=disabled;}
function lockout(seconds){lockUntil=Date.now()+seconds*1000;setLoginDisabled(true);const update=()=>{const remaining=Math.max(0,Math.ceil((lockUntil-Date.now())/1000));if(remaining){notice("login-message","locked","danger",()=>number(remaining));setTimeout(update,Math.min(1000,remaining*1000));}else{loginBusy=false;setLoginDisabled(false);notice("login-message","lockEnded","info");}};update();}
function renderLogin(){const enabled=session?.password_login_enabled===true;$("password-form").hidden=!enabled;$("token-details").hidden=false;$("token-details").open=!enabled;$("token-form").hidden=false;$("login").hidden=false;$("startup").hidden=true;$("dashboard").hidden=true;}
function expireSession(){session={authenticated:false,password_login_enabled:Boolean(session?.password_login_enabled),version:session?.version??""};overview=null;audit=null;retention=null;notificationsData=null;updated=null;$("account").hidden=true;renderLogin();}
async function checkSession(){try{session=await request(api.session);$("version").textContent=session.version?`v${session.version}`:"";$("retention-form").hidden=false;$("version").hidden=!session.version;if(session.authenticated){$("startup").hidden=true;$("login").hidden=true;$("dashboard").hidden=false;$("account").hidden=false;$("username-badge").textContent=session.username||t("tokenUser");if(!overview)await refreshAll();else render();}else{$("account").hidden=true;renderLogin();}}catch{session=null;$("startup-message").textContent=t("sessionError");$("retry").hidden=false;}}
async function refreshOverview(){overview=await request(api.overview);updated=new Date().toISOString();render();}
async function refreshPanel(){if(panelRequest)panelRequest.abort();panelRequest=new AbortController();if(activeTab==="audit")audit=await request(api.audit,{signal:panelRequest.signal});else if(activeTab==="notifications")notificationsData=await request(api.notifications,{signal:panelRequest.signal});else if(activeTab==="retention")retention=await request(api.retention,{signal:panelRequest.signal});render();}
async function refreshAll(){if(refreshRequest)return;refreshRequest=true;notice("dashboard-message");if(!overview)render();try{await refreshOverview();if(["audit","notifications","retention"].includes(activeTab))await refreshPanel();}catch(e){if(e.status===401){notice("login-message","expired");expireSession();}else if(e.name!=="AbortError")notice("dashboard-message","loadError");}finally{refreshRequest=false;render();}}
function initTabs(){const tabs=[...document.querySelectorAll('[role="tab"]')];const activate=tab=>{activeTab=tab.id.slice(4);for(const item of tabs){const selected=item===tab;item.setAttribute("aria-selected",String(selected));item.tabIndex=selected?0:-1;$(item.getAttribute("aria-controls")).hidden=!selected;}render();if(["audit","notifications","retention"].includes(activeTab))refreshPanel().catch(e=>{if(e.status===401){notice("login-message","expired");expireSession();}else if(e.name!=="AbortError")notice("dashboard-message","loadError");});};for(const tab of tabs){tab.addEventListener("click",()=>activate(tab));tab.addEventListener("keydown",event=>{if(!["ArrowLeft","ArrowRight","Home","End"].includes(event.key))return;event.preventDefault();const index=tabs.indexOf(tab),next=event.key==="Home"?0:event.key==="End"?tabs.length-1:(index+(event.key==="ArrowRight"?1:-1)+tabs.length)%tabs.length;tabs[next].focus();activate(tabs[next]);});}}
function paintLanguage(){document.documentElement.lang=lang;for(const el of document.querySelectorAll("[data-t]")){const key=el.dataset.t;if(copy[key])el.textContent=t(key);}for(const el of document.querySelectorAll("[data-placeholder]"))el.placeholder=t(el.dataset.placeholder);for(const el of document.querySelectorAll("[data-label]"))el.setAttribute("aria-label",t(el.dataset.label));$("language").setAttribute("aria-label",lang==="zh-CN"?"Switch language to English":"切换为中文");$("password-toggle").textContent=$("password").type==="password"?t("show"):t("hide");document.title=`VPSGuard${session?.version?` · v${session.version}`:""}`;for(const id of ["login-message","dashboard-message","notify-message","retention-message"])renderNotice(id);render();}
document.documentElement.dataset.theme=preference("vpsguard_theme",["system","light","dark"],"system");$("theme").value=document.documentElement.dataset.theme;$("theme").addEventListener("change",()=>{document.documentElement.dataset.theme=$("theme").value;persist("vpsguard_theme",$("theme").value);});
$("language").addEventListener("click",()=>{lang=lang==="zh-CN"?"en":"zh-CN";persist("vpsguard_lang",lang);paintLanguage();});
$("retry").addEventListener("click",checkSession);
$("password-toggle").addEventListener("click",()=>{$("password").type=$("password").type==="password"?"text":"password";$("password-toggle").textContent=$("password").type==="password"?t("show"):t("hide");});
function bindLogin(form,kind){form.addEventListener("submit",async event=>{event.preventDefault();if(loginBusy||Date.now()<lockUntil)return;loginBusy=true;const button=form.querySelector('[type="submit"]');button.disabled=true;notice("login-message");const body=kind==="password"?{username:$("login-user").value,password:$("password").value,remember:$("password-remember").checked}:{token:$("token").value,remember:$("token-remember").checked};try{await request(api.login,{method:"POST",body});$("password").value="";$("token").value="";loginBusy=false;await checkSession();}catch(e){loginBusy=false;if(e.status===429){lockout(e.seconds||900);}else notice("login-message",e.status===401?(kind==="password"?"badPassword":"badToken"):"loginError");}finally{button.disabled=Date.now()<lockUntil;}});}
bindLogin($("password-form"),"password");bindLogin($("token-form"),"token");
$("logout").addEventListener("click",async()=>{if(signingOut)return;signingOut=true;$("logout").disabled=true;try{await request(api.logout,{method:"POST",body:{}});session=null;overview=null;audit=null;retention=null;notificationsData=null;updated=null;await checkSession();}catch(e){if(e.status===401){expireSession();}else notice("dashboard-message","logoutError");}finally{signingOut=false;$("logout").disabled=false;}});
$("nf-kind").addEventListener("change",()=>syncNotifyFormFields(true));
$("nf-cancel").addEventListener("click",resetNotifyForm);
$("notify-form").addEventListener("submit",async event=>{
  event.preventDefault();if(writing)return;notice("notify-message");
  const kind=$("nf-kind").value;
  const sevs=["P0","P1","P2"].filter(s=>$(`nf-sev-${s.toLowerCase()}`).checked);
  if(!sevs.length){notice("notify-message","notifyNeedSev");return;}
  const type=["dingtalk","wecom","slack"].includes(kind)?"webhook":kind==="feishu_app"?"feishu":kind;
  const format=["dingtalk","wecom","slack"].includes(kind)?kind:kind==="feishu_app"?"app":kind==="sms"?$("nf-sms-format").value:"";
  const urlVal=$("nf-url").value.trim(),tgTok=$("nf-tg-token").value.trim(),tgChat=$("nf-tg-chat").value.trim();
  const faId=$("nf-fa-id").value.trim(),faSec=$("nf-fa-secret").value.trim(),faChat=$("nf-fa-chat").value.trim();
  if(!editingChannelId){
    if(type==="telegram"&&(!tgTok||!tgChat)){notice("notify-message","notifyNeedTarget");return;}
    if(kind==="feishu_app"&&(!faId||!faSec||!faChat)){notice("notify-message","notifyNeedTarget");return;}
    if(type!=="telegram"&&kind!=="feishu_app"&&!urlVal){notice("notify-message","notifyNeedTarget");return;}
  }
  const payload={name:$("nf-name").value.trim(),enabled:$("nf-enabled").checked,type,format,severities:sevs,max_per_hour:Number($("nf-max").value)};
  if(type==="telegram"){if(tgTok)payload.token=tgTok;payload.chat_id=tgChat;}
  else if(kind==="feishu_app"){if(faId)payload.token=faId;if(faSec)payload.secret=faSec;payload.chat_id=faChat;}
  else{
    if(urlVal)payload.url=urlVal;
    if(type==="feishu"){const sec=$("nf-secret").value.trim();if(sec)payload.secret=sec;if($("nf-clear-secret").checked)payload.clear_secret=true;}
    if(type==="sms"){
      payload.body=$("nf-sms-body").value;
      const hdrText=$("nf-headers").value.trim();
      const hdrs={};
      if(hdrText){for(const line of hdrText.split(/\r?\n/)){const idx=line.indexOf(":");if(idx>0)hdrs[line.slice(0,idx).trim()]=line.slice(idx+1).trim();}}
      payload.headers=hdrs;
    }
  }
  writing=true;$("nf-submit").disabled=true;
  try{
    const target=editingChannelId?`${api.notifications}/${encodeURIComponent(editingChannelId)}`:api.notifications;
    notificationsData=await request(target,{method:editingChannelId?"PUT":"POST",body:payload});
    resetNotifyForm();notice("notify-message","notifySaved","ok");render();
  }catch(e){notice("notify-message","notifySaveErr","danger",e.detail||e.message);}
  finally{writing=false;$("nf-submit").disabled=false;}
});
resetNotifyForm();
$("refresh").addEventListener("click",refreshAll);$("auto").addEventListener("change",()=>{if($("auto").checked)refreshAll();});
for(const id of ["severity","node","keyword"])$(id).addEventListener(id==="keyword"?"input":"change",renderOverview);
$("audit-level").addEventListener("change",renderAudit);
$("all-alerts").addEventListener("click",event=>{event.preventDefault();$("tab-alerts").click();});
$("retention-form").addEventListener("input",()=>{retentionDirty=true;notice("retention-message");});
$("retention-form").addEventListener("submit",async event=>{event.preventDefault();if(writing)return;const interval=$("interval").value.trim(),duration=/^(\d+)(m|h)$/.exec(interval),amount=duration?Number(duration[1])*(duration[2]==="h"?60:1):0,days=Number($("normal-days").value),max=Number($("normal-max").value);if(!Number.isInteger(days)||days<1||days>3650||!Number.isInteger(max)||max<1||max>500||amount<5||amount>10080){notice("retention-message","invalidPolicy");return;}writing=true;try{retention=await request(api.retention,{method:"PUT",body:{normal_days:days,normal_max_mb:max,cleanup_interval:interval}});retentionDirty=false;notice("retention-message","saved","ok");render();}catch(e){notice("retention-message",e.status===400?"invalidPolicy":"saveError");}finally{writing=false;}});
$("cleanup").addEventListener("click",async()=>{if(writing)return;writing=true;$("cleanup").disabled=true;try{const result=await request(api.cleanup,{method:"POST",body:{}});notice("retention-message","cleaned","ok",number(result.removed),bytes(result.freed_bytes));retention=await request(api.retention);retentionDirty=false;render();}catch{notice("retention-message","cleanupError");}finally{writing=false;$("cleanup").disabled=false;}});
initTabs();paintLanguage();checkSession();setInterval(()=>{if(session?.authenticated&&$("auto").checked&&!document.hidden)refreshAll();},15000);