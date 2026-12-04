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
  time: ["时间", "Time"], severity: ["级别", "Severity"], rule: ["规则", "Rule"], node: ["节点", "Node"], group: ["分组", "Group"], source: ["来源 IP", "Source IP"], details: ["详情", "Details"],
  status: ["状态", "Status"], heartbeat: ["最近心跳", "Last heartbeat"], online: ["在线", "Online"], offline: ["离线", "Offline"],
  ip: ["IP 地址", "IP address"], reason: ["原因", "Reason"], backend: ["防火墙后端", "Firewall backend"], expires: ["到期时间", "Expires"],
  noNodes: ["还没有节点上报。", "No nodes have reported yet."], noNodesInGroup: ["当前分组下还没有节点。", "No nodes in this group yet."],
  noAlerts: ["还没有告警记录。", "No alerts have been received."], noMatches: ["没有符合筛选条件的告警。", "No alerts match these filters."], noBans: ["当前没有未到期的封禁。", "There are no unexpired bans in the latest reports."],
  nodeGroups: ["节点分组", "Node groups"], groupFilter: ["节点分组", "Groups"], manageGroups: ["管理分组", "Manage groups"], close: ["收起", "Close"],
  groupManagerHint: ["创建分组后，可在下方节点列表中单台修改或勾选批量归组；切换顶部分组会联动 KPI、告警与封禁视图。", "Create groups here, then assign nodes individually or in bulk below. Switching a group filters KPIs, alerts, and active bans together."],
  newGroupName: ["新分组名称", "New group name"], groupNamePh: ["例如：核心业务 / 生产集群 / 测试环境", "e.g. Core API / Production / Staging"], createGroup: ["新建分组", "Create group"],
  ungrouped: ["未分组", "Ungrouped"], agentReported: ["{0}（探针上报）", "{0} (agent)"], groupNodeCount: ["{0} 台", "{0} nodes"],
  groupEmptyHint: ["还没有自定义分组。输入名称点击「新建分组」即可开始整理节点。", "No custom groups yet. Enter a name and click Create group to organize nodes."],
  btnRename: ["重命名", "Rename"], btnSave: ["保存", "Save"], btnCancel: ["取消", "Cancel"],
  groupCreated: ["已新建分组「{0}」。", "Group \"{0}\" created."], groupRenamed: ["分组已重命名为「{0}」。", "Group renamed to \"{0}\"."],
  groupDeleted: ["分组「{0}」已删除，原成员已移出该分组。", "Group \"{0}\" deleted and its nodes unassigned."],
  groupAssigned: ["已将 {0} 台节点归入「{1}」。", "Assigned {0} node(s) to \"{1}\"."],
  groupErr: ["分组操作失败：{0}", "Group update failed: {0}"], groupDuplicate: ["分组名称已存在。", "A group with this name already exists."],
  groupInvalid: ["分组名称需为 1–64 字节且不含控制字符。", "Group name must be 1–64 bytes with no control characters."],
  confirmDeleteGroup: ["确定删除分组「{0}」吗？该组下 {1} 台节点将变为未分组，不会影响探针运行。", "Delete group \"{0}\"? Its {1} node(s) will become ungrouped without affecting agent monitoring."],
  selectedNodes: ["已选 {0} 台", "{0} selected"], moveToGroup: ["归入分组", "Move to group"], applyGroup: ["应用归组", "Assign"], cancelSelect: ["取消选择", "Clear"],
  selectAllNodes: ["全选当前节点", "Select all visible nodes"], selectNode: ["选择节点 {0}", "Select node {0}"], assignNodeGroup: ["设置节点 {0} 的分组", "Set group for node {0}"],
  scopeLabel: ["分组：{0}", "Group: {0}"],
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
const actions = new Map(Object.entries({LOGIN_SUCCESS:["登录成功","Login succeeded"],LOGIN_FAIL:["登录失败","Login failed"],LOGIN_LOCKED:["触发防爆破锁定","Login lockout"],LOGOUT:["退出登录","Sign out"],OVERVIEW_VIEW:["查看看台","View dashboard"],RETENTION_UPDATED:["修改日志清理策略","Update retention policy"],MANUAL_CLEANUP:["手动执行日志清理","Run manual cleanup"],NOTIFY_CHANNEL_CREATED:["新增通知渠道","Create notification channel"],NOTIFY_CHANNEL_UPDATED:["修改通知渠道","Update notification channel"],NOTIFY_CHANNEL_DELETED:["删除通知渠道","Delete notification channel"],NOTIFY_TEST:["测试通知渠道","Test notification channel"],GROUP_CREATED:["新建节点分组","Create node group"],GROUP_UPDATED:["重命名节点分组","Rename node group"],GROUP_DELETED:["删除节点分组","Delete node group"],NODE_GROUP_ASSIGNED:["分配节点分组","Assign node group"],CLI_BAN:["命令行封禁","CLI ban"],CLI_UNBAN:["命令行解封","CLI unban"],CLI_CLEANUP:["命令行清理","CLI cleanup"]}));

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

const api = {
  session:"/api/v1/session", login:"/api/v1/login", logout:"/api/v1/logout",
  overview:"/api/v1/overview", audit:"/api/v1/audit",
  retention:"/api/v1/settings/retention", cleanup:"/api/v1/settings/retention/cleanup",
  notifications:"/api/v1/settings/notifications",
  groups:"/api/v1/settings/groups", groupAssign:"/api/v1/settings/groups/assign"
};
async function request(path,{method="GET",body,signal}={}) {
  const headers={}; if(method!=="GET")headers["X-VPSGuard-Action"]="1"; if(body!==undefined)headers["Content-Type"]="application/json";
  const res=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:"same-origin",cache:"no-store",signal});
  if(!res.ok){const retry=res.headers.get("Retry-After");const seconds=retry===null?0:/^\d+$/.test(retry)?Number(retry):Math.ceil((Date.parse(retry)-Date.now())/1000);let detail="";try{detail=(await res.text()).trim();}catch{}throw Object.assign(new Error(detail||`HTTP ${res.status}`),{status:res.status,seconds,detail});}
  return [api.login,api.logout].includes(path)?null:res.json();
}

let session, overview, audit, retention, notificationsData, updated, refreshRequest, panelRequest;
let activeTab="nodes", retentionDirty=false, writing=false, signingOut=false, loginBusy=false, lockUntil=0, editingChannelId=null;
let selectedGroup="__all__", groupMgrOpen=false, renamingGroupId=null;
const selectedNodeIDs = new Set();
const notices = new Map();

function renderNotice(id){const el=$(id),state=notices.get(id);if(!el)return;el.hidden=!state;el.textContent=state?t(state.key,...state.args.map(a=>typeof a==="function"?a():a)):"";if(state)el.className=`notice ${state.tone}`;}
function notice(id,key,tone="danger",...args){if(key)notices.set(id,{key,tone,args});else notices.delete(id);renderNotice(id);}
function element(tag,text,cls){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;if(cls)el.className=cls;return el;}
function timestamp(value,isRelative=false){const el=element("time",isRelative?relative(value):date(value),"timestamp");el.dateTime=value;if(isRelative)el.title=date(value);return el;}
const pill=(text,tone)=>element("span",text,`pill ${tone}`),mono=text=>element("span",text||"—","mono");
function stacked(title,subtitle){const el=element("span");el.append(element("strong",title));if(subtitle)el.append(element("span",subtitle,"sub mono"));return el;}
function named(names,code){return names.has(code)?stacked(names.get(code)[localeIndex()],code):mono(code);}
function table(id,heading,columns,rows,empty){const root=$(id),scroll=element("div",undefined,"table-scroll");scroll.tabIndex=0;scroll.setAttribute("role","region");scroll.setAttribute("aria-label",t(heading));const grid=element("table"),header=grid.createTHead().insertRow();for(const column of columns){const th=element("th",t(column));th.scope="col";header.append(th);}const body=grid.createTBody();if(!rows.length){const cell=body.insertRow().insertCell();cell.colSpan=columns.length;cell.className="empty";cell.textContent=t(empty);}for(const row of rows){const tr=body.insertRow();for(const item of row)tr.insertCell().append(item instanceof Node?item:item||"—");}scroll.append(grid);const old=root.firstElementChild,position=old?.scrollLeft??0,focused=document.activeElement===old;root.replaceChildren(scroll);scroll.scrollLeft=position;if(focused&&!root.closest("[hidden]"))scroll.focus({preventScroll:true});}
function nodeText(node){return node.alias||node.node_id;}
function canWriteAdmin(){return !(session?.password_login_enabled&&session?.auth_method!=="password");}

/* Group helpers */
function nodeGroupKey(node){
  if(node.group_id)return `id:${node.group_id}`;
  if(node.group)return `name:${node.group}`;
  return "__ungrouped__";
}
function collectGroupFilters(nodes, managedGroups){
  const counts=new Map(), offline=new Map();
  for(const n of nodes){
    const key=nodeGroupKey(n);
    counts.set(key,(counts.get(key)??0)+1);
    if(!n.online)offline.set(key,(offline.get(key)??0)+1);
  }
  const items=[{key:"__all__",label:t("all"),count:nodes.length,offline:nodes.filter(n=>!n.online).length}];
  const seenManaged=new Set();
  for(const g of managedGroups){
    const key=`id:${g.id}`;
    seenManaged.add(key);
    items.push({key,label:g.name,count:counts.get(key)??0,offline:offline.get(key)??0,managed:true,id:g.id});
  }
  const extraNames=Array.from(new Set(nodes.filter(n=>!n.group_id&&n.group).map(n=>n.group))).sort((a,b)=>a.localeCompare(b,lang));
  for(const name of extraNames){
    const key=`name:${name}`;
    items.push({key,label:name,count:counts.get(key)??0,offline:offline.get(key)??0,managed:false});
  }
  const ungroupedCount=counts.get("__ungrouped__")??0;
  if(ungroupedCount>0||managedGroups.length>0||extraNames.length>0){
    items.push({key:"__ungrouped__",label:t("ungrouped"),count:ungroupedCount,offline:offline.get("__ungrouped__")??0});
  }
  return items;
}
function currentGroupLabel(items){
  const hit=items.find(i=>i.key===selectedGroup);
  return hit?hit.label:t("all");
}
function filterBySelectedGroup(nodes, events){
  if(selectedGroup==="__all__")return {nodes,events};
  const filteredNodes=nodes.filter(n=>nodeGroupKey(n)===selectedGroup);
  const idSet=new Set(filteredNodes.map(n=>n.node_id));
  const filteredEvents=events.filter(e=>idSet.has(e.node_id));
  return {nodes:filteredNodes,events:filteredEvents};
}

function renderGroupBar(nodes, managedGroups){
  const items=collectGroupFilters(nodes, managedGroups);
  if(!items.some(i=>i.key===selectedGroup))selectedGroup="__all__";
  const wrap=$("group-pills");
  wrap.replaceChildren(...items.map(item=>{
    const btn=element("button",undefined,"group-pill");
    btn.type="button";
    btn.setAttribute("aria-pressed",String(item.key===selectedGroup));
    btn.append(element("span",item.label));
    if(item.offline>0){
      const dot=element("span",undefined,"group-pill-dot");
      dot.title=`${t("offline")}: ${number(item.offline)}`;
      btn.append(dot);
    }
    btn.append(element("span",number(item.count),"group-pill-count"));
    btn.addEventListener("click",()=>{
      if(selectedGroup===item.key)return;
      selectedGroup=item.key;
      selectedNodeIDs.clear();
      renderOverview();
    });
    return btn;
  }));
  const writable=canWriteAdmin();
  const mgrBtn=$("toggle-group-mgr");
  mgrBtn.hidden=!writable;
  if(!writable)groupMgrOpen=false;
  mgrBtn.setAttribute("aria-expanded",String(groupMgrOpen));
  $("group-manager").hidden=!groupMgrOpen||!writable;
  if(groupMgrOpen&&writable)renderGroupManager(nodes, managedGroups);
  return items;
}

function renderGroupManager(nodes, managedGroups){
  const list=$("group-list");
  if(renamingGroupId&&!managedGroups.some(g=>g.id===renamingGroupId))renamingGroupId=null;
  if(renamingGroupId&&list.contains(document.activeElement))return;
  if(!managedGroups.length){
    list.replaceChildren(element("p",t("groupEmptyHint"),"footnote"));
    return;
  }
  const counts=new Map();
  for(const n of nodes){if(n.group_id)counts.set(n.group_id,(counts.get(n.group_id)??0)+1);}
  list.replaceChildren(...managedGroups.map(g=>{
    const item=element("div",undefined,"group-item");
    const cnt=counts.get(g.id)??0;
    if(renamingGroupId===g.id){
      const form=element("form",undefined,"group-item-edit");
      const input=element("input");
      input.type="text";input.maxLength=64;input.value=g.name;input.required=true;
      const bSave=element("button",t("btnSave"),"primary");bSave.type="submit";
      const bCancel=element("button",t("btnCancel"));bCancel.type="button";
      bCancel.addEventListener("click",()=>{renamingGroupId=null;renderGroupManager(overview?.nodes??[],overview?.groups??[]);});
      form.addEventListener("submit",e=>{e.preventDefault();renameGroup(g,input.value,bSave);});
      form.append(input,bSave,bCancel);
      item.append(form);
      queueMicrotask(()=>{input.focus();input.select();});
      return item;
    }
    const info=element("div",undefined,"group-item-info");
    const nameEl=element("span",g.name,"group-item-name");nameEl.title=g.name;
    info.append(nameEl,pill(t("groupNodeCount",number(cnt)),"neutral"));
    const ops=element("div",undefined,"row-actions");
    const bRen=element("button",t("btnRename"));bRen.type="button";
    bRen.addEventListener("click",()=>{renamingGroupId=g.id;notice("group-message");renderGroupManager(overview?.nodes??[],overview?.groups??[]);});
    const bDel=element("button",t("btnDelete"),"danger-btn");bDel.type="button";
    bDel.addEventListener("click",()=>deleteGroup(g,cnt,bDel));
    ops.append(bRen,bDel);
    item.append(info,ops);
    return item;
  }));
}

function populateGroupSelect(select, managedGroups, currentNode){
  const opts=[new Option(t("ungrouped"),"")];
  for(const g of managedGroups)opts.push(new Option(g.name,g.id));
  if(currentNode&&!currentNode.group_id&&currentNode.group){
    const o=new Option(t("agentReported",currentNode.group),`__agent__:${currentNode.group}`);
    opts.push(o);
  }
  select.replaceChildren(...opts);
  if(currentNode){
    if(currentNode.group_id)select.value=currentNode.group_id;
    else if(currentNode.group)select.value=`__agent__:${currentNode.group}`;
    else select.value="";
  }
}

function renderBatchBar(visibleNodes, managedGroups){
  const bar=$("batch-group-bar"), writable=canWriteAdmin();
  const visibleIDs=new Set(visibleNodes.map(n=>n.node_id));
  for(const id of [...selectedNodeIDs]){if(!visibleIDs.has(id))selectedNodeIDs.delete(id);}
  if(!writable||selectedNodeIDs.size===0){bar.hidden=true;return;}
  bar.hidden=false;
  $("batch-count").textContent=t("selectedNodes",number(selectedNodeIDs.size));
  const sel=$("batch-group-select"), prev=sel.value;
  populateGroupSelect(sel, managedGroups, null);
  if([...sel.options].some(o=>o.value===prev))sel.value=prev;
}

function renderNodesTable(visibleNodes, managedGroups, bansByNode, emptyKey){
  const root=$("nodes-table");
  // Avoid interrupting an open inline select dropdown during 15s auto-refresh.
  if(document.activeElement&&root.contains(document.activeElement)&&document.activeElement.tagName==="SELECT")return;
  const writable=canWriteAdmin();
  const scroll=element("div",undefined,"table-scroll");
  scroll.tabIndex=0;scroll.setAttribute("role","region");scroll.setAttribute("aria-label",t("nodeList"));
  const grid=element("table");
  const header=grid.createTHead().insertRow();
  if(writable){
    const thCheck=element("th",undefined,"col-check");thCheck.scope="col";
    const allBox=element("input");allBox.type="checkbox";allBox.setAttribute("aria-label",t("selectAllNodes"));
    const allSelected=visibleNodes.length>0&&visibleNodes.every(n=>selectedNodeIDs.has(n.node_id));
    allBox.checked=allSelected;
    allBox.indeterminate=!allSelected&&visibleNodes.some(n=>selectedNodeIDs.has(n.node_id));
    allBox.disabled=visibleNodes.length===0;
    allBox.addEventListener("change",()=>{
      if(allBox.checked)visibleNodes.forEach(n=>selectedNodeIDs.add(n.node_id));
      else visibleNodes.forEach(n=>selectedNodeIDs.delete(n.node_id));
      renderOverview();
    });
    thCheck.append(allBox);
    header.append(thCheck);
  }
  for(const [col,cls] of [["node","col-node"],["group",""],["status",""],["heartbeat",""],["activeBans","col-num"]]){
    const th=element("th",t(col),cls);th.scope="col";header.append(th);
  }
  const body=grid.createTBody();
  if(!visibleNodes.length){
    const cell=body.insertRow().insertCell();
    cell.colSpan=writable?6:5;
    cell.className="empty";
    cell.textContent=t(emptyKey);
  }
  for(const n of visibleNodes){
    const tr=body.insertRow();
    if(writable){
      const tdCheck=tr.insertCell();tdCheck.className="col-check";
      const box=element("input");box.type="checkbox";box.checked=selectedNodeIDs.has(n.node_id);
      box.setAttribute("aria-label",t("selectNode",nodeText(n)));
      box.addEventListener("change",()=>{
        if(box.checked)selectedNodeIDs.add(n.node_id);
        else selectedNodeIDs.delete(n.node_id);
        renderBatchBar(visibleNodes, managedGroups);
        const hdrBox=grid.querySelector("thead input[type='checkbox']");
        if(hdrBox){
          const allSel=visibleNodes.length>0&&visibleNodes.every(x=>selectedNodeIDs.has(x.node_id));
          hdrBox.checked=allSel;
          hdrBox.indeterminate=!allSel&&visibleNodes.some(x=>selectedNodeIDs.has(x.node_id));
        }
      });
      tdCheck.append(box);
    }
    const tdNode=tr.insertCell();tdNode.className="col-node";
    tdNode.append(stacked(nodeText(n),n.alias&&n.alias!==n.node_id?n.node_id:""));
    const tdGroup=tr.insertCell();
    if(writable){
      const sel=element("select",undefined,"group-select");
      sel.setAttribute("aria-label",t("assignNodeGroup",nodeText(n)));
      populateGroupSelect(sel, managedGroups, n);
      sel.addEventListener("change",()=>{
        if(sel.value.startsWith("__agent__:"))return;
        assignNodes([n.node_id], sel.value, sel);
      });
      tdGroup.append(sel);
    }else{
      tdGroup.append(n.group?pill(n.group,"neutral"):element("span","—","muted"));
    }
    tr.insertCell().append(pill(t(n.online?"online":"offline"),n.online?"ok":"warn"));
    tr.insertCell().append(timestamp(n.last_seen,true));
    const banCount=bansByNode.get(n.node_id)?.length??0;
    const tdBans=tr.insertCell();tdBans.className="col-num";
    tdBans.append(banCount>0?pill(number(banCount),"danger"):mono(number(0)));
  }
  scroll.append(grid);
  const old=root.firstElementChild,position=old?.scrollLeft??0,focused=document.activeElement===old;
  root.replaceChildren(scroll);
  scroll.scrollLeft=position;
  if(focused&&!root.closest("[hidden]"))scroll.focus({preventScroll:true});
}

function renderPreviewFeed(events, byID, emptyKey){
  const root=$("preview-feed");
  if(!events.length){
    root.replaceChildren(element("div",t(emptyKey),"empty"));
    return;
  }
  const list=element("div",undefined,"alert-feed");
  for(const e of events){
    const card=element("article",undefined,"alert-item");
    const head=element("div",undefined,"alert-item-head");
    const left=element("div",undefined,"alert-item-left");
    left.append(
      pill(e.severity,{P0:"danger",P1:"warn",P2:"info"}[e.severity]??"neutral"),
      element("span",rules.has(e.rule)?rules.get(e.rule)[localeIndex()]:e.rule,"alert-item-rule")
    );
    head.append(left,timestamp(e.at,true));
    const meta=element("div",undefined,"alert-item-meta");
    const n=byID.get(e.node_id);
    meta.append(element("span",n?nodeText(n):e.node_id));
    if(selectedGroup==="__all__"&&n?.group)meta.append(pill(n.group,"neutral"));
    if(e.target_ip)meta.append(mono(e.target_ip));
    card.append(head,meta);
    if(e.message)card.append(element("div",e.message,"alert-item-msg"));
    list.append(card);
  }
  root.replaceChildren(list);
}

function renderOverview(){
  $("updated").textContent=updated?t("updated",date(updated)):t("pending");
  const {nodes,events,groups}=overview??{nodes:[],events:[],groups:[]};
  const managedGroups=groups??[];
  const filterItems=renderGroupBar(nodes, managedGroups);
  const scoped=filterBySelectedGroup(nodes, events);
  const now=Date.now();
  const byID=new Map(nodes.map(n=>[n.node_id,n]));
  const bansByNode=new Map(scoped.nodes.map(n=>[n.node_id,(n.bans??[]).filter(b=>Date.parse(b.expires_at)>now&&!b.dry_run)]));
  const online=scoped.nodes.filter(n=>n.online).length;
  const bans=scoped.nodes.flatMap(n=>(bansByNode.get(n.node_id)??[]).map(ban=>({node:n,ban})));

  for(const [id,count] of Object.entries({online,offline:scoped.nodes.length-online,alert:scoped.events.length,ban:bans.length}))
    $(`${id}-count`).textContent=overview?number(count):"—";
  $("p0-count").textContent=overview?t("p0",number(scoped.events.filter(e=>e.severity==="P0").length)):"—";

  const scopedActive=selectedGroup!=="__all__";
  const scopeText=t("scopeLabel",currentGroupLabel(filterItems));
  const nodesBadge=$("nodes-scope-badge");
  nodesBadge.hidden=!overview;
  nodesBadge.textContent=scopedActive?`${number(scoped.nodes.length)} / ${number(nodes.length)}`:number(nodes.length);
  for(const badgeId of ["alerts-scope-badge","bans-scope-badge"]){
    const el=$(badgeId);
    el.hidden=!scopedActive;
    el.textContent=scopeText;
  }

  const alertRows=rows=>rows.map(e=>[timestamp(e.at),pill(e.severity,{P0:"danger",P1:"warn",P2:"info"}[e.severity]??"neutral"),named(rules,e.rule),byID.has(e.node_id)?nodeText(byID.get(e.node_id)):e.node_id,mono(e.target_ip),e.message]);
  const columns=["time","severity","rule","node","source","details"],empty=key=>overview?key:refreshRequest?"loading":"unavailable";

  if(activeTab==="nodes"){
    renderBatchBar(scoped.nodes, managedGroups);
    renderNodesTable(scoped.nodes, managedGroups, bansByNode, empty(scopedActive?"noNodesInGroup":"noNodes"));
    renderPreviewFeed(scoped.events.slice(0,5), byID, empty("noAlerts"));
  }else if(activeTab==="alerts"){
    const select=$("node"),selected=select.value;
    const scopedIDs=scopedActive?scoped.nodes.map(n=>n.node_id):[...byID.keys(),...scoped.events.map(e=>e.node_id).filter(Boolean)];
    const options=[new Option(t("all"),""),...Array.from(new Set(scopedIDs),id=>{const alias=byID.get(id)?.alias;return new Option(alias&&alias!==id?`${alias} · ${id}`:id,id);})];
    if(options.length!==select.options.length||options.some((o,i)=>o.value!==select.options[i].value||o.text!==select.options[i].text)){select.replaceChildren(...options);select.value=options.some(o=>o.value===selected)?selected:"";}
    const keyword=$("keyword").value.trim().toLocaleLowerCase(lang),severity=$("severity").value;
    const filtered=scoped.events.filter(e=>(!severity||e.severity===severity)&&(!select.value||select.value===e.node_id)&&[e.rule,...(rules.get(e.rule)??[]),e.node_id,byID.get(e.node_id)?.alias,byID.get(e.node_id)?.group,e.target_ip,e.message].join(" ").toLocaleLowerCase(lang).includes(keyword));
    table("alerts-table","alerts",columns,alertRows(filtered),empty(scoped.events.length?"noMatches":"noAlerts"));
  }else if(activeTab==="bans"){
    table("bans-table","activeBans",["node","group","ip","reason","backend","expires"],bans.map(({node,ban})=>[nodeText(node),node.group?pill(node.group,"neutral"):element("span","—","muted"),mono(ban.ip),ban.reason,mono(ban.backend),timestamp(ban.expires_at)]),empty("noBans"));
  }
}

async function createGroup(name){
  if(writing)return;
  const trimmed=name.trim();
  if(!trimmed){notice("group-message","groupInvalid");return;}
  writing=true;$("group-create-submit").disabled=true;notice("group-message");
  try{
    await request(api.groups,{method:"POST",body:{name:trimmed}});
    $("group-new-name").value="";
    await refreshOverview();
    notice("group-message","groupCreated","ok",trimmed);
  }catch(e){
    if(e.status===409)notice("group-message","groupDuplicate");
    else if(e.status===400)notice("group-message","groupInvalid");
    else notice("group-message","groupErr","danger",e.detail||e.message);
  }finally{writing=false;$("group-create-submit").disabled=false;}
}

async function renameGroup(g, newName, btn){
  if(writing)return;
  const trimmed=newName.trim();
  if(!trimmed){notice("group-message","groupInvalid");return;}
  writing=true;btn.disabled=true;notice("group-message");
  try{
    await request(`${api.groups}/${encodeURIComponent(g.id)}`,{method:"PUT",body:{name:trimmed}});
    renamingGroupId=null;
    await refreshOverview();
    notice("group-message","groupRenamed","ok",trimmed);
  }catch(e){
    if(e.status===409)notice("group-message","groupDuplicate");
    else if(e.status===400)notice("group-message","groupInvalid");
    else notice("group-message","groupErr","danger",e.detail||e.message);
  }finally{writing=false;btn.disabled=false;}
}

async function deleteGroup(g, count, btn){
  if(writing||!window.confirm(t("confirmDeleteGroup",g.name,number(count))))return;
  writing=true;btn.disabled=true;notice("group-message");
  try{
    await request(`${api.groups}/${encodeURIComponent(g.id)}`,{method:"DELETE"});
    if(selectedGroup===`id:${g.id}`)selectedGroup="__all__";
    if(renamingGroupId===g.id)renamingGroupId=null;
    await refreshOverview();
    notice("group-message","groupDeleted","ok",g.name);
  }catch(e){
    notice("group-message","groupErr","danger",e.detail||e.message);
  }finally{writing=false;btn.disabled=false;}
}

async function assignNodes(nodeIDs, groupID, control){
  if(writing||!nodeIDs.length)return;
  writing=true;if(control)control.disabled=true;notice("dashboard-message");
  try{
    await request(api.groupAssign,{method:"PUT",body:{group_id:groupID,node_ids:nodeIDs}});
    const targetName=groupID?(overview?.groups??[]).find(g=>g.id===groupID)?.name||groupID:t("ungrouped");
    selectedNodeIDs.clear();
    await refreshOverview();
    if(groupMgrOpen)notice("group-message","groupAssigned","ok",number(nodeIDs.length),targetName);
    else notice("dashboard-message","groupAssigned","ok",number(nodeIDs.length),targetName);
  }catch(e){
    notice("dashboard-message","groupErr","danger",e.detail||e.message);
    await refreshOverview();
  }finally{writing=false;if(control)control.disabled=false;}
}

function renderAudit(){if(!audit)return;const e=$("audit-level").value,stats=audit.stats??{},archiveBytes=stats.archives_bytes??0;$("audit-stats").hidden=false;$("audit-stats").replaceChildren(...[["securityLogs",stats.security_count??0,stats.security_bytes??0], ["normalLogs",stats.normal_count??0,stats.normal_bytes??0]].map(([label,count,size])=>{const cell=element("div");cell.append(element("span",t(label)),element("strong",t("logStats",number(count),bytes(size))));return cell;}),(()=>{const cell=element("div");cell.append(element("span",t("archives")),element("strong",t("archiveStats",number(stats.archives_count??0),bytes(archiveBytes))));return cell;})());const rows=(audit.entries??[]).filter(row=>e==="all"||row.level===e).map(row=>[timestamp(row.at),pill(t(row.level==="security"?"security":"normal"),row.level==="security"?"danger":"neutral"),named(actions,row.action),row.actor,mono(row.source_ip),pill(t(({success:"success",failure:"failure",locked:"rateLimited"})[row.result]??"normal"),row.result==="success"?"ok":row.result==="failure"||row.result==="locked"?"danger":"neutral"),row.detail]);table("audit-table","audit",["time","severity","action","actor","source","result","details"],rows,"noAudit");}
function renderRetention(){if(!retention)return;const p=retention.policy,s=retention.stats??{},archives=s.archives_count??0;$("security-title").textContent=t("protection");$("security-stats").textContent=t("securityLimits",p.security_rotate_mb,p.security_max_total_mb,`${number(archives)} · ${bytes(s.archives_bytes??0)}`);$("last-cleanup").textContent=retention.last_cleanup_at? t("cleanupSummary",date(retention.last_cleanup_at),number(retention.last_cleanup_removed??0),bytes(retention.last_cleanup_freed_bytes??0)):t("noCleanup");if(!retentionDirty){$("normal-days").value=p.normal_days;$("normal-max").value=p.normal_max_mb;$("interval").value=p.cleanup_interval;}}
function channelKind(ch){if(ch.type==="feishu"&&ch.format==="app")return "feishu_app";if(ch.type==="webhook"&&["dingtalk","wecom","slack"].includes(ch.format))return ch.format;return ch.type;}
function channelKindLabel(kind){const map={feishu:"kindFeishu",feishu_app:"kindFeishuApp",dingtalk:"kindDingtalk",wecom:"kindWecom",sms:"kindSms",telegram:"kindTelegram",slack:"kindSlack",webhook:"kindWebhook"};return t(map[kind]??"kindWebhook");}
function canWriteNotifications(){return canWriteAdmin();}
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
      const bDel=element("button",t("btnDelete"),"danger-btn");bDel.type="button";bDel.addEventListener("click",()=>deleteNotifyChannel(ch,bDel));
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
function render(){if(!session?.authenticated)return;renderOverview();if(activeTab==="audit")renderAudit();if(activeTab==="notifications")renderNotifications();if(activeTab==="retention")renderRetention();for(const id of ["dashboard-message","group-message","notify-message","retention-message"])renderNotice(id);}
function setLoginDisabled(disabled){for(const btn of document.querySelectorAll('#password-form [type="submit"], #token-form [type="submit"]'))btn.disabled=disabled;}
function lockout(seconds){lockUntil=Date.now()+seconds*1000;setLoginDisabled(true);const update=()=>{const remaining=Math.max(0,Math.ceil((lockUntil-Date.now())/1000));if(remaining){notice("login-message","locked","danger",()=>number(remaining));setTimeout(update,Math.min(1000,remaining*1000));}else{loginBusy=false;setLoginDisabled(false);notice("login-message","lockEnded","info");}};update();}
function renderLogin(){const enabled=session?.password_login_enabled===true;$("password-form").hidden=!enabled;$("token-details").hidden=false;$("token-details").open=!enabled;$("token-form").hidden=false;$("login").hidden=false;$("startup").hidden=true;$("dashboard").hidden=true;}
function expireSession(){session={authenticated:false,password_login_enabled:Boolean(session?.password_login_enabled),version:session?.version??""};overview=null;audit=null;retention=null;notificationsData=null;updated=null;selectedNodeIDs.clear();groupMgrOpen=false;renamingGroupId=null;$("account").hidden=true;renderLogin();}
async function checkSession(){try{session=await request(api.session);$("version").textContent=session.version?`v${session.version}`:"";$("retention-form").hidden=false;$("version").hidden=!session.version;if(session.authenticated){$("startup").hidden=true;$("login").hidden=true;$("dashboard").hidden=false;$("account").hidden=false;$("username-badge").textContent=session.username||t("tokenUser");if(!overview)await refreshAll();else render();}else{$("account").hidden=true;renderLogin();}}catch{session=null;$("startup-message").textContent=t("sessionError");$("retry").hidden=false;}}
async function refreshOverview(){overview=await request(api.overview);updated=new Date().toISOString();render();}
async function refreshPanel(){if(panelRequest)panelRequest.abort();panelRequest=new AbortController();if(activeTab==="audit")audit=await request(api.audit,{signal:panelRequest.signal});else if(activeTab==="notifications")notificationsData=await request(api.notifications,{signal:panelRequest.signal});else if(activeTab==="retention")retention=await request(api.retention,{signal:panelRequest.signal});render();}
async function refreshAll(){if(refreshRequest)return;refreshRequest=true;notice("dashboard-message");if(!overview)render();try{await refreshOverview();if(["audit","notifications","retention"].includes(activeTab))await refreshPanel();}catch(e){if(e.status===401){notice("login-message","expired");expireSession();}else if(e.name!=="AbortError")notice("dashboard-message","loadError");}finally{refreshRequest=false;render();}}
function initTabs(){const tabs=[...document.querySelectorAll('[role="tab"]')];const activate=tab=>{activeTab=tab.id.slice(4);for(const item of tabs){const selected=item===tab;item.setAttribute("aria-selected",String(selected));item.tabIndex=selected?0:-1;$(item.getAttribute("aria-controls")).hidden=!selected;}render();if(["audit","notifications","retention"].includes(activeTab))refreshPanel().catch(e=>{if(e.status===401){notice("login-message","expired");expireSession();}else if(e.name!=="AbortError")notice("dashboard-message","loadError");});};for(const tab of tabs){tab.addEventListener("click",()=>activate(tab));tab.addEventListener("keydown",event=>{if(!["ArrowLeft","ArrowRight","Home","End"].includes(event.key))return;event.preventDefault();const index=tabs.indexOf(tab),next=event.key==="Home"?0:event.key==="End"?tabs.length-1:(index+(event.key==="ArrowRight"?1:-1)+tabs.length)%tabs.length;tabs[next].focus();activate(tabs[next]);});}}
function paintLanguage(){document.documentElement.lang=lang;for(const el of document.querySelectorAll("[data-t]")){const key=el.dataset.t;if(copy[key])el.textContent=t(key);}for(const el of document.querySelectorAll("[data-placeholder]"))el.placeholder=t(el.dataset.placeholder);for(const el of document.querySelectorAll("[data-label]"))el.setAttribute("aria-label",t(el.dataset.label));$("language").setAttribute("aria-label",lang==="zh-CN"?"Switch language to English":"切换为中文");$("password-toggle").textContent=$("password").type==="password"?t("show"):t("hide");document.title=`VPSGuard${session?.version?` · v${session.version}`:""}`;for(const id of ["login-message","dashboard-message","group-message","notify-message","retention-message"])renderNotice(id);render();}

document.documentElement.dataset.theme=preference("vpsguard_theme",["system","light","dark"],"system");$("theme").value=document.documentElement.dataset.theme;$("theme").addEventListener("change",()=>{document.documentElement.dataset.theme=$("theme").value;persist("vpsguard_theme",$("theme").value);});
$("language").addEventListener("click",()=>{lang=lang==="zh-CN"?"en":"zh-CN";persist("vpsguard_lang",lang);paintLanguage();});
$("retry").addEventListener("click",checkSession);
$("password-toggle").addEventListener("click",()=>{$("password").type=$("password").type==="password"?"text":"password";$("password-toggle").textContent=$("password").type==="password"?t("show"):t("hide");});
function bindLogin(form,kind){form.addEventListener("submit",async event=>{event.preventDefault();if(loginBusy||Date.now()<lockUntil)return;loginBusy=true;const button=form.querySelector('[type="submit"]');button.disabled=true;notice("login-message");const body=kind==="password"?{username:$("login-user").value,password:$("password").value,remember:$("password-remember").checked}:{token:$("token").value,remember:$("token-remember").checked};try{await request(api.login,{method:"POST",body});$("password").value="";$("token").value="";loginBusy=false;await checkSession();}catch(e){loginBusy=false;if(e.status===429){lockout(e.seconds||900);}else notice("login-message",e.status===401?(kind==="password"?"badPassword":"badToken"):"loginError");}finally{button.disabled=Date.now()<lockUntil;}});}
bindLogin($("password-form"),"password");bindLogin($("token-form"),"token");
$("logout").addEventListener("click",async()=>{if(signingOut)return;signingOut=true;$("logout").disabled=true;try{await request(api.logout,{method:"POST",body:{}});session=null;overview=null;audit=null;retention=null;notificationsData=null;updated=null;selectedNodeIDs.clear();groupMgrOpen=false;renamingGroupId=null;await checkSession();}catch(e){if(e.status===401){expireSession();}else notice("dashboard-message","logoutError");}finally{signingOut=false;$("logout").disabled=false;}});

$("toggle-group-mgr").addEventListener("click",()=>{groupMgrOpen=!groupMgrOpen;if(!groupMgrOpen){renamingGroupId=null;notice("group-message");}renderOverview();});
$("close-group-mgr").addEventListener("click",()=>{groupMgrOpen=false;renamingGroupId=null;notice("group-message");renderOverview();});
$("group-create-form").addEventListener("submit",e=>{e.preventDefault();createGroup($("group-new-name").value);});
$("batch-group-apply").addEventListener("click",()=>assignNodes([...selectedNodeIDs],$("batch-group-select").value,$("batch-group-apply")));
$("batch-group-clear").addEventListener("click",()=>{selectedNodeIDs.clear();renderOverview();});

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
