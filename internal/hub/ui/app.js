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
  onlineNodes: ["在线节点", "Online nodes"], offlineNodes: ["离线节点", "Offline nodes"], pendingAlerts: ["待处理告警（近期）", "Recent pending alerts"], activeBans: ["活跃封禁", "Active bans"],
  reporting: ["心跳正常", "Reporting on time"], missing: ["心跳超时", "Heartbeat overdue"], notExpired: ["已上报且未到期", "Reported and not expired"],
  handledCount: ["已处置 {0}", "{0} handled"], allClear: ["近期无待处理", "None pending here"],
  sections: ["看板分区", "Dashboard sections"], nodes: ["总览与节点", "Overview & nodes"], nodeQuery: ["按节点查询", "Node query"], nodeList: ["节点列表", "Node list"], alerts: ["告警记录", "Alert history"], audit: ["操作审计", "Audit log"], retention: ["日志清理策略", "Log retention"],
  nqDirectory: ["节点目录", "Node directory"], nqSwitchNode: ["切换节点", "Switch node"],
  nqSearchNode: ["筛选节点", "Filter nodes"], nqSearchNodePh: ["搜索节点名、ID 或分组…", "Search alias, ID, or group…"],
  nqNodeSummary: ["单节点统计", "Node summary"], nqViewSwitch: ["记录视图切换", "Record view"],
  nqSearchRecordsPh: ["搜规则、IP、地域、路径、备注或操作人…", "Search rule, IP, region, path, note, or actor…"],
  nqRefreshNode: ["刷新该节点", "Refresh node"],
  nqViewAlerts: ["告警日志", "Alert logs"], nqViewHandled: ["处理记录", "Handling records"],
  nqTotalUnit: ["共 {0} 条", "{0} total"],
  nqHandledBreakdown: ["处置 {0} · 指令 {1} · 封禁 {2} · 审计 {3}", "{0} resolved · {1} cmds · {2} bans · {3} audits"],
  nqSeverityFilter: ["告警级别", "Severity"], nqStatusFilter: ["处置状态", "Status"], nqStatusHandled: ["已处理", "Handled"],
  nqRecordKind: ["记录类型", "Record type"], nqKindAll: ["全部记录", "All records"],
  nqKindDisposition: ["告警处置", "Alert dispositions"], nqKindCommand: ["远程指令", "Remote commands"],
  nqKindBan: ["活跃封禁", "Active bans"], nqKindAudit: ["关联审计", "Audit trail"],
  nqNoNodeMatch: ["没有匹配的节点。", "No nodes match your search."],
  nqSelectPrompt: ["请从左侧选择一台节点查看其告警日志与处理记录。", "Select a node to inspect its alert logs and handling records."],
  nqNoNodeEvents: ["该节点当前筛选条件下没有告警日志。", "No alert logs match the current filter for this node."],
  nqNoHandledRecords: ["该节点当前筛选条件下没有处理与封禁记录。", "No handling, ban, or audit records match this filter."],
  nqArchivedBadge: ["永久取证归档", "Archived forensic"],
  nqDispositionLabel: ["处置留痕", "Disposition"],
  nqAiDetails: ["查看 AI 研判建议与排查步骤", "View AI triage advice & checklist"],
  nqConfirmUnban: ["确认下发解封？", "Confirm unban?"], nqConfirmBtn: ["确认解封", "Confirm"],
  nqLoadErr: ["加载节点记录失败：{0}", "Failed to load node records: {0}"],
  nqOpenNodeTip: ["查看 {0} 的告警日志与处理记录", "Inspect alert logs & handling records for {0}"],
  nqLastHeartbeat: ["最近心跳：{0}", "Last heartbeat: {0}"],
  nqLoadingNode: ["正在加载该节点记录…", "Loading node records…"],
  nqRecentIpCmd: ["该 IP 最近指令", "Latest command for IP"],
  nqTruncatedHint: ["当前列表最多展示最近 500 条；输入关键词或切换条件可直接检索服务端归档。", "Showing up to 500 most recent entries; enter a keyword or filter to search server archives."],
  nqPartialWarn: ["提示：部分底层归档日志文件读取受限或跳过超长行，当前展示结果可能不完整。", "Note: some archive log files could not be fully read or had oversized lines skipped; results may be partial."],
  latestPending: ["最新待处理告警", "Latest pending alerts"], allAlerts: ["查看近期告警", "View recent alerts"], viewHandled: ["查看已处置记录", "View handled alerts"],
  alertWindow: ["本页从所有节点最近的 {0} 条告警中筛选。更早的安全记录可在「按节点查询」中查找。", "Filters apply to the {0} most recent alerts across all nodes. Use Node query to find older security records."],
  all: ["全部", "All"], keyword: ["关键词", "Keyword"], search: ["规则、节点、IP、地域、服务商、详情或备注", "Rule, node, IP, region, ISP, details, or note"],
  ipPrivate: ["内网 / 本机", "Private / Local"],
  time: ["时间", "Time"], severity: ["级别", "Severity"], rule: ["规则", "Rule"], node: ["节点", "Node"], group: ["分组", "Group"], source: ["来源 IP", "Source IP"], details: ["详情", "Details"],
  status: ["状态", "Status"], heartbeat: ["最近心跳", "Last heartbeat"], online: ["在线", "Online"], offline: ["离线", "Offline"],
  ip: ["IP 地址", "IP address"], reason: ["原因", "Reason"], backend: ["防火墙后端", "Firewall backend"], expires: ["到期时间", "Expires"],
  noNodes: ["还没有节点上报。", "No nodes have reported yet."], noNodesInGroup: ["当前分组下还没有节点。", "No nodes in this group yet."],
  noAlerts: ["近期没有告警记录。", "No recent alerts."], noPendingAlerts: ["近期记录中没有待处理告警。", "No pending alerts in recent records."],
  noMatches: ["没有符合筛选条件的告警。", "No alerts match these filters."], noBans: ["当前没有未到期的封禁。", "There are no unexpired bans in the latest reports."],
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
  hideScanNoise: ["隐藏已拦常规噪音", "Hide blocked scan noise"],
  allScanNoiseHidden: ["当前筛选结果均为已折叠的常规扫洞，点击上方按钮展开。", "All matching routine scans are hidden. Use the button above to show them."],
  hiddenScanNoise: ["已隐藏 {0} 条常规扫洞", "{0} routine blocked scans hidden"],
  sevBreakdown: ["分级处置概览", "Severity breakdown"], alertStatusFilter: ["处置状态筛选", "Alert status filter"],
  sevP0Title: ["高危入侵", "Critical intrusion"], sevP1Title: ["扫描爆破", "Scan & brute force"], sevP2Title: ["常规变更", "Routine change"],
  pendingUnit: ["待处理", "pending"],
  sevMetaStats: ["处理中 {0} · 已处理 {1} · 忽略 {2}", "{0} active · {1} resolved · {2} ignored"],
  confirmAllP2Btn: ["一键确认全部 P2 ({0})", "Confirm all P2 ({0})"],
  confirmAllP2Prompt: ["确定将当前视图下 {0} 条待处理 P2 告警全部标为「已处理（正常发版变更）」吗？", "Mark all {0} pending P2 alert(s) in this view as resolved (normal deployment)?"],
  stPending: ["待处理", "Pending"], stOpen: ["未处理", "Open"], stInvestigating: ["处理中", "Investigating"], stResolved: ["已处理", "Resolved"], stIgnored: ["误报忽略", "Ignored"],
  colDisposition: ["处置状态", "Disposition"],
  btnHandle: ["处置", "Resolve"], markInvestigating: ["处理中", "Investigating"], markResolved: ["标已处理", "Resolve"], markIgnored: ["误报忽略", "Ignore"], reopenAlert: ["重新打开", "Reopen"], editNote: ["改备注", "Edit note"],
  resolveFilteredBtn: ["将当前筛选的 {0} 条 P1/P2 标为已处理", "Resolve {0} filtered P1/P2 alert(s)"],
  resolveFilteredConfirm: ["确定将当前筛选结果中的 {0} 条待处理 P1/P2 告警标为「已处理」吗？（P0 高危告警会自动跳过，需单独确认）", "Mark {0} filtered pending P1/P2 alert(s) as resolved? (P0 alerts are skipped and require explicit resolution.)"],
  selectedAlerts: ["已选 {0} 条", "{0} selected"], selectedAlertsP0: ["已选 {0} 条（含 {1} 条 P0）", "{0} selected ({1} P0)"],
  selectAllAlerts: ["全选当前告警", "Select all visible alerts"], selectAlert: ["选择告警 {0}", "Select alert {0}"],
  resolveDialogTitle: ["处置告警", "Resolve alerts"],
  resolveSingleSummary: ["{0} · {1} · 节点 {2}{3}", "{0} · {1} · Node {2}{3}"],
  resolveBatchSummary: ["共 {0} 条告警（其中 P0 高危 {1} 条）", "{0} alert(s) selected ({1} critical P0)"],
  p0ResolveHint: ["高危 P0 告警需选择一项处置结论或填写备注；处置记录将写入永久安全审计，底层取证日志不受影响。", "Critical P0 alerts require a resolution tag or note. This action is recorded in permanent security audit logs without altering forensic logs."],
  targetStatus: ["处置状态", "Target status"], quickResolution: ["快捷结论", "Quick resolution"],
  resBlockedIp: ["已封禁来源 IP", "Source IP blocked"], resBlockedScan: ["已拦截扫描", "Blocked scan"], resVerifiedSafe: ["已核查无入侵", "Verified safe"],
  resNormalDeploy: ["正常发版变更", "Normal deployment"], resFalsePositive: ["误报", "False positive"], resOther: ["其他（见备注）", "Other (see note)"],
  resolveNoteLabel: ["处置备注（可选，最多 256 字节）", "Resolution note (optional, max 256 bytes)"],
  resolveNotePh: ["补充排查结论、处置单号或放行原因…", "Add investigation summary or context…"],
  saveResolution: ["保存处置结果", "Save resolution"],
  p0NeedReason: ["处置高危 P0 告警时，请至少选择一个快捷结论或填写备注。", "Select a quick resolution or enter a note for P0 alerts."],
  alertUpdatedOk: ["已更新 {0} 条告警状态为「{1}」。", "Updated {0} alert(s) to \"{1}\"."],
  alertUpdatedSkipP0: ["已处理 {0} 条 P1/P2 告警（自动跳过 {1} 条 P0 高危告警，请单独确认）。", "Updated {0} P1/P2 alert(s) (skipped {1} P0 alert(s) for explicit review)."],
  alertUpdateErr: ["更新告警状态失败：{0}", "Could not update alert status: {0}"],
  aiTriage: ["AI 研判", "AI triage"],
  aiStateOff: ["未启用", "Off"], aiStateReady: ["已就绪", "Ready"], aiStatePaused: ["已暂停", "Paused"],
  aiHeroOffSub: ["接入任意主流大模型 API，一键研判告警真伪并生成排查步骤；默认关闭，不产生外部请求。", "Connect any LLM API to triage alerts and get step-by-step advice. Off by default with zero outbound calls."],
  aiHeroReadySub: ["当前主力：{0}（{1}）· 已可在「告警记录」与处置弹窗中一键研判。", "Active provider: {0} ({1}) · Ready for one-click triage in Alert history and the resolve dialog."],
  aiHeroPausedSub: ["已有渠道但当前均已停用；启用任意渠道即可恢复告警研判。", "Providers exist but all are disabled. Enable any provider to resume triage."],
  addAiProviderBtn: ["+ 添加模型渠道", "+ Add provider"],
  aiConfiguredTitle: ["已接入的模型渠道", "Connected providers"],
  aiStep1Title: ["第 1 步：选择模型服务并填入 API 密钥", "Step 1: Choose a provider and paste your API key"],
  aiStep1Sub: ["选好服务商会自动填好接口地址与推荐模型，只需粘贴密钥即可启用。", "Presets auto-fill endpoint and recommended models—just paste your key to get started."],
  aiAddTitle: ["添加新的模型渠道", "Add another AI provider"],
  aiAddSub: ["可接入多个模型随时切换主力，留空高级选项即可按预设自动填充。", "Add multiple providers and switch the default anytime."],
  aiChoosePreset: ["选择服务商", "Choose provider"],
  aiAdvancedSummary: ["高级设置（接口地址、协议与自定义名称）", "Advanced settings (Base URL, protocol, display name)"],
  aiApiKeyNewPh: ["粘贴你的 API 密钥（如 sk-...）", "Paste your API key (e.g. sk-...)"],
  aiApiKeyOllamaPh: ["本地模型通常无需填写密钥（可选）", "Optional for local Ollama endpoints"],
  aiApiKeyEditPh: ["留空则沿用已保存密钥", "Leave blank to keep saved key"],
  saveAndTestAi: ["保存并测试连接", "Save & test connection"], saveOnly: ["仅保存", "Save only"],
  aiSavingTesting: ["正在保存并测试…", "Saving & testing…"],
  aiSavedAndTestedOk: ["已保存并连通「{0}」（耗时 {1} ms），现在可前往「告警记录」一键研判。", "Saved & connected to \"{0}\" ({1} ms). Ready to use in Alert history."],
  aiSavedTestFail: ["渠道已保存，但连通测试未通过（{0}）：{1}", "Saved, but connection test failed ({0}): {1}"],
  aiPolicyTitle: ["研判规则与限额", "Triage rules & quota"],
  aiTriggerMode: ["触发方式", "Trigger mode"],
  aiModeManualTitle: ["仅手动点击（推荐）", "Manual only (Recommended)"],
  aiModeManualDesc: ["只在你点「AI 研判」时调用模型，平时零开销。", "Calls the model only when you click AI triage. Zero idle cost."],
  aiModeAutoTitle: ["新告警自动研判", "Auto-analyze new alerts"],
  aiModeAutoDesc: ["收到选中级别的新告警时自动分析；若下方开启自动处理，无害低危将直接消掉。", "Automatically analyzes new alerts; harmless P1/P2 auto-dismiss when auto-handling is enabled below."],
  aiDefaultProvider: ["默认主力渠道", "Default provider"], aiNoDefault: ["自动选择首个启用渠道", "Auto-select first enabled"],
  aiMaxPerHour: ["每小时上限（次）", "Max calls / hour"], aiOutputLang: ["输出语言", "Output language"],
  langZh: ["简体中文", "简体中文"], langEn: ["English", "English"],
  aiAutoSevs: ["自动研判级别", "Auto severities"], saveAiPolicy: ["保存规则", "Save rules"],
  aiUsage: ["本小时 AI 额度 {0} / {1} 次", "Hourly AI quota {0} / {1}"],
  aiUsageTip: ["防刷爆费用的每小时调用上限，超限自动暂停，1 小时后恢复", "Hourly call cap to protect your API budget; resets after 1 hour"],
  goToAlertsAi: ["前往告警记录使用 →", "Open Alerts to use →"],
  aiAutoHandleLabel: ["自动处理权限", "Auto-handling"],
  aiAutoResolveTitle: ["低危（P1/P2）没问题自动消掉", "Auto-dismiss harmless P1/P2 alerts"],
  aiAutoResolveDesc: ["AI 判定为常规扫描或误报且把握高时，自动标为已处理并留痕；P0 高危与拿不准的永远留给你拍板。", "Auto-resolve/ignore high-confidence harmless P1/P2 alerts with audit trail; P0 & uncertain alerts always wait for you."],
  aiAutoHandledPill: ["AI 已自动处理", "Auto-handled by AI"],
  aiSuggestResolve: ["建议：可直接消掉", "Advice: Safe to resolve"],
  aiSuggestIgnore: ["建议：误报可忽略", "Advice: Ignore false positive"],
  aiSuggestCheck: ["建议：留待人工核查", "Advice: Needs manual check"],
  aiAcceptResolve: ["采纳建议 · 标已处理", "Accept · Resolve"],
  aiAcceptIgnore: ["采纳建议 · 误报忽略", "Accept · Ignore"],
  aiAcceptCheck: ["采纳建议 · 标处理中", "Accept · Investigate"],
  aiAcceptP0Review: ["采纳并核对处置", "Review & apply"],
  aiBatchBtn: ["AI 批量研判清理（最多 {0} 条）", "AI batch triage (up to {0})"],
  aiBatchRunning: ["AI 正在批量研判…", "Running AI batch triage…"],
  aiBatchProgress: ["AI 正在批量研判（{0}/{1}）…", "AI triaging ({0}/{1})…"],
  aiBatchDone: ["AI 本批研判 {0} 条：自动消掉 {1} 条没问题的低危告警，留出 {2} 条高危或可疑告警待你拍板（当前剩余 {3} 条待处理）。", "AI triaged {0} alerts: auto-dismissed {1} harmless P1/P2, kept {2} for your review ({3} pending left)."],
  aiBatchPartial: ["AI 本批已研判 {0} 条（自动消掉 {1} 条、待你拍板 {2} 条），另有 {3} 条失败：{4}（当前剩余 {5} 条待处理）。", "AI triaged {0} alerts (auto-dismissed {1}, for review {2}), {3} failed: {4} ({5} pending left)."],
  aiBatchPartialBudget: ["已达本小时 AI 额度上限：本批已研判 {0} 条（自动消掉 {1} 条、待你拍板 {2} 条），当前剩余 {3} 条待处理。", "Hourly AI quota reached after {0} alerts (auto-dismissed {1}, for review {2}); {3} pending left."],
  aiBatchBudgetNote: ["已达本小时 AI 额度上限，稍后自动恢复。", "Hourly AI quota reached; resumes automatically later."],
  aiBatchNone: ["当前筛选范围下没有待处理的未研判告警。", "No un-analyzed pending alerts in the current filter."],
  aiBatchErr: ["AI 批量研判失败：{0}", "AI batch triage failed: {0}"],
  httpErr504: ["HTTP 504 网关超时（请求处理耗时超过反向代理上限，请稍后重试或检查 AI 渠道响应速度）", "HTTP 504 Gateway Timeout (request exceeded reverse proxy timeout; retry or check AI provider latency)"],
  httpErrGateway: ["HTTP {0} 网关或上游服务暂不可用，请稍后重试", "HTTP {0} Gateway or upstream service unavailable; please retry"],
  httpErr413: ["HTTP 413 请求内容超出上限", "HTTP 413 Request payload too large"],
  banIpBtn: ["封禁 IP", "Ban IP"], unbanIpBtn: ["远程解封", "Unban"],
  quickAllowBtn: ["加白名单", "Allowlist"], allowlistedBadge: ["已加白名单", "Allowlisted"],
  remoteBanTitle: ["下发远程封禁 IP", "Remote ban IP"],
  remoteBanSummary: ["目标节点：{0} · 目标 IP：{1}", "Node: {0} · Target IP: {1}"],
  banTtlLabel: ["封禁时长（随时可在「活跃封禁」一键解封）", "Ban duration (unban anytime in Active bans)"],
  ttl1h: ["1 小时", "1 hour"], ttl24h: ["24 小时（推荐）", "24 hours (Rec.)"], ttl7d: ["7 天", "7 days"], ttl30d: ["30 天", "30 days"], ttlPermanent: ["永久", "Permanent"],
  banPermanent: ["永久封禁", "Permanent"],
  allowlistTitle: ["免报警白名单 IP（兼免封禁）", "Alert & ban allowlist"],
  allowlistDesc: ["加入白名单的 IP 或网段（IPv4 ≥/16，IPv6 ≥/48）将在全舰队自动免报警且免封禁，约 15 秒内同步至在线探针，随时可移除。", "Trusted IPs or CIDRs (IPv4 ≥/16, IPv6 ≥/48) are exempt from alerts and bans fleet-wide, syncing to agents within ~15s."],
  allowlistCidr: ["白名单 IP / CIDR", "IP or CIDR"],
  allowlistCidrPh: ["输入 IP 或网段，例如 203.0.113.5 或 203.0.113.0/24", "IP or CIDR, e.g. 203.0.113.5 or 203.0.113.0/24"],
  allowlistNote: ["备注", "Note"],
  allowlistNotePh: ["备注（可选），例如：公司固定出口 / 监控节点", "Optional note, e.g. office IP / monitor"],
  allowlistAddBtn: ["加入白名单", "Add to allowlist"],
  allowlistRemoveBtn: ["移除", "Remove"],
  allowlistEmpty: ["暂未配置免报警白名单 IP。", "No allowlisted IPs configured."],
  allowlistAdded: ["已将 {0} 加入全舰队免报警白名单（约 15 秒内同步至各节点）。", "Added {0} to fleet allowlist (syncs within ~15s)."],
  allowlistRemoved: ["已从白名单移除 {0}。", "Removed {0} from allowlist."],
  allowlistErr: ["白名单操作失败：{0}", "Allowlist update failed: {0}"],
  allowlistConfirmAdd: ["确定将 {0} 加入全舰队免报警白名单吗？加入后该 IP 将不再触发告警也不会被封禁。", "Add {0} to fleet allowlist? Alerts and bans from this IP will be suppressed."],
  allowlistConfirmDel: ["确定从白名单移除 {0} 吗？移除后该 IP 将恢复正常监控与防护。", "Remove {0} from allowlist? Normal monitoring and banning will resume."],
  colCidr: ["IP / 网段", "IP / CIDR"], colNote: ["备注", "Note"], colAddedBy: ["添加人", "Added by"], colAddedAt: ["添加时间", "Added at"],
  banReasonLabel: ["封禁原因（可选）", "Reason (optional)"],
  banReasonPh: ["例如：SQL 注入攻击 / 高频恶意探测", "e.g. SQL injection probe"],
  banSafetyNote: ["节点端会自动校验防误封白名单与当前 SSH 会话，绝不会封掉回环、内网或你自己的 SSH 连接。", "The node enforces its built-in allowlist and active SSH protection automatically."],
  confirmRemoteBan: ["确认下发封禁", "Queue remote ban"],
  banWarnOldAgent: ["提示：该节点探针尚未升级到 v0.4.0+，指令会先暂存（10 分钟内有效），升级探针后才会自动拉取执行。", "Note: this node's agent is below v0.4.0 and won't pick up remote commands until upgraded."],
  banWarnDryRun: ["提示：该节点目前处于「演练模式 (dry-run)」，收到封禁指令后只会模拟回执，不会写入系统防火墙。", "Note: this node is in dry-run mode and will simulate the ban without changing the firewall."],
  remoteBanQueued: ["已向「{0}」下发封禁 {1}（{2}），节点将在下一次心跳（约 15 秒内）执行。", "Queued ban for {1} ({2}) on {0}; applies on next heartbeat (~15s)."],
  remoteUnbanQueued: ["已向「{0}」下发解封 {1}，节点将在下一次心跳执行。", "Queued unban for {1} on {0}; applies on next heartbeat."],
  remoteActionErr: ["下发远程指令失败：{0}", "Remote action failed: {0}"],
  confirmUnban: ["确定向节点「{0}」下发解封 {1} 吗？", "Queue remote unban for {1} on {0}?"],
  remoteActionsTitle: ["近期远程封禁/解封指令", "Recent remote ban/unban commands"],
  repeatSourcesTitle: ["跨节点重复高危源（近 24 小时 ≥3 节点）", "Cross-node repeat P0 sources (24h, ≥3 nodes)"],
  repeatSourcesDesc: ["以下公网来源已在多台节点触发 P0 实封，可按需一键对全舰队在线实封节点下发 24 小时联防封禁。", "Public sources that triggered live-banned P0 alerts across multiple nodes. Queue a 24h fleet-wide ban on online live nodes if needed."],
  colAffectedNodes: ["涉及节点", "Affected nodes"], colRules: ["命中规则", "Rules"], colHits: ["次数", "Hits"], colLastSeen: ["最近命中", "Last seen"],
  fleetBanBtn: ["未封节点封 24h", "Ban unbanned 24h"],
  fleetBanConfirm: ["确定向全部 {0} 台在线实封节点下发 24 小时封禁 {1} 吗？（未封禁节点将新增 24h 封禁，已有活跃封禁的节点保留原规则并跳过；各节点自动校验白名单与活跃 SSH）", "Queue a 24h ban for {1} across {0} online live nodes? Unbanned nodes receive a 24h ban; nodes with an active ban are skipped. Allowlists and active SSH stay protected."],
  fleetBanNoTargets: ["当前没有可下发指令的在线实封节点。", "No online live nodes available for remote ban."],
  fleetBanDone: ["已对 {0} 下发全舰队封禁：成功 {1} 台，已封/跳过 {2} 台，失败 {3} 台。", "Fleet ban for {0}: queued {1}, skipped/already banned {2}, failed {3}."],
  cmdStatusPending: ["指令待执行", "Pending"], cmdStatusApplied: ["已远程执行", "Applied"],
  cmdStatusDryRun: ["演练未实封", "Dry-run only"], cmdStatusFailed: ["执行失败", "Failed"], cmdStatusExpired: ["已超时", "Expired"],
  cmdActionBan: ["远程封禁", "Ban"], cmdActionUnban: ["远程解封", "Unban"],
  evBlockedDoor: ["HTTP {0}（已拦在门外）", "HTTP {0} (blocked)"],
  evHttpStatus: ["HTTP {0}", "HTTP {0}"],
  evActBanned: ["探针已实封", "Auto-banned"], evActDryRun: ["演练未实封", "Dry-run"], evActProtected: ["白名单豁免", "Protected"],
  evDeployVerified: ["已验 git 干净发版 · {0} · {1}", "Verified git deploy · {0} · {1}"],
  evFileOwner: ["属主：{0}", "Owner: {0}"],
  evUniformFallback: ["统一回退响应", "Uniform fallback"],
  triagePolicyTitle: ["告警自动处置策略", "Automatic alert disposition"],
  triagePolicyIntro: ["探针采集宿主真相（git 干净发版、文件属主、统一回退响应、自动实封），Hub 按下方规则零 Token 自动结单并留痕；底层安全取证日志永远只增不删。", "Agents attach host-truth evidence (git-clean deploy, owner, uniform fallback, live ban) and Hub auto-disposes matching noise with zero LLM tokens while preserving immutable security logs."],
  tpScanNoiseTitle: ["自动归档已拦截扫描与统一回退探测（P1/P2）", "Auto-archive blocked scans & uniform fallback probes (P1/P2)"],
  tpScanNoiseDesc: ["HTTP 400/403/404/405/410/429/444/451 目录扫描与敏感路径探测，及 ≥3 个不同路径返回同长度占位响应的 P1 探测自动归档，标为已拦截扫描；有实封证据时标为已封禁来源 IP。", "Automatically archives blocked scans (400/403/404/405/410/429/444/451) and P1 sensitive probes hitting identical stub responses across >=3 paths as blocked scans, or as source IP blocked when a live ban is confirmed."],
  tpVerifiedDeployTitle: ["自动归档已验 git 干净发版（P2）", "Auto-archive verified git-clean deploys (P2)"],
  tpVerifiedDeployDesc: ["非 Web 进程属主且内容与 git HEAD 密码学一致的普通脚本变更自动标为正常发版；未入库/被改脏/www 属主脚本绝不豁免。", "Marks non-web-owned P2 script changes cryptographically matching git HEAD as normal_deploy; untracked, modified, or web-owned scripts are never exempted."],
  tpBannedTitle: ["自动结单已实封低危与手动封禁留痕（P1/P2）", "Auto-resolve live-banned P1/P2 & manual ban records"],
  tpBannedDesc: ["探针已真实写入防火墙封禁的 P1 暴力/探测事件及手动封禁留痕自动标为已封禁 IP。", "Marks P1 alerts already live-banned by an agent and P2 manual ban audit entries as blocked_ip."],
  tpVerifiedDeployP0Title: ["可选：自动归档已验 git 干净发版的 P0 危险函数变更", "Opt-in: auto-archive verified git-clean P0 script changes"],
  tpVerifiedDeployP0Desc: ["默认关闭（仅打「已验 git 干净发版」徽标）。开启后对非 Web 属主且与 git HEAD 完全一致的 P0 发版变更自动标为正常发版，仍永久写入安全日志与安全审计。", "Off by default (badges only). When enabled, non-web-owned P0 script changes matching git HEAD are auto-archived as normal_deploy while still logged permanently to security_events and security audit."],
  tpBannedP0Title: ["可选：探针已实封的 P0 攻击在推送告警后自动结单", "Opt-in: auto-resolve live-banned P0 attacks after alert delivery"],
  tpBannedP0Desc: ["默认关闭。开启后，实封模式探针已真实封禁的 SQL 注入/RCE 仍会照常推送飞书/短信并写永久安全日志，但看板自动标为「已封禁来源 IP」。", "Off by default. When enabled, live-banned SQLI/RCE events still deliver P0 notifications and write permanent security logs, then mark the dashboard status as blocked_ip."],
  tpSuppressBlockedBannedP0Title: ["静默已拒绝且已实封的 SQL 注入/RCE", "Mute denied SQLI/RCE with an active source ban"],
  tpSuppressBlockedBannedP0Desc: ["默认关闭。开启后，仅对新上报中返回 403/444（或仅限 RCE 的纯 GET 越根路径穿越如 /..%2F..%2Fetc%2Fpasswd 且响应体 1–1024B 的 400）且来源 IP 仍被实封的高危告警生效。永久取证、审计与处置落盘后跳过单条通知，同节点多源扫描达到阈值仍发汇总。", "Off by default. For newly reported P0 SQLI/RCE with HTTP 403/444 (or RCE-only GET root-escaping traversal such as /..%2F..%2Fetc%2Fpasswd returning HTTP 400 with 1–1024B body) and an active source ban, mute individual notifications after storing permanent evidence, audit and disposition. Send a digest when distinct sources reach the threshold on one node."],
  saveTriagePolicy: ["保存自动处置策略并立即扫描待处理", "Save auto-disposition policy & sweep open alerts"],
  triageSaved: ["自动处置策略已保存。", "Auto-disposition policy saved."],
  triageSavedClosed: ["自动处置策略已保存，同步自动结单 {0} 条待处理告警。", "Auto-disposition policy saved and auto-closed {0} open alert(s)."],
  triageSaveErr: ["保存自动处置策略失败：{0}", "Could not save auto-disposition policy: {0}"],
  modeLive: ["实封中", "Live ban"], modeDryRun: ["演练", "Dry-run"],
  verdictRoutine: ["常规扫描 · 无需紧张", "Routine scan · harmless"],
  aiHowItWorksTitle: ["配置后如何使用与安全边界", "How it works & safety guardrails"],
  aiGuideUseTitle: ["在告警记录里一键研判", "One-click triage on alerts"],
  aiGuideUseDesc: ["启用后，告警行与处置弹窗会出现「AI 研判」按钮，生成真伪判断与排查步骤，点「采纳建议」即可回填处置表单。", "Once enabled, an AI triage button appears on alerts and in the resolve dialog to draft a verdict and checklist."],
  aiGuideSafeTitle: ["低危可自动消掉，高危绝不越权", "Auto-dismiss P1/P2 only, never P0"],
  aiGuideSafeDesc: ["开启自动处理后，AI 只会消掉高把握无害的 P1/P2 扫描杂音并留痕；P0 高危与防火墙规则永远由你拍板，且随时可重新打开。", "When auto-handling is on, AI only dismisses high-confidence harmless P1/P2 noise with full audit trail; P0 alerts and firewalls always require you."],
  aiGuideKeyTitle: ["密钥脱敏与预算熔断", "Masked keys & hourly budget fuse"],
  aiGuideKeyDesc: ["API 密钥仅以 0600 权限保存在本机状态目录，前端永不回显明文；内置公网 HTTPS 防 SSRF 校验与每小时调用上限。", "Keys are saved 0600 locally and masked in the UI, guarded by public-HTTPS SSRF checks and an hourly call cap."],
  addAiProvider: ["新增 AI 渠道", "Add AI provider"], editAiProvider: ["编辑渠道：{0}", "Edit provider: {0}"],
  aiProtocol: ["接口协议", "Protocol"], aiProviderName: ["渠道显示名称（可选，留空自动命名）", "Display name (optional)"],
  aiProviderNamePh: ["例如：DeepSeek 主力 / 自建中转", "e.g. DeepSeek Primary"],
  aiMoreSummary: ["更多选项（自定义显示名称与启停）", "More options (display name & enable toggle)"],
  editEndpoint: ["修改地址", "Edit URL"], hideEndpoint: ["收起地址", "Hide URL"],
  aiBaseUrlPh: ["https://api.example.com/v1", "https://api.example.com/v1"],
  aiModelCustomPh: ["输入模型名，或点右侧「获取模型」", "Enter model ID or click Fetch"],
  fetchModels: ["获取模型", "Fetch"], fetchingModels: ["获取中…", "Fetching…"],
  filterModelsPh: ["输入关键词筛选模型（共 {0} 个）…", "Filter {0} models…"],
  aiModelsNeedUrl: ["请先填写 API Base URL，再点击「获取模型」。", "Enter the API Base URL first."],
  aiModelsOk: ["已获取 {0} 个可用模型，点击下方即可填入。", "Loaded {0} available models. Pick one below."],
  aiModelsOkNorm: ["已自动补全接口路径并获取 {0} 个可用模型。", "Auto-completed Base URL and loaded {0} models."],
  aiModelsEmpty: ["接口未返回可用模型列表，请手动输入模型名。", "Endpoint returned no models; enter a model ID manually."],
  aiModelsErr: ["获取模型失败：{0}", "Could not fetch models: {0}"],
  aiModelsNoMatch: ["没有匹配的模型名。", "No matching models."],
  aiEndpointPreview: ["接口地址：{0} · {1}", "Endpoint: {0} · {1}"],
  protoOpenAI: ["OpenAI 兼容 (/chat/completions)", "OpenAI-compatible (/chat/completions)"],
  protoAnthropic: ["Anthropic Messages (/messages)", "Anthropic Messages (/messages)"],
  protoGemini: ["Google Gemini (Header Auth)", "Google Gemini (Header Auth)"],
  aiBaseUrl: ["API Base URL", "API Base URL"], aiModel: ["使用模型", "Model"], aiApiKey: ["API 密钥", "API key"],
  keepSavedKey: ["已保存脱敏密钥：{0}（留空沿用原密钥）", "Saved key: {0} (leave blank to keep)"],
  aiDefaultBadge: ["主力默认", "Default"], btnSetDefault: ["设为默认", "Set default"], keyNotSet: ["未设密钥", "No key"],
  aiReadOnlyToken: ["当前为只读令牌会话，仅管理员密码登录可配置 AI 渠道与密钥。", "Read-token sessions can view masked AI config only; sign in with an admin password to edit."],
  aiPolicySaved: ["研判规则已保存。", "AI triage rules saved."], aiProviderSaved: ["AI 渠道已保存。", "AI provider saved."],
  aiProviderDeleted: ["AI 渠道已删除。", "AI provider deleted."], aiSaveErr: ["保存 AI 配置失败：{0}", "Could not save AI config: {0}"],
  aiTestOk: ["连通性测试成功（{0}，耗时 {1} ms）。", "Connection OK ({0}, {1} ms)."],
  aiTestFail: ["连通性测试失败（{0}）：{1}", "Connection failed ({0}): {1}"],
  confirmDeleteAi: ["确定要删除 AI 渠道「{0}」吗？", "Delete AI provider \"{0}\"?"],
  aiAdviceTitle: ["AI 研判建议", "AI triage advice"], runAiTriage: ["AI 研判", "AI triage"], rerunAiTriage: ["重新研判", "Re-analyze"],
  aiRunning: ["研判中…", "Analyzing…"], applyAiAdvice: ["采纳建议", "Apply advice"],
  aiNotRunYet: ["点击「AI 研判」调用已配置的大模型生成风险分析与排查建议（只读分析，需人工确认后才会保存处置状态）。", "Click AI triage to analyze this alert with your configured model (read-only advice; nothing changes until you confirm)."],
  aiAnalyzeErr: ["AI 研判失败：{0}", "AI analysis failed: {0}"], aiApplied: ["已将 AI 建议填入下方处置表单，请核对后点击「保存处置结果」。", "AI suggestion applied below; review and click Save resolution to confirm."],
  verdictTrue: ["高危攻击 · 需核查", "High-risk attack"], verdictFalse: ["疑似误报 · 可忽略", "Likely false positive"],
  verdictSuspicious: ["拿不准 · 需人工看", "Uncertain · check"], verdictReview: ["需人工复核", "Needs review"],
  confHigh: ["高置信", "High"], confMed: ["中置信", "Medium"], confLow: ["低置信", "Low"],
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
  notifyGuardNote: ["默认仅允许公网 HTTPS 地址（拦截内网与云元数据地址），已保存密钥脱敏隐藏，内置 5 分钟冷却去重与每小时发送上限熔断（扫描聚合走独立额度，单通道每小时合计最多 2 倍上限）。", "Public HTTPS URLs only by default (blocks private/metadata IPs). Saved secrets are masked, with 5-minute dedup and hourly rate fuse; scan aggregates use a separate budget, so the combined total per channel is capped at 2x the limit per hour."],
  localAllowHint: ["本机只读白名单额外放行：{0}", "Host allowlisted local prefixes: {0}"],
  addChannel: ["新增通知渠道", "Add notification channel"], editChannel: ["编辑通知渠道：{0}", "Edit channel: {0}"],
  cancelEdit: ["取消编辑", "Cancel edit"], channelType: ["渠道类型", "Channel type"], channelName: ["渠道名称", "Channel name"],
  channelNamePh: ["例如：运维飞书群 / 紧急短信", "e.g. Ops Feishu / Urgent SMS"],
  maxPerHour: ["每小时上限（条/类：原始告警与扫描聚合各计）", "Max per hour (per class: alerts vs scan aggregates)"],
  swarmBudgetSuffix: ["聚合", "aggregated"], channelUrl: ["Webhook / 接口地址", "Webhook / Endpoint URL"],
  channelUrlPh: ["https://hooks.example.com/...", "https://hooks.example.com/..."],
  keepSavedUrl: ["留空则沿用已保存地址：{0}", "Leave blank to keep saved URL: {0}"],
  feishuSecret: ["飞书加签密钥（可选）", "Feishu signing secret (optional)"],
  optionalSecretPh: ["留空表示不启用或沿用已存密钥", "Leave blank to disable or keep saved secret"],
  clearSecret: ["清除已存密钥", "Clear saved secret"],
  tgToken: ["Bot Token", "Bot Token"], tgChat: ["Chat ID", "Chat ID"],
  smsHmacFormat: ["HMAC-JSON 签名网关 (hmac-json)", "HMAC-JSON signed gateway (hmac-json)"],
  smsHmacSecretPh: ["留空沿用已存密钥，输入即轮换", "Leave blank to keep the saved secret; enter a value to rotate it"],
  smsHmacSecret: ["Secret（签名密钥）", "Secret (signing key)"],
  smsHmacBody: ["JSON 对象模板（必填，支持 {{message}} / {{node}} / {{severity}} / {{rule}} / {{ip}}）", "JSON object template (required; supports {{message}} / {{node}} / {{severity}} / {{rule}} / {{ip}})"],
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
const rules = new Map(Object.entries({SQLI:["SQL 注入","SQL injection"],RCE:["远程代码执行","Remote code execution"],SCAN_SWARM:["多源扫描聚集","Multi-source scan swarm"],ADMIN_BRUTE:["后台爆破","Admin brute force"],SSH_BRUTE:["SSH 爆破","SSH brute force"],SSH_UNKNOWN_KEY:["未知 SSH 密钥","Unknown SSH key"],SSH_PASSWORD_LOGIN:["密码登录告警","SSH password login"],SSH_KEY_ADDED:["新增 SSH 公钥","SSH key added"],WEBSHELL_DROP:["疑似木马落地","Possible web shell"],SCAN_404:["高频扫描","High-frequency scanning"],SENSITIVE_PROBE:["敏感路径探测","Sensitive path probe"],NODE_OFFLINE:["节点离线","Node offline"],BAN_FUSE:["封禁熔断","Ban fuse"],HUB_ALLOWLIST_INVALID:["白名单同步异常","Hub allowlist invalid"]}));
const actions = new Map(Object.entries({LOGIN_SUCCESS:["登录成功","Login succeeded"],LOGIN_FAIL:["登录失败","Login failed"],LOGIN_LOCKED:["触发防爆破锁定","Login lockout"],LOGOUT:["退出登录","Sign out"],OVERVIEW_VIEW:["查看看台","View dashboard"],RETENTION_UPDATED:["修改日志清理策略","Update retention policy"],MANUAL_CLEANUP:["手动执行日志清理","Run manual cleanup"],NOTIFY_CHANNEL_CREATED:["新增通知渠道","Create notification channel"],NOTIFY_CHANNEL_UPDATED:["修改通知渠道","Update notification channel"],NOTIFY_CHANNEL_DELETED:["删除通知渠道","Delete notification channel"],NOTIFY_TEST:["测试通知渠道","Test notification channel"],GROUP_CREATED:["新建节点分组","Create node group"],GROUP_UPDATED:["重命名节点分组","Rename node group"],GROUP_DELETED:["删除节点分组","Delete node group"],NODE_GROUP_ASSIGNED:["分配节点分组","Assign node group"],ALERT_STATUS_UPDATED:["更新告警处置状态","Update alert status"],TRIAGE_POLICY_UPDATED:["修改告警自动处置策略","Update auto-disposition policy"],AUTO_TRIAGE_P0_CLOSED:["自动策略结单 P0 告警","Auto-disposition closed P0 alert"],AI_SETTINGS_UPDATED:["修改 AI 研判策略","Update AI policy"],AI_PROVIDER_CREATED:["新增 AI 渠道","Create AI provider"],AI_PROVIDER_UPDATED:["修改 AI 渠道","Update AI provider"],AI_PROVIDER_DELETED:["删除 AI 渠道","Delete AI provider"],AI_PROVIDER_TESTED:["测试 AI 渠道","Test AI provider"],ALERT_AI_ANALYZED:["执行告警 AI 研判","Run AI alert triage"],ALERT_AI_AUTO_HANDLED:["AI 自动消掉低危告警","AI auto-dismiss low-risk alert"],ALERT_AI_BATCH_ANALYZED:["批量 AI 告警研判","Batch AI alert triage"],REMOTE_BAN_REQUESTED:["看台下发远程封禁","Remote ban queued"],REMOTE_UNBAN_REQUESTED:["看台下发远程解封","Remote unban queued"],REMOTE_ACTION_ACK:["节点回执远程指令","Remote action ack"],CLI_BAN:["命令行封禁","CLI ban"],CLI_UNBAN:["命令行解封","CLI unban"],CLI_CLEANUP:["命令行清理","CLI cleanup"]}));
const resolutionCopyKey = {blocked_ip:"resBlockedIp",blocked_scan:"resBlockedScan",verified_safe:"resVerifiedSafe",normal_deploy:"resNormalDeploy",false_positive:"resFalsePositive",other:"resOther"};
const statusCopyKey = {open:"stOpen",investigating:"stInvestigating",resolved:"stResolved",ignored:"stIgnored"};
const statusTone = {open:"warn",investigating:"info",resolved:"ok",ignored:"neutral"};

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
  triageSettings:"/api/v1/settings/triage",
  notifications:"/api/v1/settings/notifications",
  groups:"/api/v1/settings/groups", groupAssign:"/api/v1/settings/groups/assign",
  allowlist:"/api/v1/settings/allowlist",
  alertStatus:"/api/v1/alerts/status", alertAnalyzeBatch:"/api/v1/alerts/analyze-batch",
  aiSettings:"/api/v1/settings/ai", aiProviders:"/api/v1/settings/ai/providers", aiModels:"/api/v1/settings/ai/models"
};
const aiPresetList = [
  { key:"deepseek",   label:["DeepSeek","DeepSeek"],         desc:["性价比高 · 中文强","Fast & cost-effective"], tag:"OpenAI",    protocol:"openai",    url:"https://api.deepseek.com/v1",                       models:["deepseek-chat","deepseek-reasoner"] },
  { key:"openai",     label:["OpenAI","OpenAI"],             desc:["官方 GPT 系列","Official GPT models"],       tag:"OpenAI",    protocol:"openai",    url:"https://api.openai.com/v1",                         models:["gpt-4o-mini","gpt-4.1-mini","gpt-4.1"] },
  { key:"qwen",       label:["通义千问","Qwen"],              desc:["阿里云百炼接口","Alibaba DashScope"],        tag:"OpenAI",    protocol:"openai",    url:"https://dashscope.aliyuncs.com/compatible-mode/v1", models:["qwen-plus","qwen-turbo","qwen-max"] },
  { key:"zhipu",      label:["智谱 GLM","Zhipu GLM"],         desc:["免费/低价 Flash","Fast GLM series"],         tag:"OpenAI",    protocol:"openai",    url:"https://open.bigmodel.cn/api/paas/v4",              models:["glm-4-flash","glm-4-plus"] },
  { key:"anthropic",  label:["Claude","Claude"],             desc:["Anthropic 官方","Anthropic native"],         tag:"Anthropic", protocol:"anthropic", url:"https://api.anthropic.com/v1",                      models:["claude-3-5-haiku-latest","claude-sonnet-4-20250514"] },
  { key:"gemini",     label:["Gemini","Gemini"],             desc:["Google 官方接口","Google native"],           tag:"Gemini",    protocol:"gemini",    url:"https://generativelanguage.googleapis.com/v1beta",  models:["gemini-2.0-flash","gemini-2.5-flash"] },
  { key:"openrouter", label:["OpenRouter","OpenRouter"],     desc:["一站式聚合网关","Multi-model router"],       tag:"OpenAI",    protocol:"openai",    url:"https://openrouter.ai/api/v1",                      models:["openai/gpt-4o-mini","deepseek/deepseek-chat"] },
  { key:"ollama",     label:["本地 Ollama","Local Ollama"],   desc:["本机私有部署免 Key","Local / self-hosted"],   tag:"Local",     protocol:"openai",    url:"http://127.0.0.1:11434/v1",                         models:["qwen2.5:7b","llama3.1:8b"] },
  { key:"custom",     label:["自定义接口","Custom"],          desc:["任意兼容网关/中转","Any compatible proxy"],  tag:"Custom",    protocol:"openai",    url:"",                                                  models:[] },
];
const aiPresets = Object.fromEntries(aiPresetList.map(p => [p.key, p]));
const verdictMeta = {
  true_positive:         ["verdictTrue",       "danger"],
  routine_noise:         ["verdictRoutine",    "ok"],
  likely_false_positive: ["verdictFalse",      "ok"],
  suspicious:            ["verdictSuspicious", "warn"],
  needs_review:          ["verdictReview",     "info"],
};
const confidenceKey = { high:"confHigh", medium:"confMed", low:"confLow" };
function formatHttpErrorDetail(status, contentType, rawText) {
  const text = (rawText || "").trim();
  const isHtml = /text\/html/i.test(contentType || "") || /^\s*(<!doctype\s+html|<html\b|<head\b|<body\b)/i.test(text);
  if (isHtml) {
    if (status === 504) return t("httpErr504");
    if (status === 502 || status === 503) return t("httpErrGateway", status);
    if (status === 413) return t("httpErr413");
    const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(text) || /<h1[^>]*>([\s\S]*?)<\/h1>/i.exec(text);
    const title = m ? m[1].replace(/\s+/g, " ").trim().slice(0, 120) : "";
    return title ? `HTTP ${status}: ${title}` : `HTTP ${status}`;
  }
  if (!text) return `HTTP ${status}`;
  if (text.startsWith("{")) {
    try {
      const parsed = JSON.parse(text);
      const msg = typeof parsed?.error === "string" ? parsed.error : typeof parsed?.error?.message === "string" ? parsed.error.message : typeof parsed?.message === "string" ? parsed.message : "";
      if (msg.trim()) return msg.trim().slice(0, 220);
    } catch {}
  }
  const compact = text.replace(/\s+/g, " ").trim();
  return compact.length > 220 ? compact.slice(0, 220) + "…" : compact;
}
async function request(path,{method="GET",body,signal}={}) {
  const headers={}; if(method!=="GET")headers["X-VPSGuard-Action"]="1"; if(body!==undefined)headers["Content-Type"]="application/json";
  const res=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:"same-origin",cache:"no-store",signal});
  if(!res.ok){const retry=res.headers.get("Retry-After");const seconds=retry===null?0:/^\d+$/.test(retry)?Number(retry):Math.ceil((Date.parse(retry)-Date.now())/1000);let raw="";try{raw=await res.text();}catch{}const detail=formatHttpErrorDetail(res.status,res.headers.get("Content-Type")||"",raw);throw Object.assign(new Error(detail||`HTTP ${res.status}`),{status:res.status,seconds,detail});}
  return [api.login,api.logout].includes(path)?null:res.json();
}

let session, overview, audit, retention, notificationsData, aiData, updated, refreshRequest, panelRequest;
let activeTab="nodes", retentionDirty=false, triageDirty=false, triageData=null, writing=false, signingOut=false, loginBusy=false, lockUntil=0, editingChannelId=null, editingAIProviderId=null;
let aiSelectedPreset="deepseek", aiFormOpen=false, aiSelectedLang="zh-CN", aiEndpointExpanded=false, aiFetchedModels=[], aiModelsStatus=null, aiBatchProgressText="";
let selectedGroup="__all__", groupMgrOpen=false, renamingGroupId=null;
let hideScanNoise=true;
let alertStatusFilter="pending"; // "pending" | "investigating" | "resolved" | "ignored" | "all"
let resolveModalState=null, banModalState=null; // { nodeId, nodeLabel, ip, ttl, reason }
let nodeQuerySelectedId="", nodeQueryFetchedId="", nodeQueryData=null, nodeQueryLoading=false, nodeQueryRequest=null;
let nodeQueryView="alerts", nodeQuerySev="", nodeQueryStatus="", nodeQueryKind="all";
let nodeQueryMobileOpen=false, nodeQueryConfirmUnbanIp="", nodeQuerySearchTimer=null, nodeQueryServerFiltered=false;
let sessionGen=0;
const selectedNodeIDs = new Set();
const selectedAlertIDs = new Set();
const notices = new Map();

function renderNotice(id){const el=$(id),state=notices.get(id);if(!el)return;el.hidden=!state;el.textContent=state?t(state.key,...state.args.map(a=>typeof a==="function"?a():a)):"";if(state)el.className=`notice ${state.tone}`;}
function notice(id,key,tone="danger",...args){if(key)notices.set(id,{key,tone,args});else notices.delete(id);renderNotice(id);}
function element(tag,text,cls){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;if(cls)el.className=cls;return el;}
function timestamp(value,isRelative=false){const el=element("time",isRelative?relative(value):date(value),"timestamp");el.dateTime=value;if(isRelative)el.title=date(value);return el;}
const pill=(text,tone)=>element("span",text,`pill ${tone}`),mono=text=>element("span",text||"—","mono");
function formatIPGeo(ip){
  if(!ip)return null;
  const g=overview?.ip_geo?.[ip]??nodeQueryData?.ip_geo?.[ip];
  if(!g)return null;
  if(g.private)return {loc:t("ipPrivate"),isp:"",asn:"",country_code:"",summary:t("ipPrivate")};
  const parts=[];
  for(const raw of [g.country||g.country_code,g.region,g.city]){
    const s=(raw||"").trim();
    if(!s)continue;
    if(parts.length&&parts[parts.length-1].toLowerCase()===s.toLowerCase())continue;
    parts.push(s);
  }
  const loc=parts.join(" · ");
  const isp=(g.isp||"").trim();
  const asn=(g.asn||"").trim();
  const summary=[loc,isp].filter(Boolean).join(" · ");
  if(!summary)return null;
  return {loc,isp,asn,country_code:g.country_code||"",summary};
}
function ipCell(ip){
  if(!ip)return mono("—");
  const wrap=element("div",undefined,"ip-cell");
  wrap.append(element("span",ip,"mono ip-addr"));
  const geo=formatIPGeo(ip);
  if(geo){
    if(geo.loc)wrap.append(element("span",geo.loc,"ip-geo-loc"));
    if(geo.isp){
      const tag=element("span",geo.isp,"ip-geo-isp");
      tag.title=geo.asn?`${geo.isp} (${geo.asn})`:geo.isp;
      wrap.append(tag);
    }
  }
  return wrap;
}
function stacked(title,subtitle){const el=element("span");el.append(element("strong",title));if(subtitle)el.append(element("span",subtitle,"sub mono"));return el;}
function nodeJumpButton(nodeObj, fallbackId, subText){
  const nodeId=nodeObj?.node_id||fallbackId;
  const label=nodeObj?nodeText(nodeObj):nodeId;
  const btn=element("button",undefined,"node-link-btn");
  btn.type="button";
  btn.title=t("nqOpenNodeTip",label);
  btn.append(stacked(label,subText));
  const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");
  svg.setAttribute("viewBox","0 0 24 24");svg.setAttribute("width","14");svg.setAttribute("height","14");
  svg.setAttribute("fill","none");svg.setAttribute("stroke","currentColor");svg.setAttribute("stroke-width","2");
  svg.setAttribute("stroke-linecap","round");svg.setAttribute("stroke-linejoin","round");
  svg.setAttribute("aria-hidden","true");svg.setAttribute("class","node-link-arrow");
  const path=document.createElementNS("http://www.w3.org/2000/svg","path");
  path.setAttribute("d","m9 6 6 6-6 6");
  svg.append(path);
  btn.append(svg);
  btn.addEventListener("click",()=>openNodeQuery(nodeId));
  return btn;
}
function named(names,code){return names.has(code)?stacked(names.get(code)[localeIndex()],code):mono(code);}
function table(id,heading,columns,rows,empty){const root=$(id),scroll=element("div",undefined,"table-scroll");scroll.tabIndex=0;scroll.setAttribute("role","region");scroll.setAttribute("aria-label",t(heading));const grid=element("table"),header=grid.createTHead().insertRow();for(const column of columns){const th=element("th",t(column));th.scope="col";header.append(th);}const body=grid.createTBody();if(!rows.length){const cell=body.insertRow().insertCell();cell.colSpan=columns.length;cell.className="empty";cell.textContent=t(empty);}for(const row of rows){const tr=body.insertRow();for(const item of row)tr.insertCell().append(item instanceof Node?item:item||"—");}scroll.append(grid);const old=root.firstElementChild,position=old?.scrollLeft??0,focused=document.activeElement===old;root.replaceChildren(scroll);scroll.scrollLeft=position;if(focused&&!root.closest("[hidden]"))scroll.focus({preventScroll:true});}
function nodeText(node){return node.alias||node.node_id;}
function canWriteAdmin(){return Boolean(session?.password_login_enabled && session?.auth_method==="password");}
function alertStatusOf(ev){return ev.status||"open";}
function isPendingAlert(ev){const st=alertStatusOf(ev);return st==="open"||st==="investigating";}
function ruleLabel(code){return rules.has(code)?rules.get(code)[localeIndex()]:code;}
function eventMessage(event){
  if(event.rule==="HUB_ALLOWLIST_INVALID"){
    return [
      "探针缺少可用的中控白名单，已暂停新增实际封禁。请检查探针与中控的连接和同步日志。同步成功后会恢复。",
      "The probe has no usable Hub allowlist and has paused new live bans. Check the connection to the Hub and the sync logs. Live bans resume after a verified sync."
    ][localeIndex()];
  }
  return event.message;
}
function resolutionLabel(code){return code&&resolutionCopyKey[code]?t(resolutionCopyKey[code]):"";}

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
  for(const g of managedGroups){
    const key=`id:${g.id}`;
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
      selectedAlertIDs.clear();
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
    opts.push(new Option(t("agentReported",currentNode.group),`__agent__:${currentNode.group}`));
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
    tdNode.append(nodeJumpButton(n,n.node_id,n.alias&&n.alias!==n.node_id?n.node_id:""));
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
    const tdStatus=tr.insertCell();
    const stWrap=element("div",undefined,"status-cell-head");
    stWrap.append(pill(t(n.online?"online":"offline"),n.online?"ok":"warn"));
    if(n.supports_commands&&n.dry_run!==undefined){
      stWrap.append(pill(t(n.dry_run?"modeDryRun":"modeLive"),n.dry_run?"neutral":"ok"));
    }
    tdStatus.append(stWrap);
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

/* Alert resolution helpers & modal */
function openResolveDialog(targetEvents, defaultStatus="resolved"){
  if(!targetEvents.length)return;
  const hasP0=targetEvents.some(e=>e.severity==="P0");
  const single=targetEvents.length===1?targetEvents[0]:null;
  resolveModalState={
    eventIds: targetEvents.map(e=>e.id),
    hasP0,
    targetStatus: defaultStatus,
    resolution: single?.resolution||"",
    events: targetEvents,
  };
  const byID=new Map((overview?.nodes??[]).map(n=>[n.node_id,n]));
  if(single){
    const n=byID.get(single.node_id);
    const geo=formatIPGeo(single.target_ip);
    const ipPart=single.target_ip?` · ${single.target_ip}${geo?.summary?`（${geo.summary}）`:""}`:"";
    $("rd-summary").textContent=t("resolveSingleSummary",single.severity,ruleLabel(single.rule),n?nodeText(n):single.node_id,ipPart);
  }else{
    const p0n=targetEvents.filter(e=>e.severity==="P0").length;
    $("rd-summary").textContent=t("resolveBatchSummary",number(targetEvents.length),number(p0n));
  }
  $("rd-p0-hint").hidden=!hasP0;
  $("rd-error").hidden=true;
  $("rd-note").value=single?.note||"";
  syncResolveDialogPills();
  renderResolveDialogAI();
  const dlg=$("resolve-dialog");
  if(!dlg.open)dlg.showModal();
}

function renderResolveDialogAI(){
  const box=$("rd-ai-box"), body=$("rd-ai-content"), runBtn=$("rd-ai-run"), applyBtn=$("rd-ai-apply");
  const single=resolveModalState?.events?.length===1?resolveModalState.events[0]:null;
  const aiAvailable=Boolean(overview?.ai_ready||single?.ai);
  if(!single||!single.id||!aiAvailable){box.hidden=true;return;}
  box.hidden=false;
  const tr=single.ai;
  runBtn.hidden=!overview?.ai_ready;
  runBtn.textContent=tr?t("rerunAiTriage"):t("runAiTriage");
  applyBtn.hidden=!tr;
  if(!tr){
    body.replaceChildren(element("span",t("aiNotRunYet"),"muted"));
    return;
  }
  const [vKey,vTone]=verdictMeta[tr.verdict]??["verdictReview","info"];
  const head=element("div",undefined,"ai-inline-head");
  head.append(
    pill(t(vKey),vTone),
    pill(t(confidenceKey[tr.confidence]??"confMed"),"neutral"),
    mono(`${tr.provider_name||""}${tr.model?` · ${tr.model}`:""}`)
  );
  const resolution=resolutionLabel(tr.suggested_res);
  if(resolution)head.append(pill(resolution,"info"));
  const nodes=[head,element("div",tr.summary)];
  if(tr.steps?.length){
    const ul=element("ul",undefined,"ai-steps");
    for(const st of tr.steps)ul.append(element("li",st));
    nodes.push(ul);
  }
  body.replaceChildren(...nodes);
}

async function runSingleAlertAI(ev, btn, force=false, inDialog=false){
  if(writing||!ev?.id)return;
  writing=true;
  const origText=btn?.textContent;
  if(btn){btn.disabled=true;btn.textContent=t("aiRunning");}
  if(inDialog){$("rd-error").hidden=true;}else notice(activeTab==="node-query"?"node-query-message":"alerts-message");
  try{
    const res=await request(`/api/v1/alerts/${encodeURIComponent(ev.id)}/analyze`,{method:"POST",body:{force}});
    await refreshOverview();
    if(res?.triage){
      ev.ai=res.triage;
      if(resolveModalState?.events?.length===1&&resolveModalState.events[0].id===ev.id){
        resolveModalState.events[0].ai=res.triage;
        renderResolveDialogAI();
      }
    }
  }catch(e){
    if(inDialog){
      $("rd-error").hidden=false;
      $("rd-error").textContent=t("aiAnalyzeErr",e.detail||e.message);
    }else{
      notice(activeTab==="node-query"?"node-query-message":"alerts-message","aiAnalyzeErr","danger",e.detail||e.message);
    }
  }finally{
    writing=false;
    if(btn){btn.disabled=false;btn.textContent=origText;}
  }
}

function syncResolveDialogPills(){
  if(!resolveModalState)return;
  for(const btn of document.querySelectorAll("#rd-status-group .choice-pill")){
    btn.setAttribute("aria-pressed",String(btn.dataset.status===resolveModalState.targetStatus));
  }
  for(const btn of document.querySelectorAll("#rd-res-group .choice-pill")){
    btn.setAttribute("aria-pressed",String(btn.dataset.res===resolveModalState.resolution));
  }
}

async function submitAlertStatus(payload, triggerBtn, feedbackNoticeId="alerts-message"){
  if(writing)return false;
  writing=true;
  if(triggerBtn)triggerBtn.disabled=true;
  notice(feedbackNoticeId);
  try{
    const res=await request(api.alertStatus,{method:"PUT",body:payload});
    selectedAlertIDs.clear();
    await refreshOverview();
    const updatedN=res?.updated??0, skippedP0=res?.skipped_p0??0;
    if(skippedP0>0){
      notice(feedbackNoticeId,"alertUpdatedSkipP0","info",number(updatedN),number(skippedP0));
    }else if(updatedN>0){
      const label=t(statusCopyKey[payload.status]??"stResolved");
      notice(feedbackNoticeId,"alertUpdatedOk","ok",number(updatedN),label);
    }
    return true;
  }catch(e){
    notice(feedbackNoticeId,"alertUpdateErr","danger",e.detail||e.message);
    return false;
  }finally{
    writing=false;
    if(triggerBtn)triggerBtn.disabled=false;
  }
}

function renderPreviewFeed(pendingEvents, totalHandled, byID, emptyKey){
  const root=$("preview-feed");
  const badge=$("preview-pending-badge");
  badge.hidden=!overview;
  badge.textContent=number(pendingEvents.length);
  const top5=pendingEvents.slice(0,5);
  if(!top5.length){
    if(overview&&totalHandled>0){
      const wrap=element("div",undefined,"empty-action");
      wrap.append(element("span",t("noPendingAlerts")));
      const btn=element("button",t("viewHandled"));btn.type="button";
      btn.addEventListener("click",()=>{alertStatusFilter="resolved";$("tab-alerts").click();});
      wrap.append(btn);
      root.replaceChildren(wrap);
    }else{
      root.replaceChildren(element("div",t(emptyKey),"empty"));
    }
    return;
  }
  const writable=canWriteAdmin();
  const list=element("div",undefined,"alert-feed");
  for(const e of top5){
    const st=alertStatusOf(e);
    const card=element("article",undefined,"alert-item");
    const head=element("div",undefined,"alert-item-head");
    const left=element("div",undefined,"alert-item-left");
    left.append(
      pill(e.severity,{P0:"danger",P1:"warn",P2:"info"}[e.severity]??"neutral"),
      element("span",ruleLabel(e.rule),"alert-item-rule")
    );
    if(st==="investigating")left.append(pill(t("stInvestigating"),"info"));
    head.append(left,timestamp(e.at,true));
    const meta=element("div",undefined,"alert-item-meta");
    const n=byID.get(e.node_id);
    meta.append(element("span",n?nodeText(n):e.node_id));
    if(selectedGroup==="__all__"&&n?.group)meta.append(pill(n.group,"neutral"));
    if(e.target_ip){
      meta.append(mono(e.target_ip));
      const geo=formatIPGeo(e.target_ip);
      if(geo?.summary)meta.append(element("span",geo.summary,"ip-geo-inline"));
    }
    card.append(head,meta);
    const msg=eventMessage(e);
    if(msg)card.append(element("div",msg,"alert-item-msg"));
    if(writable&&e.id){
      const ops=element("div",undefined,"alert-item-actions");
      if(e.severity==="P0"){
        const bRes=element("button",t("btnHandle"),"primary");bRes.type="button";
        bRes.addEventListener("click",()=>openResolveDialog([e],"resolved"));
        ops.append(bRes);
        if(st!=="investigating"){
          const bInv=element("button",t("markInvestigating"));bInv.type="button";
          bInv.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"investigating"},bInv,"dashboard-message"));
          ops.append(bInv);
        }
      }else{
        const bDone=element("button",t("markResolved"));bDone.type="button";
        bDone.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"resolved",resolution:e.severity==="P2"?"normal_deploy":""},bDone,"dashboard-message"));
        const bIgn=element("button",t("markIgnored"));bIgn.type="button";
        bIgn.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"ignored",resolution:"false_positive"},bIgn,"dashboard-message"));
        ops.append(bDone,bIgn);
        if(st!=="investigating"){
          const bInv=element("button",t("markInvestigating"));bInv.type="button";
          bInv.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"investigating"},bInv,"dashboard-message"));
          ops.append(bInv);
        }
      }
      card.append(ops);
    }
    list.append(card);
  }
  root.replaceChildren(list);
}

function renderAlertsSeveritySummary(scopedEvents, scopedNodes){
  const root=$("sev-summary");
  const curSev=$("severity").value;
  const writable=canWriteAdmin();
  const defs=[
    {sev:"P0",tone:"danger",titleKey:"sevP0Title"},
    {sev:"P1",tone:"warn",titleKey:"sevP1Title"},
    {sev:"P2",tone:"info",titleKey:"sevP2Title"},
  ];
  const cards=defs.map(({sev,tone,titleKey})=>{
    const ofSev=scopedEvents.filter(e=>e.severity===sev);
    const pendingN=ofSev.filter(isPendingAlert).length;
    const invN=ofSev.filter(e=>alertStatusOf(e)==="investigating").length;
    const resN=ofSev.filter(e=>alertStatusOf(e)==="resolved").length;
    const ignN=ofSev.filter(e=>alertStatusOf(e)==="ignored").length;

    const card=element("div",undefined,"sev-card");
    card.dataset.active=String(curSev===sev);
    card.tabIndex=0;card.setAttribute("role","button");
    const toggleSev=()=>{
      $("severity").value=curSev===sev?"":sev;
      selectedAlertIDs.clear();
      renderOverview();
    };
    card.addEventListener("click",toggleSev);
    card.addEventListener("keydown",ev=>{if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();toggleSev();}});

    const head=element("div",undefined,"sev-card-head");
    const title=element("div",undefined,"sev-card-title");
    title.append(pill(sev,tone),element("span",t(titleKey)));
    head.append(title);
    if(sev==="P2"&&writable&&pendingN>0){
      const btn=element("button",t("confirmAllP2Btn",number(pendingN)),"sev-quick-btn");
      btn.type="button";
      btn.addEventListener("click",ev=>{
        ev.stopPropagation();
        if(!window.confirm(t("confirmAllP2Prompt",number(pendingN))))return;
        const filter={severities:["P2"],current_statuses:["open","investigating"]};
        if(selectedGroup!=="__all__")filter.node_ids=scopedNodes.map(n=>n.node_id);
        submitAlertStatus({filter,status:"resolved",resolution:"normal_deploy"},btn,"alerts-message");
      });
      head.append(btn);
    }

    const body=element("div",undefined,"sev-card-body");
    const pendingWrap=element("span",undefined,"sev-card-pending");
    pendingWrap.append(element("strong",number(pendingN)),element("span",t("pendingUnit"),"muted"));
    const meta=element("span",t("sevMetaStats",number(invN),number(resN),number(ignN)),"sev-card-meta");
    body.append(pendingWrap,meta);
    card.append(head,body);
    return card;
  });
  root.replaceChildren(...cards);
}

function renderAlertsStatusBar(scopedEvents, filteredEvents, scopedNodes){
  const counts={
    pending: scopedEvents.filter(isPendingAlert).length,
    investigating: scopedEvents.filter(e=>alertStatusOf(e)==="investigating").length,
    resolved: scopedEvents.filter(e=>alertStatusOf(e)==="resolved").length,
    ignored: scopedEvents.filter(e=>alertStatusOf(e)==="ignored").length,
    all: scopedEvents.length,
  };
  const defs=[
    ["pending","stPending"],
    ["investigating","stInvestigating"],
    ["resolved","stResolved"],
    ["ignored","stIgnored"],
    ["all","all"],
  ];
  const pillsWrap=$("alert-status-pills");
  pillsWrap.replaceChildren(...defs.map(([key,labelKey])=>{
    const btn=element("button",undefined,"group-pill");
    btn.type="button";
    btn.setAttribute("aria-pressed",String(alertStatusFilter===key));
    btn.append(element("span",t(labelKey)),element("span",number(counts[key]),"group-pill-count"));
    btn.addEventListener("click",()=>{
      if(alertStatusFilter===key)return;
      alertStatusFilter=key;
      selectedAlertIDs.clear();
      renderOverview();
    });
    return btn;
  }));

  const aiBatchBtn=$("ai-batch-btn");
  const writable=canWriteAdmin();
  const pendingToAnalyze=filteredEvents.filter(e=>isPendingAlert(e)&&!e.ai);
  if(aiBatchProgressText){
    aiBatchBtn.hidden=false;
    aiBatchBtn.disabled=true;
    aiBatchBtn.textContent=aiBatchProgressText;
    aiBatchBtn.onclick=null;
  }else if(writable&&overview?.ai_ready&&(alertStatusFilter==="pending"||alertStatusFilter==="investigating")&&pendingToAnalyze.length>0){
    const batchN=Math.min(10, pendingToAnalyze.length);
    aiBatchBtn.hidden=false;
    aiBatchBtn.disabled=false;
    aiBatchBtn.textContent=t("aiBatchBtn",number(batchN));
    aiBatchBtn.onclick=()=>runBatchAlertAI(scopedNodes, pendingToAnalyze.slice(0, batchN), aiBatchBtn);
  }else{
    aiBatchBtn.hidden=true;
    aiBatchBtn.disabled=false;
    aiBatchBtn.onclick=null;
  }

  const resolveBtn=$("resolve-filtered-btn");
  const resolvableP12=filteredEvents.filter(e=>isPendingAlert(e)&&e.severity!=="P0");
  if(writable&&(alertStatusFilter==="pending"||alertStatusFilter==="investigating")&&resolvableP12.length>0){
    resolveBtn.hidden=false;
    resolveBtn.textContent=t("resolveFilteredBtn",number(resolvableP12.length));
    resolveBtn.onclick=()=>{
      if(!window.confirm(t("resolveFilteredConfirm",number(resolvableP12.length))))return;
      submitAlertStatus({event_ids:resolvableP12.map(e=>e.id),status:"resolved"},resolveBtn,"alerts-message");
    };
  }else{
    resolveBtn.hidden=true;
    resolveBtn.onclick=null;
  }
}

function renderAlertBatchBar(visibleEvents){
  const bar=$("alert-batch-bar"), writable=canWriteAdmin();
  const visibleMap=new Map(visibleEvents.filter(e=>e.id).map(e=>[e.id,e]));
  for(const id of [...selectedAlertIDs]){if(!visibleMap.has(id))selectedAlertIDs.delete(id);}
  if(!writable||selectedAlertIDs.size===0){bar.hidden=true;return;}
  bar.hidden=false;
  const chosen=[...selectedAlertIDs].map(id=>visibleMap.get(id)).filter(Boolean);
  const p0n=chosen.filter(e=>e.severity==="P0").length;
  const hasClosed=chosen.some(e=>!isPendingAlert(e));
  $("alert-batch-count").textContent=p0n>0?t("selectedAlertsP0",number(chosen.length),number(p0n)):t("selectedAlerts",number(chosen.length));
  $("ab-reopen").hidden=!hasClosed;
}

function renderAlertsTable(visibleEvents, byID, emptyText){
  const root=$("alerts-table");
  const writable=canWriteAdmin();
  const scroll=element("div",undefined,"table-scroll");
  scroll.tabIndex=0;scroll.setAttribute("role","region");scroll.setAttribute("aria-label",t("alerts"));
  const grid=element("table");
  const header=grid.createTHead().insertRow();
  if(writable){
    const thCheck=element("th",undefined,"col-check");thCheck.scope="col";
    const allBox=element("input");allBox.type="checkbox";allBox.setAttribute("aria-label",t("selectAllAlerts"));
    const selectable=visibleEvents.filter(e=>e.id);
    const allSelected=selectable.length>0&&selectable.every(e=>selectedAlertIDs.has(e.id));
    allBox.checked=allSelected;
    allBox.indeterminate=!allSelected&&selectable.some(e=>selectedAlertIDs.has(e.id));
    allBox.disabled=selectable.length===0;
    allBox.addEventListener("change",()=>{
      if(allBox.checked)selectable.forEach(e=>selectedAlertIDs.add(e.id));
      else selectable.forEach(e=>selectedAlertIDs.delete(e.id));
      renderOverview();
    });
    thCheck.append(allBox);
    header.append(thCheck);
  }
  const cols=["time","severity","rule","node","source","details","colDisposition"];
  if(writable)cols.push("colOps");
  for(const col of cols){
    const th=element("th",t(col));th.scope="col";header.append(th);
  }
  const body=grid.createTBody();
  if(!visibleEvents.length){
    const cell=body.insertRow().insertCell();
    cell.colSpan=cols.length+(writable?1:0);
    cell.className="empty";
    cell.textContent=emptyText;
  }
  for(const e of visibleEvents){
    const st=alertStatusOf(e);
    const tr=body.insertRow();
    if(writable){
      const tdCheck=tr.insertCell();tdCheck.className="col-check";
      const box=element("input");box.type="checkbox";box.disabled=!e.id;box.checked=Boolean(e.id&&selectedAlertIDs.has(e.id));
      box.setAttribute("aria-label",t("selectAlert",ruleLabel(e.rule)));
      box.addEventListener("change",()=>{
        if(box.checked)selectedAlertIDs.add(e.id);
        else selectedAlertIDs.delete(e.id);
        renderAlertBatchBar(visibleEvents);
        const hdrBox=grid.querySelector("thead input[type='checkbox']");
        if(hdrBox){
          const selectable=visibleEvents.filter(x=>x.id);
          const allSel=selectable.length>0&&selectable.every(x=>selectedAlertIDs.has(x.id));
          hdrBox.checked=allSel;
          hdrBox.indeterminate=!allSel&&selectable.some(x=>selectedAlertIDs.has(x.id));
        }
      });
      tdCheck.append(box);
    }
    tr.insertCell().append(timestamp(e.at));
    tr.insertCell().append(pill(e.severity,{P0:"danger",P1:"warn",P2:"info"}[e.severity]??"neutral"));
    tr.insertCell().append(named(rules,e.rule));
    const n=byID.get(e.node_id);
    const tdNode=tr.insertCell();tdNode.className="col-node";
    tdNode.append(n?nodeJumpButton(n,e.node_id,n.group||""):mono(e.node_id));
    const tdIP=tr.insertCell();tdIP.className="col-ip";
    tdIP.append(ipCell(e.target_ip));
    const detailCell=element("div");
    detailCell.append(element("div",eventMessage(e)||"—"));
    if(e.evidence&&(e.evidence.path||e.evidence.status||e.evidence.action||e.evidence.deploy_verified||e.evidence.file_owner||e.evidence.uniform_fallback)){
      const evRow=element("div",undefined,"ev-evidence");
      if(e.evidence.status){
        const blocked=[400,403,404,405,410,429,444,451].includes(e.evidence.status);
        const stText=blocked?t("evBlockedDoor",e.evidence.status):t("evHttpStatus",e.evidence.status);
        const fullText=e.evidence.bytes?`${stText} · ${bytes(e.evidence.bytes)}`:stText;
        evRow.append(pill(fullText,blocked?"ok":e.evidence.status>=200&&e.evidence.status<300?"warn":"neutral"));
      }
      if(e.evidence.action==="banned")evRow.append(pill(t("evActBanned"),"ok"));
      else if(e.evidence.action==="dry_run")evRow.append(pill(t("evActDryRun"),"neutral"));
      else if(e.evidence.action==="protected")evRow.append(pill(t("evActProtected"),"info"));
      if(e.evidence.deploy_verified){
        evRow.append(pill(t("evDeployVerified",e.evidence.git_commit||"HEAD",e.evidence.file_owner||"root"),"ok"));
      }else if(e.evidence.file_owner){
        const webOwners=["www","www-data","_www","nginx","apache","apache2","httpd","http","php","php-fpm","caddy","lighttpd","nobody","daemon"];
        evRow.append(pill(t("evFileOwner",e.evidence.file_owner),webOwners.includes(String(e.evidence.file_owner).toLowerCase())?"danger":"neutral"));
      }
      if(e.evidence.uniform_fallback)evRow.append(pill(t("evUniformFallback"),"info"));
      if(e.evidence.path){
        const pText=e.evidence.method?`${e.evidence.method} ${e.evidence.path}`:e.evidence.path;
        evRow.append(element("span",pText,"ev-path"));
      }
      detailCell.append(evRow);
    }
    const latestCmd=e.target_ip?(overview?.commands??[]).find(c=>c.node_id===e.node_id&&c.target_ip===e.target_ip&&c.action==="ban"):null;
    if(latestCmd){
      const cmdTone={pending:"info",applied:"ok",dry_run:"warn",failed:"danger",expired:"neutral"}[latestCmd.status]??"neutral";
      const cmdKey={pending:"cmdStatusPending",applied:"cmdStatusApplied",dry_run:"cmdStatusDryRun",failed:"cmdStatusFailed",expired:"cmdStatusExpired"}[latestCmd.status]??"cmdStatusPending";
      const cmdRow=element("div",undefined,"ev-evidence");
      cmdRow.append(pill(`${t("cmdActionBan")} · ${t(cmdKey)}`,cmdTone));
      if(latestCmd.message)cmdRow.append(element("span",latestCmd.message,"footnote"));
      detailCell.append(cmdRow);
    }
    if(e.ai){
      const [vKey,vTone]=verdictMeta[e.ai.verdict]??["verdictReview","info"];
      const aiCard=element("div",undefined,"ai-inline");
      const aiHead=element("div",undefined,"ai-inline-head");
      aiHead.append(pill(t(vKey),vTone));
      if(e.ai.auto_handled){
        aiHead.append(pill(t("aiAutoHandledPill"),"ok"));
      }else{
        const sugKey=e.ai.suggested_act==="resolved"?"aiSuggestResolve":e.ai.suggested_act==="ignored"?"aiSuggestIgnore":"aiSuggestCheck";
        const sugTone=e.ai.suggested_act==="investigating"?"warn":"info";
        aiHead.append(pill(t(sugKey),sugTone));
      }
      const aiResolution=resolutionLabel(e.ai.suggested_res);
      if(aiResolution)aiHead.append(pill(aiResolution,"info"));
      aiHead.append(element("span",e.ai.model||e.ai.provider_name||"AI","muted mono"));
      aiCard.append(aiHead,element("div",e.ai.summary,"ai-inline-summary"));
      if(e.ai.steps?.length){
        const ol=element("ol",undefined,"ai-inline-steps");
        for(const step of e.ai.steps)ol.append(element("li",step));
        aiCard.append(ol);
      }
      if(writable&&e.id&&isPendingAlert(e)){
        const actRow=element("div",undefined,"ai-inline-actions");
        const actStatus=["resolved","ignored","investigating"].includes(e.ai.suggested_act)?e.ai.suggested_act:"investigating";
        const isP0=e.severity==="P0";
        const acceptLabel=isP0
          ?t("aiAcceptP0Review")
          :(actStatus==="resolved"?t("aiAcceptResolve"):actStatus==="ignored"?t("aiAcceptIgnore"):t("aiAcceptCheck"));
        const bAccept=element("button",acceptLabel,"primary");bAccept.type="button";
        bAccept.addEventListener("click",()=>{
          if(isP0){
            openResolveDialog([e],actStatus);
            resolveModalState.resolution=e.ai.suggested_res;
            $("rd-note").value=(e.ai.summary||"").slice(0,250);
            syncResolveDialogPills();
          }else{
            submitAlertStatus({event_ids:[e.id],status:actStatus,resolution:e.ai.suggested_res,note:`[AI] ${(e.ai.summary||"").slice(0,220)}`},bAccept,"alerts-message");
          }
        });
        actRow.append(bAccept);
        if(overview?.ai_ready){
          const bRerun=element("button",t("rerunAiTriage"));bRerun.type="button";
          bRerun.addEventListener("click",()=>runSingleAlertAI(e,bRerun,true,false));
          actRow.append(bRerun);
        }
        aiCard.append(actRow);
      }
      detailCell.append(aiCard);
    }
    tr.insertCell().append(detailCell);

    const disp=element("div",undefined,"status-cell");
    const dispHead=element("div",undefined,"status-cell-head");
    dispHead.append(pill(t(statusCopyKey[st]??"stOpen"),statusTone[st]??"neutral"));
    const resText=resolutionLabel(e.resolution);
    if(resText)dispHead.append(pill(resText,"neutral"));
    disp.append(dispHead);
    if(e.note)disp.append(element("span",e.note,"status-note"));
    if(e.updated_by||e.updated_at){
      const parts=[];
      if(e.updated_by)parts.push(e.updated_by);
      if(e.updated_at)parts.push(relative(e.updated_at));
      disp.append(element("span",parts.join(" · "),"sub"));
    }
    tr.insertCell().append(disp);

    if(writable){
      const ops=element("div",undefined,"row-actions");
      if(e.id){
        if(isPendingAlert(e)){
          if(e.severity==="P0"){
            const bHandle=element("button",t("btnHandle"),"primary");bHandle.type="button";
            bHandle.addEventListener("click",()=>openResolveDialog([e],"resolved"));
            ops.append(bHandle);
            if(st!=="investigating"){
              const bInv=element("button",t("markInvestigating"));bInv.type="button";
              bInv.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"investigating"},bInv));
              ops.append(bInv);
            }
          }else{
            const bRes=element("button",t("markResolved"));bRes.type="button";
            bRes.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"resolved",resolution:e.severity==="P2"?"normal_deploy":""},bRes));
            const bIgn=element("button",t("markIgnored"));bIgn.type="button";
            bIgn.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"ignored",resolution:"false_positive"},bIgn));
            const bNote=element("button",t("btnHandle"));bNote.type="button";
            bNote.addEventListener("click",()=>openResolveDialog([e],"resolved"));
            ops.append(bRes,bIgn,bNote);
          }
        }else{
          const bReopen=element("button",t("reopenAlert"));bReopen.type="button";
          bReopen.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"open"},bReopen));
          const bEdit=element("button",t("editNote"));bEdit.type="button";
          bEdit.addEventListener("click",()=>openResolveDialog([e],st));
          ops.append(bReopen,bEdit);
        }
        if(overview?.ai_ready&&!e.ai&&isPendingAlert(e)){
          const bAI=element("button",t("runAiTriage"));bAI.type="button";
          bAI.addEventListener("click",()=>runSingleAlertAI(e,bAI,false,false));
          ops.append(bAI);
        }
        if(e.target_ip&&e.node_id){
          const inAllowlist=(overview?.allowlist??[]).some(a=>a.cidr===e.target_ip);
          if(inAllowlist){
            ops.append(pill(t("allowlistedBadge"),"ok"));
          }else{
            const bBan=element("button",t("banIpBtn"),"danger-btn");bBan.type="button";
            bBan.addEventListener("click",()=>openBanDialog(byID.get(e.node_id)||{node_id:e.node_id},e.target_ip,ruleLabel(e.rule)));
            const bAllow=element("button",t("quickAllowBtn"));bAllow.type="button";
            bAllow.addEventListener("click",()=>quickAddAllowlist(e.target_ip,nodeText(byID.get(e.node_id)||{node_id:e.node_id}),bAllow));
            ops.append(bBan,bAllow);
          }
        }
      }else{
        ops.append(mono("—"));
      }
      const tdOps=tr.insertCell();tdOps.className="col-ops";
      tdOps.append(ops);
    }
  }
  scroll.append(grid);
  const old=root.firstElementChild,position=old?.scrollLeft??0,focused=document.activeElement===old;
  root.replaceChildren(scroll);
  scroll.scrollLeft=position;
  if(focused&&!root.closest("[hidden]"))scroll.focus({preventScroll:true});
}

async function runBatchAlertAI(scopedNodes, targetEvents, btn){
  if(writing)return;
  const targetIds=(targetEvents||[]).map(e=>e.id).filter(Boolean).slice(0,10);
  if(!targetIds.length){
    notice("alerts-message","aiBatchNone","info");
    return;
  }
  writing=true;
  btn.disabled=true;
  aiBatchProgressText=t("aiBatchProgress",number(0),number(targetIds.length));
  btn.textContent=aiBatchProgressText;
  notice("alerts-message");

  // Chunk into small groups of 3 (matching Hub's 3 concurrent AI workers) so each
  // HTTP request stays well within typical 60s reverse-proxy timeouts and shows live progress.
  const chunkSize=3;
  const nodeIds=selectedGroup!=="__all__"?scopedNodes.map(n=>n.node_id):null;
  const sev=$("severity").value;
  let totalProcessed=0, totalAutoHandled=0, totalNeedsHuman=0, totalFailed=0;
  let remainingPending=null, budgetReached=false, lastErr="", fatalErr="", attempted=0;
  try{
    for(let i=0;i<targetIds.length;i+=chunkSize){
      const chunk=targetIds.slice(i,i+chunkSize);
      const body={event_ids:chunk,limit:chunk.length,auto_resolve_low_risk:true};
      if(nodeIds)body.node_ids=nodeIds;
      if(sev)body.severities=[sev];
      aiBatchProgressText=t("aiBatchProgress",number(attempted),number(targetIds.length));
      btn.textContent=aiBatchProgressText;
      try{
        const res=await request(api.alertAnalyzeBatch,{method:"POST",body});
        attempted+=chunk.length;
        totalProcessed+=Number(res?.processed??0);
        totalAutoHandled+=Number(res?.auto_handled??0);
        totalNeedsHuman+=Number(res?.needs_human??0);
        totalFailed+=Number(res?.failed??0);
        if(typeof res?.remaining_pending==="number")remainingPending=res.remaining_pending;
        if(res?.error)lastErr=res.error;
        if(res?.budget_reached)budgetReached=true;
        if((res?.processed??0)>0){
          aiBatchProgressText=t("aiBatchProgress",number(attempted),number(targetIds.length));
          try{await refreshOverview();}catch{}
        }
        if(budgetReached)break;
      }catch(e){
        fatalErr=e.detail||e.message||"request failed";
        totalFailed+=chunk.length;
        break;
      }
    }
    try{await refreshOverview();}catch{}
    const rem=remainingPending!==null?remainingPending:0;
    if(fatalErr&&totalProcessed===0){
      notice("alerts-message","aiBatchErr","danger",fatalErr);
    }else if(budgetReached&&totalProcessed>0){
      notice("alerts-message","aiBatchPartialBudget","warn",number(totalProcessed),number(totalAutoHandled),number(totalNeedsHuman),number(rem));
    }else if(budgetReached){
      notice("alerts-message","aiBatchBudgetNote","warn");
    }else if(totalProcessed===0&&totalFailed>0){
      notice("alerts-message","aiBatchErr","danger",lastErr||fatalErr||"HTTP error");
    }else if(totalProcessed>0&&(totalFailed>0||fatalErr)){
      notice("alerts-message","aiBatchPartial","warn",number(totalProcessed),number(totalAutoHandled),number(totalNeedsHuman),number(totalFailed),lastErr||fatalErr||"error",number(rem));
    }else if(totalProcessed===0){
      notice("alerts-message","aiBatchNone","info");
    }else{
      notice("alerts-message","aiBatchDone","ok",number(totalProcessed),number(totalAutoHandled),number(totalNeedsHuman),number(rem));
    }
  }finally{
    aiBatchProgressText="";
    writing=false;
    btn.disabled=false;
    renderOverview();
  }
}

function renderOverview(){
  $("updated").textContent=updated?t("updated",date(updated)):t("pending");
  const {nodes,events,groups}=overview??{nodes:[],events:[],groups:[]};
  const managedGroups=groups??[];
  const filterItems=renderGroupBar(nodes, managedGroups);
  const scoped=filterBySelectedGroup(nodes, events);
  const now=Date.now();
  const byID=new Map(nodes.map(n=>[n.node_id,n]));
  const bansByNode=new Map(scoped.nodes.map(n=>[n.node_id,(n.bans??[]).filter(b=>(b.permanent||Date.parse(b.expires_at)>now)&&!b.dry_run)]));
  const online=scoped.nodes.filter(n=>n.online).length;
  const bans=scoped.nodes.flatMap(n=>(bansByNode.get(n.node_id)??[]).map(ban=>({node:n,ban})));

  const pendingEvents=scoped.events.filter(isPendingAlert);
  const handledCount=scoped.events.length-pendingEvents.length;
  const p0Pending=pendingEvents.filter(e=>e.severity==="P0").length;
  const p1Pending=pendingEvents.filter(e=>e.severity==="P1").length;
  const p2Pending=pendingEvents.filter(e=>e.severity==="P2").length;

  for(const [id,count] of Object.entries({online,offline:scoped.nodes.length-online,alert:pendingEvents.length,ban:bans.length}))
    $(`${id}-count`).textContent=overview?number(count):"—";
  $("kpi-alerts").classList.toggle("clear",Boolean(overview&&pendingEvents.length===0));

  const bd=$("alert-breakdown");
  if(!overview){
    bd.textContent="—";
  }else if(pendingEvents.length===0){
    const wrap=element("span",undefined,"kpi-breakdown");
    wrap.append(element("span",t("allClear"),"kpi-chip"),element("span",t("handledCount",number(handledCount)),"kpi-chip done"));
    bd.replaceChildren(wrap);
  }else{
    const wrap=element("span",undefined,"kpi-breakdown");
    wrap.append(
      element("span",`P0 ${number(p0Pending)}`,p0Pending>0?"kpi-chip p0":"kpi-chip done"),
      element("span",`P1 ${number(p1Pending)}`,p1Pending>0?"kpi-chip p1":"kpi-chip done"),
      element("span",`P2 ${number(p2Pending)}`,p2Pending>0?"kpi-chip p2":"kpi-chip done"),
      element("span",t("handledCount",number(handledCount)),"kpi-chip done")
    );
    bd.replaceChildren(wrap);
  }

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

  const empty=key=>overview?key:refreshRequest?"loading":"unavailable";

  if(activeTab==="nodes"){
    renderBatchBar(scoped.nodes, managedGroups);
    renderNodesTable(scoped.nodes, managedGroups, bansByNode, empty(scopedActive?"noNodesInGroup":"noNodes"));
    renderPreviewFeed(pendingEvents, handledCount, byID, empty("noPendingAlerts"));
  }else if(activeTab==="node-query"){
    renderNodeQuery(scoped.nodes, scoped.events, byID, empty(scopedActive?"noNodesInGroup":"noNodes"));
  }else if(activeTab==="alerts"){
    const windowNote=$("alert-window");
    windowNote.hidden=!events.length;
    windowNote.textContent=events.length?t("alertWindow",number(events.length)):"";
    renderAlertsSeveritySummary(scoped.events, scoped.nodes);
    const select=$("node"),selected=select.value;
    const scopedIDs=scopedActive?scoped.nodes.map(n=>n.node_id):[...byID.keys(),...scoped.events.map(e=>e.node_id).filter(Boolean)];
    const options=[new Option(t("all"),""),...Array.from(new Set(scopedIDs),id=>{const alias=byID.get(id)?.alias;return new Option(alias&&alias!==id?`${alias} · ${id}`:id,id);})];
    if(options.length!==select.options.length||options.some((o,i)=>o.value!==select.options[i].value||o.text!==select.options[i].text)){select.replaceChildren(...options);select.value=options.some(o=>o.value===selected)?selected:"";}
    const keyword=$("keyword").value.trim().toLocaleLowerCase(lang),severity=$("severity").value;
    const filtered=scoped.events.filter(e=>{
      const st=alertStatusOf(e);
      if(alertStatusFilter==="pending"&&!isPendingAlert(e))return false;
      if(alertStatusFilter==="investigating"&&st!=="investigating")return false;
      if(alertStatusFilter==="resolved"&&st!=="resolved")return false;
      if(alertStatusFilter==="ignored"&&st!=="ignored")return false;
      if(severity&&e.severity!==severity)return false;
      if(select.value&&select.value!==e.node_id)return false;
      if(keyword){
        const geo=formatIPGeo(e.target_ip);
        const hay=[e.rule,...(rules.get(e.rule)??[]),e.node_id,byID.get(e.node_id)?.alias,byID.get(e.node_id)?.group,e.target_ip,geo?.loc,geo?.isp,geo?.asn,geo?.country_code,e.message,eventMessage(e),e.note,resolutionLabel(e.resolution)].join(" ").toLocaleLowerCase(lang);
        if(!hay.includes(keyword))return false;
      }
      return true;
    });
    renderAlertsStatusBar(scoped.events, filtered, scoped.nodes);
    const visible=hideScanNoise?filtered.filter(e=>!(
      (e.rule==="SCAN_404"||e.rule==="SENSITIVE_PROBE")&&alertStatusOf(e)==="resolved"&&
      e.updated_by==="system"&&e.severity!=="P0"&&(e.resolution==="blocked_ip"||e.resolution==="blocked_scan")
    )):filtered;
    const hiddenCount=filtered.length-visible.length;
    $("toggle-scan-noise").setAttribute("aria-pressed",String(hideScanNoise));
    const hiddenStatus=$("hidden-scan-noise");
    hiddenStatus.textContent=hiddenCount>0?t("hiddenScanNoise",number(hiddenCount)):"";
    renderAlertBatchBar(visible);
    const emptyKey=scoped.events.length?(alertStatusFilter==="pending"&&!severity&&!select.value&&!keyword?"noPendingAlerts":"noMatches"):"noAlerts";
    renderAlertsTable(visible, byID, t(hiddenCount>0?"allScanNoiseHidden":empty(emptyKey)));
  }else if(activeTab==="bans"){
    const writable=canWriteAdmin();
    const repeatList=overview?.repeat_sources??[];
    $("repeat-sources-section").hidden=!repeatList.length;
    if(repeatList.length){
      const repCols=writable?["ip","colAffectedNodes","colRules","colHits","colLastSeen","colOps"]:["ip","colAffectedNodes","colRules","colHits","colLastSeen"];
      const repRows=repeatList.map(src=>{
        const labels=(src.nodes??[]).map(id=>{const n=byID.get(id);return n&&n.alias&&n.alias!==id?`${n.alias}(${id})`:id;});
        const preview=labels.length>4?`${labels.slice(0,4).join("、")} +${labels.length-4}`:labels.join("、");
        const nodesCell=element("div",undefined,"cell-stack");
        nodesCell.append(pill(`${number(labels.length)} 台`, "danger"), element("span", preview, "footnote"));
        const rulesCell=element("div",undefined,"ev-pills");
        for(const r of (src.rules??[]))rulesCell.append(pill(r,"danger"));
        const row=[ipCell(src.ip),nodesCell,rulesCell,mono(number(src.count??0)),timestamp(src.last_seen,true)];
        if(writable){
          const bFleet=element("button",t("fleetBanBtn"),"danger-btn");bFleet.type="button";
          bFleet.addEventListener("click",()=>queueFleetBan24h(src,bFleet));
          const wrap=element("div",undefined,"row-actions");wrap.append(bFleet);
          row.push(wrap);
        }
        return row;
      });
      table("repeat-sources-table","repeatSourcesTitle",repCols,repRows,"noBans");
    }
    const banCols=writable?["node","group","ip","reason","backend","expires","colOps"]:["node","group","ip","reason","backend","expires"];
    const banRows=bans.map(({node,ban})=>{
      const expCell=ban.permanent?pill(t("banPermanent"),"danger"):timestamp(ban.expires_at);
      const row=[nodeText(node),node.group?pill(node.group,"neutral"):element("span","—","muted"),ipCell(ban.ip),ban.reason,mono(ban.backend),expCell];
      if(writable){
        const bUnban=element("button",t("unbanIpBtn"));bUnban.type="button";
        bUnban.addEventListener("click",()=>queueRemoteUnban(node,ban.ip,bUnban));
        const wrap=element("div",undefined,"row-actions");wrap.append(bUnban);
        row.push(wrap);
      }
      return row;
    });
    table("bans-table","activeBans",banCols,banRows,empty("noBans"));
    const alEntries=overview?.allowlist??[];
    $("allowlist-form").hidden=!writable;
    const alCols=writable?["colCidr","colNote","colAddedBy","colAddedAt","colOps"]:["colCidr","colNote","colAddedBy","colAddedAt"];
    const alRows=alEntries.map(a=>{
      const cidrEl=a.cidr.includes("/")?mono(a.cidr):ipCell(a.cidr);
      const row=[cidrEl,a.note||"—",a.created_by||"—",timestamp(a.created_at,true)];
      if(writable){
        const bDel=element("button",t("allowlistRemoveBtn"),"danger-btn");bDel.type="button";
        bDel.addEventListener("click",()=>deleteAllowlistEntry(a,bDel));
        const wrap=element("div",undefined,"row-actions");wrap.append(bDel);
        row.push(wrap);
      }
      return row;
    });
    table("allowlist-table","allowlistTitle",alCols,alRows,"allowlistEmpty");
    const scopedIDs=new Set(scoped.nodes.map(n=>n.node_id));
    const cmds=(overview?.commands??[]).filter(c=>selectedGroup==="__all__"||scopedIDs.has(c.node_id));
    $("commands-section").hidden=!cmds.length;
    if(cmds.length){
      const cmdRows=cmds.map(c=>{
        const nd=byID.get(c.node_id);
        const tone={pending:"info",applied:"ok",dry_run:"warn",failed:"danger",expired:"neutral"}[c.status]??"neutral";
        const key={pending:"cmdStatusPending",applied:"cmdStatusApplied",dry_run:"cmdStatusDryRun",failed:"cmdStatusFailed",expired:"cmdStatusExpired"}[c.status]??"cmdStatusPending";
        return [
          timestamp(c.created_at,true),
          nd?nodeText(nd):mono(c.node_id),
          pill(t(c.action==="unban"?"cmdActionUnban":"cmdActionBan"),c.action==="ban"?"danger":"info"),
          ipCell(c.target_ip),
          pill(t(key),tone),
          c.message||c.reason||"—"
        ];
      });
      table("commands-table","remoteActionsTitle",["time","node","action","ip","result","details"],cmdRows,"noBans");
    }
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
function renderRetention(){
  if(retention){
    const p=retention.policy,s=retention.stats??{},archives=s.archives_count??0;
    $("security-title").textContent=t("protection");
    $("security-stats").textContent=t("securityLimits",p.security_rotate_mb,p.security_max_total_mb,`${number(archives)} · ${bytes(s.archives_bytes??0)}`);
    $("last-cleanup").textContent=retention.last_cleanup_at? t("cleanupSummary",date(retention.last_cleanup_at),number(retention.last_cleanup_removed??0),bytes(retention.last_cleanup_freed_bytes??0)):t("noCleanup");
    if(!retentionDirty){$("normal-days").value=p.normal_days;$("normal-max").value=p.normal_max_mb;$("interval").value=p.cleanup_interval;}
  }
  const tpForm=$("triage-policy-form");
  if(tpForm&&triageData?.policy){
    tpForm.hidden=false;
    const tp=triageData.policy;
    if(!triageDirty){
      $("tp-scan-noise").checked=Boolean(tp.auto_archive_scan_noise);
      $("tp-verified-deploy").checked=Boolean(tp.auto_archive_verified_deploy);
      $("tp-banned").checked=Boolean(tp.auto_archive_banned);
      $("tp-verified-deploy-p0").checked=Boolean(tp.auto_archive_verified_deploy_p0);
      $("tp-banned-p0").checked=Boolean(tp.auto_resolve_banned_p0);
      $("tp-suppress-blocked-banned-p0").checked=Boolean(tp.auto_suppress_blocked_banned_p0);
    }
    const editable=Boolean(session?.password_login_enabled&&session?.auth_method==="password");
    for(const inp of tpForm.querySelectorAll('input[type="checkbox"]'))inp.disabled=!editable;
    $("tp-submit").hidden=!editable;
  }
}
function channelKind(ch){if(ch.type==="feishu"&&ch.format==="app")return "feishu_app";if(ch.type==="webhook"&&["dingtalk","wecom","slack"].includes(ch.format))return ch.format;return ch.type;}
function channelKindLabel(kind){const map={feishu:"kindFeishu",feishu_app:"kindFeishuApp",dingtalk:"kindDingtalk",wecom:"kindWecom",sms:"kindSms",telegram:"kindTelegram",slack:"kindSlack",webhook:"kindWebhook"};return t(map[kind]??"kindWebhook");}
function canWriteNotifications(){return canWriteAdmin();}
function syncNotifyFormFields(applyDefaults=false){
  const kind=$("nf-kind").value;
  $("nf-url-wrap").hidden=kind==="telegram"||kind==="feishu_app";
  const hmac=kind==="sms"&&$("nf-sms-format").value==="hmac-json";
  $("nf-secret-wrap").hidden=kind!=="feishu"&&!hmac;
  $("nf-clear-secret-wrap").hidden=kind!=="feishu"||!editingChannelId||!$("nf-clear-secret-wrap").dataset.secretSet;
  $("nf-secret").dataset.placeholder=hmac?"smsHmacSecretPh":"optionalSecretPh";
  $("nf-secret").placeholder=t($("nf-secret").dataset.placeholder);
  const secretLabel=document.querySelector('label[for="nf-secret"]');
  secretLabel.dataset.t=hmac?"smsHmacSecret":"feishuSecret";secretLabel.textContent=t(secretLabel.dataset.t);
  const bodyLabel=$("nf-sms-body").previousElementSibling;
  bodyLabel.dataset.t=hmac?"smsHmacBody":"smsBody";bodyLabel.textContent=t(bodyLabel.dataset.t);
  $("nf-sms-body").placeholder=hmac?'{"appId":"demo-app","mobile":"YOUR_MOBILE","templateCode":"ALERT_P0","vars":{"node":"{{node}}","rule":"{{rule}}","severity":"{{severity}}","message":"{{message}}"}}':'{"message":"{{message}}"}';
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
  $("nf-secret").value="";$("nf-clear-secret").checked=false;$("nf-clear-secret-wrap").hidden=true;$("nf-clear-secret-wrap").dataset.secretSet="";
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
  $("nf-secret").value="";$("nf-clear-secret").checked=false;$("nf-clear-secret-wrap").dataset.secretSet=kind==="feishu"&&ch.secret_set?"1":"";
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
      mono(`${number(ch.sent_this_hour??0)} / ${number(ch.max_per_hour??0)}${ch.swarm_sent_this_hour?`  +${number(ch.swarm_sent_this_hour)} ${t("swarmBudgetSuffix")}`:""}`),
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
function renderAIPresetGrid(){
  const grid=$("ap-preset-grid");
  if(!grid)return;
  grid.replaceChildren(...aiPresetList.map(p=>{
    const btn=element("button",undefined,"preset-card");
    btn.type="button";
    btn.setAttribute("role","radio");
    btn.setAttribute("aria-checked",String(aiSelectedPreset===p.key));
    const top=element("div",undefined,"preset-card-top");
    top.append(element("span",p.label[localeIndex()],"preset-card-name"),element("span",p.tag,"preset-card-tag"));
    btn.append(top,element("span",p.desc[localeIndex()],"preset-card-desc"));
    btn.addEventListener("click",()=>{
      aiSelectedPreset=p.key;
      applyAIPresetDefaults(p.key, true);
      renderAIPresetGrid();
    });
    return btn;
  }));
}
function renderAIModelChips(){
  const wrap=$("ap-model-chips"), picker=$("ap-model-picker"), listEl=$("ap-model-list"), filterEl=$("ap-model-filter"), statusEl=$("ap-models-status");
  if(!wrap)return;
  if(statusEl){
    statusEl.hidden=!aiModelsStatus;
    if(aiModelsStatus){
      statusEl.textContent=aiModelsStatus.text;
      statusEl.className=`footnote ai-models-status ${aiModelsStatus.tone}`;
    }
  }
  const preset=aiPresets[aiSelectedPreset];
  const models=aiFetchedModels.length?aiFetchedModels:(preset?.models??[]);
  const cur=$("ap-model").value.trim();
  const usePicker=aiFetchedModels.length>12;
  if(picker)picker.hidden=!usePicker;
  if(usePicker&&listEl&&filterEl){
    wrap.hidden=true;
    filterEl.placeholder=t("filterModelsPh",number(models.length));
    const q=filterEl.value.trim().toLowerCase();
    const matched=q?models.filter(m=>m.toLowerCase().includes(q)):models;
    if(!matched.length){
      listEl.replaceChildren(element("span",t("aiModelsNoMatch"),"footnote"));
    }else{
      listEl.replaceChildren(...matched.slice(0,120).map(m=>{
        const chip=element("button",m,"model-chip");
        chip.type="button";
        chip.setAttribute("role","option");
        chip.setAttribute("aria-pressed",String(cur===m));
        chip.addEventListener("click",()=>{$("ap-model").value=m;renderAIModelChips();});
        return chip;
      }));
    }
    return;
  }
  wrap.hidden=models.length===0;
  wrap.replaceChildren(...models.map(m=>{
    const chip=element("button",m,"model-chip");
    chip.type="button";
    chip.setAttribute("aria-pressed",String(cur===m));
    chip.addEventListener("click",()=>{$("ap-model").value=m;renderAIModelChips();});
    return chip;
  }));
}
function syncAIEndpointUI(){
  const row=$("ap-endpoint-row"), sum=$("ap-endpoint-summary"), sumText=$("ap-endpoint-summary-text"), toggle=$("ap-endpoint-toggle");
  if(!row||!sum)return;
  const mustShow=aiSelectedPreset==="custom"||aiSelectedPreset==="ollama"||Boolean(editingAIProviderId)||aiEndpointExpanded;
  row.hidden=!mustShow;
  sum.hidden=mustShow;
  if(!mustShow&&sumText){
    const proto=$("ap-protocol").value;
    const protoLabel=proto==="anthropic"?"Anthropic":proto==="gemini"?"Gemini":"OpenAI";
    sumText.textContent=t("aiEndpointPreview",$("ap-url").value.trim()||"—",protoLabel);
    if(toggle)toggle.textContent=t("editEndpoint");
  }
  const preset=aiPresets[aiSelectedPreset];
  const modelInput=$("ap-model");
  if(modelInput)modelInput.placeholder=preset?.models?.[0]||t("aiModelCustomPh");
}
async function fetchAIModels(){
  const btn=$("ap-fetch-models");
  const baseUrl=$("ap-url").value.trim();
  if(!baseUrl){
    aiEndpointExpanded=true;
    syncAIEndpointUI();
    aiModelsStatus={tone:"danger",text:t("aiModelsNeedUrl")};
    renderAIModelChips();
    $("ap-url").focus();
    return;
  }
  btn.disabled=true;
  btn.textContent=t("fetchingModels");
  aiModelsStatus=null;
  renderAIModelChips();
  try{
    const res=await request(api.aiModels,{method:"POST",body:{
      provider_id:editingAIProviderId||"",
      protocol:$("ap-protocol").value,
      base_url:baseUrl,
      api_key:$("ap-key").value.trim(),
    }});
    if(res?.ok&&Array.isArray(res.models)&&res.models.length){
      aiFetchedModels=res.models;
      if($("ap-model-filter"))$("ap-model-filter").value="";
      if(res.suggested_base_url){
        $("ap-url").value=res.suggested_base_url;
        aiModelsStatus={tone:"ok",text:t("aiModelsOkNorm",number(res.models.length))};
      }else{
        aiModelsStatus={tone:"ok",text:t("aiModelsOk",number(res.models.length))};
      }
      if(!$("ap-model").value.trim())$("ap-model").value=res.models[0];
    }else if(res?.ok){
      aiFetchedModels=[];
      aiModelsStatus={tone:"danger",text:t("aiModelsEmpty")};
    }else{
      aiModelsStatus={tone:"danger",text:t("aiModelsErr",res?.error||"error")};
    }
  }catch(e){
    aiModelsStatus={tone:"danger",text:t("aiModelsErr",e.detail||e.message)};
  }finally{
    btn.disabled=false;
    btn.textContent=t("fetchModels");
    syncAIEndpointUI();
    renderAIModelChips();
  }
}
function syncAIKeyPlaceholder(){
  const input=$("ap-key");
  if(!input)return;
  if(editingAIProviderId)input.placeholder=t("aiApiKeyEditPh");
  else if(aiSelectedPreset==="ollama")input.placeholder=t("aiApiKeyOllamaPh");
  else input.placeholder=t("aiApiKeyNewPh");
}
function applyAIPresetDefaults(presetKey, userPicked=false){
  const p=aiPresets[presetKey];
  if(!p)return;
  if(userPicked){
    aiFetchedModels=[];
    aiModelsStatus=null;
    if($("ap-model-filter"))$("ap-model-filter").value="";
  }
  if(!editingAIProviderId){
    $("ap-protocol").value=p.protocol;
    $("ap-url").value=p.url;
    $("ap-model").value=p.models[0]||"";
    $("ap-name").value=p.key==="custom"?"":p.label[localeIndex()];
    aiEndpointExpanded=(presetKey==="ollama"||presetKey==="custom");
    $("ap-advanced").open=false;
  }
  syncAIKeyPlaceholder();
  syncAIEndpointUI();
  renderAIModelChips();
  if(userPicked&&(presetKey==="custom"||presetKey==="ollama"))$("ap-url").focus();
}
function resetAIProviderForm(keepOpen=false){
  editingAIProviderId=null;
  aiFormOpen=keepOpen;
  aiSelectedPreset="deepseek";
  aiEndpointExpanded=false;
  aiFetchedModels=[];
  aiModelsStatus=null;
  if($("ap-model-filter"))$("ap-model-filter").value="";
  const hasExisting=(aiData?.providers?.length??0)>0;
  $("ap-heading").textContent=hasExisting?t("aiAddTitle"):t("aiStep1Title");
  $("ap-sub").textContent=hasExisting?t("aiAddSub"):t("aiStep1Sub");
  $("ap-cancel").hidden=!hasExisting;
  $("ap-key").value="";
  $("ap-key").type="password";
  $("ap-key-toggle").textContent=t("show");
  $("ap-clear-key").checked=false;
  $("ap-clear-key-wrap").hidden=true;
  $("ap-key-hint").hidden=true;
  $("ap-enabled").checked=true;
  $("ap-advanced").open=false;
  applyAIPresetDefaults("deepseek", false);
  renderAIPresetGrid();
}
function editAIProvider(p){
  editingAIProviderId=p.id;
  aiFormOpen=true;
  aiEndpointExpanded=true;
  aiFetchedModels=[];
  aiModelsStatus=null;
  if($("ap-model-filter"))$("ap-model-filter").value="";
  aiSelectedPreset=aiPresets[p.preset]?p.preset:"custom";
  $("ap-heading").textContent=t("editAiProvider",p.name||p.id);
  $("ap-sub").textContent=t("aiAddSub");
  $("ap-cancel").hidden=false;
  $("ap-protocol").value=p.protocol||"openai";
  $("ap-name").value=p.name||"";
  $("ap-url").value=p.base_url||"";
  $("ap-model").value=p.model||"";
  $("ap-key").value="";
  $("ap-key").type="password";
  $("ap-key-toggle").textContent=t("show");
  $("ap-clear-key").checked=false;
  $("ap-clear-key-wrap").hidden=!p.api_key_set;
  if(p.api_key_set){$("ap-key-hint").textContent=t("keepSavedKey",p.api_key_masked||"****");$("ap-key-hint").hidden=false;}
  else $("ap-key-hint").hidden=true;
  $("ap-enabled").checked=p.enabled!==false;
  $("ap-advanced").open=false;
  syncAIKeyPlaceholder();
  syncAIEndpointUI();
  renderAIPresetGrid();
  renderAIModelChips();
  renderAI();
  $("ai-provider-form").scrollIntoView({behavior:"smooth",block:"nearest"});
}
function syncAITriggerUI(){
  const isAuto=$("ai-mode-auto").checked;
  $("ai-mode-manual-card").dataset.selected=String(!isAuto);
  $("ai-mode-auto-card").dataset.selected=String(isAuto);
  $("ai-auto-sevs-wrap").hidden=!isAuto;
}
function syncAILangPills(){
  for(const btn of document.querySelectorAll("#ai-lang-group .choice-pill")){
    btn.setAttribute("aria-pressed",String(btn.dataset.lang===aiSelectedLang));
  }
}
function renderAI(){
  if(!aiData)return;
  const writable=canWriteAdmin();
  const providers=aiData.providers??[];
  const enabledList=providers.filter(p=>p.enabled);
  const activeProvider=enabledList.find(p=>p.id===aiData.default_provider_id)||enabledList[0]||null;
  const hasAny=providers.length>0;

  // Hero status bar
  const statePill=$("ai-state-pill"), heroSub=$("ai-hero-sub");
  if(activeProvider){
    statePill.textContent=t("aiStateReady");
    statePill.className="pill ok";
    heroSub.textContent=t("aiHeroReadySub",activeProvider.name,activeProvider.model);
  }else if(hasAny){
    statePill.textContent=t("aiStatePaused");
    statePill.className="pill warn";
    heroSub.textContent=t("aiHeroPausedSub");
  }else{
    statePill.textContent=t("aiStateOff");
    statePill.className="pill neutral";
    heroSub.textContent=t("aiHeroOffSub");
  }

  const used=aiData.used_this_hour??0, maxH=aiData.max_per_hour??30;
  $("ai-usage-wrap").hidden=!hasAny;
  if(hasAny){
    $("ai-usage-wrap").title=t("aiUsageTip");
    $("ai-usage-badge").textContent=t("aiUsage",number(used),number(maxH));
    const meter=$("ai-usage-meter");
    meter.max=Math.max(1,maxH);
    meter.value=Math.min(maxH,used);
  }
  $("ai-goto-alerts").hidden=!activeProvider;
  $("ai-add-toggle").hidden=!writable||!hasAny||(aiFormOpen&&!editingAIProviderId);
  $("ai-hero-right").hidden=$("ai-usage-wrap").hidden&&$("ai-add-toggle").hidden&&$("ai-goto-alerts").hidden;

  const allow=aiData.allow_local_prefixes??[];
  $("ai-local-allow").hidden=!allow.length;
  if(allow.length)$("ai-local-allow").textContent=t("localAllowHint",allow.join(" , "));
  if(!writable&&!notices.has("ai-message"))notice("ai-message","aiReadOnlyToken","info");

  // Providers card list
  $("ai-providers-section").hidden=!hasAny;
  $("ai-provider-count").textContent=number(providers.length);
  const cardsWrap=$("ai-provider-cards");
  cardsWrap.replaceChildren(...providers.map(p=>{
    const isDef=activeProvider?.id===p.id;
    const card=element("article",undefined,`ai-pcard${isDef?" is-default":""}${!p.enabled?" is-disabled":""}`);
    const main=element("div",undefined,"ai-pcard-main");
    const head=element("div",undefined,"ai-pcard-head");
    head.append(element("strong",p.name||p.id));
    if(isDef)head.append(pill(t("aiDefaultBadge"),"info"));
    head.append(pill(p.enabled?t("chEnabled"):t("chDisabled"),p.enabled?"ok":"neutral"));
    head.append(pill(p.model,"neutral mono"));
    const meta=element("div",undefined,"ai-pcard-meta");
    meta.append(
      mono(p.protocol),
      element("span",p.api_key_set?(p.api_key_masked||"****"):t("keyNotSet"),"mono"),
      element("span",p.base_url,"mono ai-pcard-url")
    );
    main.append(head,meta);
    card.append(main);
    if(writable){
      const ops=element("div",undefined,"row-actions");
      const bTest=element("button",t("btnTest"));bTest.type="button";bTest.addEventListener("click",()=>runAITest(p,bTest));
      ops.append(bTest);
      if(!isDef&&p.enabled){
        const bDef=element("button",t("btnSetDefault"));bDef.type="button";bDef.addEventListener("click",()=>setDefaultAIProvider(p,bDef));
        ops.append(bDef);
      }
      const bEdit=element("button",t("btnEdit"));bEdit.type="button";bEdit.addEventListener("click",()=>editAIProvider(p));
      const bTog=element("button",t(p.enabled?"btnDisable":"btnEnable"));bTog.type="button";bTog.addEventListener("click",()=>toggleAIProvider(p,bTog));
      const bDel=element("button",t("btnDelete"),"danger-btn");bDel.type="button";bDel.addEventListener("click",()=>deleteAIProvider(p,bDel));
      ops.append(bEdit,bTog,bDel);
      card.append(ops);
    }
    return card;
  }));

  // Show setup form automatically when empty (progressive onboarding), or when opened/editing
  const showForm=writable&&(!hasAny||aiFormOpen||Boolean(editingAIProviderId));
  const provForm=$("ai-provider-form");
  provForm.hidden=!showForm;
  if(showForm&&!provForm.contains(document.activeElement)){
    if(!editingAIProviderId){
      $("ap-heading").textContent=hasAny?t("aiAddTitle"):t("aiStep1Title");
      $("ap-sub").textContent=hasAny?t("aiAddSub"):t("aiStep1Sub");
      $("ap-cancel").hidden=!hasAny;
    }
    syncAIKeyPlaceholder();
    syncAIEndpointUI();
    renderAIPresetGrid();
    renderAIModelChips();
  }

  // Only show policy/quota form once at least one provider exists (eliminates empty-state confusion)
  const policyForm=$("ai-policy-form");
  policyForm.hidden=!writable||!hasAny;
  if(writable&&hasAny&&!policyForm.contains(document.activeElement)){
    const defSel=$("ai-default-provider");
    const opts=[new Option(t("aiNoDefault"),""),...providers.map(p=>new Option(`${p.name} (${p.model})`,p.id))];
    defSel.replaceChildren(...opts);
    defSel.value=aiData.default_provider_id||"";
    $("ai-max-hour").value=maxH;
    aiSelectedLang=aiData.language||"zh-CN";
    syncAILangPills();
    $("ai-mode-auto").checked=Boolean(aiData.auto_analyze);
    $("ai-mode-manual").checked=!aiData.auto_analyze;
    $("ai-auto-resolve").checked=Boolean(aiData.auto_resolve_low_risk);
    $("ai-auto-resolve-card").dataset.selected=String(Boolean(aiData.auto_resolve_low_risk));
    const autoSevs=new Set(aiData.auto_severities??["P0"]);
    $("ai-auto-p0").checked=autoSevs.has("P0");
    $("ai-auto-p1").checked=autoSevs.has("P1");
    $("ai-auto-p2").checked=autoSevs.has("P2");
    syncAITriggerUI();
  }
}
async function runAITest(p,btn){
  if(writing)return;writing=true;btn.disabled=true;notice("ai-message");
  try{
    const res=await request(`${api.aiProviders}/${encodeURIComponent(p.id)}/test`,{method:"POST",body:{}});
    if(res?.ok)notice("ai-message","aiTestOk","ok",p.name||p.id,number(res.latency_ms??0));
    else notice("ai-message","aiTestFail","danger",p.name||p.id,res?.error||"error");
  }catch(e){notice("ai-message","aiTestFail","danger",p.name||p.id,e.detail||e.message);}
  finally{writing=false;btn.disabled=false;}
}
async function setDefaultAIProvider(p,btn){
  if(writing)return;writing=true;btn.disabled=true;notice("ai-message");
  try{
    aiData=await request(api.aiSettings,{method:"PUT",body:{default_provider_id:p.id}});
    notice("ai-message","aiPolicySaved","ok");await refreshOverview();
  }catch(e){notice("ai-message","aiSaveErr","danger",e.detail||e.message);}
  finally{writing=false;btn.disabled=false;}
}
async function toggleAIProvider(p,btn){
  if(writing)return;writing=true;btn.disabled=true;notice("ai-message");
  try{
    aiData=await request(`${api.aiProviders}/${encodeURIComponent(p.id)}`,{method:"PUT",body:{name:p.name,preset:p.preset,protocol:p.protocol,base_url:p.base_url,model:p.model,enabled:!p.enabled}});
    notice("ai-message","aiProviderSaved","ok");await refreshOverview();
  }catch(e){notice("ai-message","aiSaveErr","danger",e.detail||e.message);}
  finally{writing=false;btn.disabled=false;}
}
async function deleteAIProvider(p,btn){
  if(writing||!window.confirm(t("confirmDeleteAi",p.name||p.id)))return;
  writing=true;btn.disabled=true;notice("ai-message");
  try{
    aiData=await request(`${api.aiProviders}/${encodeURIComponent(p.id)}`,{method:"DELETE"});
    if(editingAIProviderId===p.id)resetAIProviderForm(false);
    notice("ai-message","aiProviderDeleted","ok");await refreshOverview();
  }catch(e){notice("ai-message","aiSaveErr","danger",e.detail||e.message);}
  finally{writing=false;btn.disabled=false;}
}
async function saveAIProvider(andTest){
  if(writing)return;
  const form=$("ai-provider-form");
  if(!form.reportValidity()){$("ap-advanced").open=true;form.reportValidity();return;}
  notice("ai-message");
  const presetObj=aiPresets[aiSelectedPreset];
  let hostFallback="";
  try{hostFallback=new URL($("ap-url").value.trim()).hostname;}catch{}
  const fallbackName=presetObj&&presetObj.key!=="custom"?presetObj.label[localeIndex()]:(hostFallback||$("ap-model").value.trim()||"Custom AI");
  const payload={
    name:$("ap-name").value.trim()||fallbackName,
    preset:aiSelectedPreset,
    protocol:$("ap-protocol").value,
    base_url:$("ap-url").value.trim(),
    model:$("ap-model").value.trim(),
    enabled:$("ap-enabled").checked,
  };
  const keyVal=$("ap-key").value.trim();
  if(keyVal)payload.api_key=keyVal;
  if($("ap-clear-key").checked)payload.clear_api_key=true;

  writing=true;
  const btnTest=$("ap-submit-test"), btnOnly=$("ap-submit-only");
  btnTest.disabled=true;btnOnly.disabled=true;
  if(andTest)btnTest.textContent=t("aiSavingTesting");
  try{
    const prevIDs=new Set((aiData?.providers??[]).map(p=>p.id));
    const wasEditing=editingAIProviderId;
    const target=wasEditing?`${api.aiProviders}/${encodeURIComponent(wasEditing)}`:api.aiProviders;
    aiData=await request(target,{method:wasEditing?"PUT":"POST",body:payload});
    const savedProvider=wasEditing
      ?(aiData.providers??[]).find(p=>p.id===wasEditing)
      :(aiData.providers??[]).find(p=>!prevIDs.has(p.id))||(aiData.providers??[]).at(-1);

    resetAIProviderForm(false);
    if(andTest&&savedProvider){
      try{
        const res=await request(`${api.aiProviders}/${encodeURIComponent(savedProvider.id)}/test`,{method:"POST",body:{}});
        if(res?.ok)notice("ai-message","aiSavedAndTestedOk","ok",savedProvider.name,number(res.latency_ms??0));
        else notice("ai-message","aiSavedTestFail","warn",savedProvider.name,res?.error||"error");
      }catch(te){
        notice("ai-message","aiSavedTestFail","warn",savedProvider.name,te.detail||te.message);
      }
    }else{
      notice("ai-message","aiProviderSaved","ok");
    }
    await refreshOverview();
  }catch(e){
    notice("ai-message","aiSaveErr","danger",e.detail||e.message);
  }finally{
    writing=false;btnTest.disabled=false;btnOnly.disabled=false;
    btnTest.textContent=t("saveAndTestAi");
  }
}

function syncTabsScroll(){
  const wrap=$("tabs-wrap"), nav=$("tabs-nav");
  if(!wrap||!nav)return;
  const maxScroll=Math.max(0,nav.scrollWidth-nav.clientWidth);
  wrap.dataset.moreLeft=String(maxScroll>4&&nav.scrollLeft>4);
  wrap.dataset.moreRight=String(maxScroll>4&&nav.scrollLeft<maxScroll-4);
}
function scrollActiveTabIntoView(){
  const active=document.querySelector('[role="tab"][aria-selected="true"]');
  if(active)active.scrollIntoView({behavior:"instant",block:"nearest",inline:"center"});
  syncTabsScroll();
}
function syncBanDialogPills(){
  if(!banModalState)return;
  for(const btn of document.querySelectorAll("#bd-ttl-group .choice-pill")){
    btn.setAttribute("aria-pressed",String(btn.dataset.ttl===banModalState.ttl));
  }
}
function openBanDialog(node, ip, reason=""){
  banModalState={nodeId:node.node_id,nodeLabel:nodeText(node),ip,ttl:"24h",reason};
  const geo=formatIPGeo(ip);
  const ipDisplay=geo?.summary?`${ip}（${geo.summary}）`:ip;
  $("bd-summary").textContent=t("remoteBanSummary",banModalState.nodeLabel,ipDisplay);
  $("bd-reason").value=reason;
  $("bd-error").hidden=true;
  const warn=$("bd-warn");
  if(!node.supports_commands){warn.textContent=t("banWarnOldAgent");warn.hidden=false;}
  else if(node.dry_run){warn.textContent=t("banWarnDryRun");warn.hidden=false;}
  else warn.hidden=true;
  syncBanDialogPills();
  const dlg=$("ban-dialog");
  if(!dlg.open)dlg.showModal();
}
async function quickAddAllowlist(ip, nodeLabel, btn){
  if(writing||!window.confirm(t("allowlistConfirmAdd",ip)))return;
  writing=true;btn.disabled=true;notice("alerts-message");
  try{
    await request(api.allowlist,{method:"POST",body:{cidr:ip,note:nodeLabel?`${nodeLabel}`:""}});
    await refreshOverview();
    notice("alerts-message","allowlistAdded","ok",ip);
  }catch(e){
    notice("alerts-message","allowlistErr","danger",e.detail||e.message);
  }finally{writing=false;btn.disabled=false;}
}
async function deleteAllowlistEntry(entry, btn){
  if(writing||!window.confirm(t("allowlistConfirmDel",entry.cidr)))return;
  writing=true;btn.disabled=true;notice("allowlist-message");
  try{
    await request(`${api.allowlist}/${encodeURIComponent(entry.id)}`,{method:"DELETE"});
    await refreshOverview();
    notice("allowlist-message","allowlistRemoved","ok",entry.cidr);
  }catch(e){
    notice("allowlist-message","allowlistErr","danger",e.detail||e.message);
  }finally{writing=false;btn.disabled=false;}
}
async function queueRemoteUnban(node, ip, btn){
  if(writing||!window.confirm(t("confirmUnban",nodeText(node),ip)))return;
  writing=true;btn.disabled=true;notice("bans-message");
  try{
    await request(`/api/v1/nodes/${encodeURIComponent(node.node_id)}/actions`,{method:"POST",body:{action:"unban",target_ip:ip}});
    await refreshOverview();
    notice("bans-message","remoteUnbanQueued","ok",nodeText(node),ip);
  }catch(e){notice("bans-message","remoteActionErr","danger",e.detail||e.message);}
  finally{writing=false;btn.disabled=false;}
}
async function queueFleetBan24h(src, btn){
  if(writing)return;
  const targetIDs=(overview?.nodes??[]).filter(n=>n.online&&!n.dry_run&&n.supports_commands).map(n=>n.node_id);
  if(!targetIDs.length){notice("bans-message","fleetBanNoTargets","warn");return;}
  if(!window.confirm(t("fleetBanConfirm",number(targetIDs.length),src.ip)))return;
  writing=true;btn.disabled=true;notice("bans-message");
  try{
    const res=await request("/api/v1/nodes/batch-actions",{method:"POST",body:{node_ids:targetIDs,action:"ban",target_ip:src.ip,ttl:"24h",reason:"Cross-node P0 repeat scanner"}});
    const items=Array.isArray(res?.results)?res.results:[];
    const okCount=typeof res?.succeeded==="number"?res.succeeded:items.filter(r=>r.status==="queued").length;
    const errItems=items.filter(r=>r.status==="error");
    const failCount=Math.max(typeof res?.failed==="number"?res.failed:0, errItems.length);
    const skipCount=typeof res?.skipped==="number"?res.skipped:items.filter(r=>r.status==="skipped"||r.status==="already_banned"||r.status==="already_banned_permanent").length;
    if(okCount===0&&failCount>0){
      const detail=errItems.map(r=>r.message).filter(Boolean).slice(0,2).join("; ")||"request failed";
      notice("bans-message","remoteActionErr","danger",detail);
    }else{
      notice("bans-message","fleetBanDone",failCount>0?"warn":"ok",src.ip,number(okCount),number(skipCount),number(failCount));
    }
    try{await refreshOverview();}catch(_){}
  }catch(e){notice("bans-message","remoteActionErr","danger",e.detail||e.message);}
  finally{writing=false;btn.disabled=false;}
}

/* Per-node query workspace (Direction A: Master-Detail) */
function clampUtf8Bytes(str, maxBytes){
  const enc=new TextEncoder();
  if(enc.encode(str).length<=maxBytes)return str;
  let out="", used=0;
  for(const ch of str){
    const n=enc.encode(ch).length;
    if(used+n>maxBytes)break;
    out+=ch;
    used+=n;
  }
  return out;
}

function abortNodeQuery(){
  if(nodeQuerySearchTimer){clearTimeout(nodeQuerySearchTimer);nodeQuerySearchTimer=null;}
  if(nodeQueryRequest){nodeQueryRequest.abort();nodeQueryRequest=null;}
  nodeQueryLoading=false;
}

function openNodeQuery(nodeId){
  if(!nodeId)return;
  nodeQuerySelectedId=nodeId;
  nodeQueryFetchedId="";
  nodeQueryServerFiltered=false;
  nodeQueryMobileOpen=false;
  nodeQueryConfirmUnbanIp="";
  if(nodeQueryData?.node?.node_id!==nodeId)nodeQueryData=null;
  notice("node-query-message");
  if(activeTab!=="node-query"){
    // Switching tab triggers render() -> renderNodeQuery(), which performs the single fetch.
    $("tab-node-query").click();
  }else{
    renderOverview();
    loadNodeQueryRecords(nodeId);
  }
}

function nodeQueryFilterKey(nodeId){
  const kw=clampUtf8Bytes(($("nq-keyword")?.value||"").trim(),128);
  return `${nodeId}|${nodeQueryView}|${nodeQuerySev}|${nodeQueryStatus}|${kw}`;
}
function nodeQueryHasActiveFilter(){
  const kw=($("nq-keyword")?.value||"").trim();
  return Boolean(kw||(nodeQueryView==="alerts"&&(nodeQuerySev||nodeQueryStatus)));
}

async function loadNodeQueryRecords(nodeId, {silent=false, serverFilter=false}={}){
  if(!nodeId)return;
  abortNodeQuery();
  const ctrl=new AbortController();
  nodeQueryRequest=ctrl;
  nodeQueryFetchedId=nodeId;
  const gen=sessionGen;
  const reqFilterKey=serverFilter?nodeQueryFilterKey(nodeId):"";
  if(!silent&&nodeQueryData?.node?.node_id!==nodeId){
    nodeQueryLoading=true;
    renderOverview();
  }
  const params=new URLSearchParams({limit:"500"});
  if(serverFilter){
    const kw=clampUtf8Bytes(($("nq-keyword")?.value||"").trim(),128);
    if(kw)params.set("q",kw);
    if(nodeQueryView==="alerts"){
      if(nodeQuerySev)params.set("severity",nodeQuerySev);
      if(nodeQueryStatus)params.set("status",nodeQueryStatus);
    }
  }
  try{
    const res=await request(`/api/v1/nodes/${encodeURIComponent(nodeId)}/records?${params.toString()}`,{signal:ctrl.signal});
    if(gen!==sessionGen||nodeQueryRequest!==ctrl||nodeQuerySelectedId!==nodeId)return;
    if(serverFilter&&reqFilterKey!==nodeQueryFilterKey(nodeId))return;
    nodeQueryRequest=null;
    nodeQueryData=res;
    nodeQueryServerFiltered=serverFilter;
    nodeQueryLoading=false;
    if(!silent)notice("node-query-message");
    const tr=res?.truncated;
    const isTrunc=Boolean(tr&&(tr.events||tr.dispositions||tr.bans||tr.commands||tr.audits));
    if(!serverFilter&&isTrunc&&nodeQueryHasActiveFilter()){
      loadNodeQueryRecords(nodeId,{silent:true,serverFilter:true});
      return;
    }
    if(activeTab==="node-query")renderOverview();
  }catch(e){
    if(e.name==="AbortError")return;
    if(gen!==sessionGen||nodeQueryRequest!==ctrl)return;
    nodeQueryRequest=null;
    nodeQueryLoading=false;
    if(e.status===401){
      notice("login-message","expired");
      expireSession();
      return;
    }
    notice("node-query-message","nqLoadErr","danger",e.detail||e.message);
    if(activeTab==="node-query")renderOverview();
  }
}

function maybeTriggerNodeQueryServerSearch(){
  if(!nodeQuerySelectedId)return;
  const tr=nodeQueryData?.truncated;
  const hasTrunc=Boolean(tr&&(tr.events||tr.dispositions||tr.bans||tr.commands||tr.audits));
  if(!hasTrunc&&!nodeQueryServerFiltered)return;
  if(nodeQuerySearchTimer)clearTimeout(nodeQuerySearchTimer);
  const kw=($("nq-keyword")?.value||"").trim();
  const needFilter=Boolean(kw||(nodeQueryView==="alerts"&&(nodeQuerySev||nodeQueryStatus)));
  nodeQuerySearchTimer=setTimeout(()=>{
    nodeQuerySearchTimer=null;
    if(activeTab==="node-query"&&nodeQuerySelectedId){
      loadNodeQueryRecords(nodeQuerySelectedId,{silent:true,serverFilter:needFilter});
    }
  },260);
}

async function executeNodeQueryUnban(node, ip, btn){
  if(writing)return;
  writing=true;
  if(btn)btn.disabled=true;
  notice("node-query-message");
  try{
    await request(`/api/v1/nodes/${encodeURIComponent(node.node_id)}/actions`,{method:"POST",body:{action:"unban",target_ip:ip}});
    nodeQueryConfirmUnbanIp="";
    await refreshOverview();
    notice("node-query-message","remoteUnbanQueued","ok",nodeText(node),ip);
  }catch(e){
    notice("node-query-message","remoteActionErr","danger",e.detail||e.message);
  }finally{
    writing=false;
    if(btn)btn.disabled=false;
  }
}

function buildEvidenceRow(ev){
  if(!ev.evidence||!(ev.evidence.path||ev.evidence.status||ev.evidence.action||ev.evidence.deploy_verified||ev.evidence.file_owner||ev.evidence.uniform_fallback))return null;
  const evRow=element("div",undefined,"ev-evidence");
  if(ev.evidence.status){
    const blocked=[400,403,404,405,410,429,444,451].includes(ev.evidence.status);
    const stText=blocked?t("evBlockedDoor",ev.evidence.status):t("evHttpStatus",ev.evidence.status);
    const fullText=ev.evidence.bytes?`${stText} · ${bytes(ev.evidence.bytes)}`:stText;
    evRow.append(pill(fullText,blocked?"ok":ev.evidence.status>=200&&ev.evidence.status<300?"warn":"neutral"));
  }
  if(ev.evidence.action==="banned")evRow.append(pill(t("evActBanned"),"ok"));
  else if(ev.evidence.action==="dry_run")evRow.append(pill(t("evActDryRun"),"neutral"));
  else if(ev.evidence.action==="protected")evRow.append(pill(t("evActProtected"),"info"));
  if(ev.evidence.deploy_verified){
    evRow.append(pill(t("evDeployVerified",ev.evidence.git_commit||"HEAD",ev.evidence.file_owner||"root"),"ok"));
  }else if(ev.evidence.file_owner){
    const webOwners=["www","www-data","_www","nginx","apache","apache2","httpd","http","php","php-fpm","caddy","lighttpd","nobody","daemon"];
    evRow.append(pill(t("evFileOwner",ev.evidence.file_owner),webOwners.includes(String(ev.evidence.file_owner).toLowerCase())?"danger":"neutral"));
  }
  if(ev.evidence.uniform_fallback)evRow.append(pill(t("evUniformFallback"),"info"));
  if(ev.evidence.path){
    const pText=ev.evidence.method?`${ev.evidence.method} ${ev.evidence.path}`:ev.evidence.path;
    evRow.append(element("span",pText,"ev-path"));
  }
  return evRow;
}

function renderNodeQuery(scopedNodes, scopedEvents, byID, emptyKey){
  const rail=document.querySelector(".nq-rail");
  const listRoot=$("nq-node-list");
  const railCount=$("nq-rail-count");
  const emptyBox=$("nq-empty-state");
  const contentBox=$("nq-content");

  const query=($("nq-node-search")?.value||"").trim().toLocaleLowerCase(lang);
  const pendingByNode=new Map();
  const p0PendingByNode=new Map();
  for(const ev of scopedEvents){
    if(isPendingAlert(ev)){
      pendingByNode.set(ev.node_id,(pendingByNode.get(ev.node_id)??0)+1);
      if(ev.severity==="P0")p0PendingByNode.set(ev.node_id,(p0PendingByNode.get(ev.node_id)??0)+1);
    }
  }

  const matchedNodes=scopedNodes.filter(n=>{
    if(!query)return true;
    const hay=[n.alias,n.node_id,n.group].filter(Boolean).join(" ").toLocaleLowerCase(lang);
    return hay.includes(query);
  });
  railCount.textContent=query?`${number(matchedNodes.length)} / ${number(scopedNodes.length)}`:number(scopedNodes.length);

  // Auto-select first node in scope if none selected or current selection left the group scope
  if(scopedNodes.length&&(!nodeQuerySelectedId||!scopedNodes.some(n=>n.node_id===nodeQuerySelectedId))){
    nodeQuerySelectedId=scopedNodes[0].node_id;
    nodeQueryFetchedId="";
    nodeQueryConfirmUnbanIp="";
    if(nodeQueryData?.node?.node_id!==nodeQuerySelectedId){
      nodeQueryData=null;
      loadNodeQueryRecords(nodeQuerySelectedId);
    }
  }else if(!scopedNodes.length){
    abortNodeQuery();
    nodeQuerySelectedId="";
    nodeQueryFetchedId="";
    nodeQueryServerFiltered=false;
    nodeQueryData=null;
  }else if(nodeQuerySelectedId&&nodeQueryFetchedId!==nodeQuerySelectedId&&!nodeQueryLoading){
    loadNodeQueryRecords(nodeQuerySelectedId);
  }

  const currentNode=byID.get(nodeQuerySelectedId)||scopedNodes.find(n=>n.node_id===nodeQuerySelectedId)||null;
  if(rail)rail.dataset.open=String(nodeQueryMobileOpen);
  const mobToggle=$("nq-mobile-toggle");
  if(mobToggle)mobToggle.setAttribute("aria-expanded",String(nodeQueryMobileOpen));
  const mobCur=$("nq-mobile-current");
  if(mobCur)mobCur.textContent=currentNode?nodeText(currentNode):t("nqDirectory");

  if(!matchedNodes.length){
    listRoot.replaceChildren(element("div",t(scopedNodes.length?"nqNoNodeMatch":emptyKey),"empty"));
  }else{
    listRoot.replaceChildren(...matchedNodes.map(n=>{
      const btn=element("button",undefined,"nq-node-item");
      btn.type="button";
      const active=n.node_id===nodeQuerySelectedId;
      if(active)btn.setAttribute("aria-current","true");
      const main=element("span",undefined,"nq-node-item-main");
      main.append(element("span",undefined,`nq-dot ${n.online?"online":"offline"}`));
      const textWrap=element("span",undefined,"nq-node-item-text");
      textWrap.append(element("span",nodeText(n),"nq-node-item-name"));
      const subParts=[n.node_id];
      if(n.group)subParts.push(n.group);
      textWrap.append(element("span",subParts.join(" · "),"nq-node-item-sub"));
      main.append(textWrap);

      const side=element("span",undefined,"nq-node-item-side");
      const pend=pendingByNode.get(n.node_id)??0;
      const p0p=p0PendingByNode.get(n.node_id)??0;
      const cntTone=p0p>0?"danger":pend>0?"warn":"neutral";
      side.append(element("span",number(pend),`nq-node-count ${cntTone}`));
      if(n.supports_commands&&n.dry_run!==undefined){
        side.append(element("span",t(n.dry_run?"modeDryRun":"modeLive"),"nq-node-mode"));
      }
      btn.append(main,side);
      btn.addEventListener("click",()=>{
        const wasMobileOpen=nodeQueryMobileOpen;
        if(nodeQuerySelectedId===n.node_id){
          nodeQueryMobileOpen=false;
          renderOverview();
          if(wasMobileOpen)$("nq-node-name")?.focus({preventScroll:true});
          return;
        }
        nodeQuerySelectedId=n.node_id;
        nodeQueryFetchedId="";
        nodeQueryServerFiltered=false;
        nodeQueryMobileOpen=false;
        nodeQueryConfirmUnbanIp="";
        nodeQueryData=null;
        notice("node-query-message");
        loadNodeQueryRecords(n.node_id);
        renderOverview();
        if(wasMobileOpen)$("nq-node-name")?.focus({preventScroll:true});
      });
      return btn;
    }));
  }

  if(!currentNode){
    contentBox.hidden=true;
    emptyBox.hidden=false;
    emptyBox.textContent=t(scopedNodes.length?"nqSelectPrompt":emptyKey);
    return;
  }

  emptyBox.hidden=true;
  contentBox.hidden=false;

  const rec=(nodeQueryData?.node?.node_id===currentNode.node_id)?nodeQueryData:null;
  const nodeObj=rec?.node||currentNode;

  // Hero header
  $("nq-status-dot").className=`nq-dot ${nodeObj.online?"online":"offline"}`;
  $("nq-node-name").textContent=nodeText(nodeObj);
  $("nq-node-id").textContent=nodeObj.node_id;
  const grpEl=$("nq-node-group");
  if(nodeObj.group){
    grpEl.hidden=false;
    grpEl.textContent=nodeObj.group;
  }else{
    grpEl.hidden=true;
  }
  const meta=$("nq-hero-meta");
  const metaNodes=[pill(t(nodeObj.online?"online":"offline"),nodeObj.online?"ok":"warn")];
  if(nodeObj.supports_commands&&nodeObj.dry_run!==undefined){
    metaNodes.push(pill(t(nodeObj.dry_run?"modeDryRun":"modeLive"),nodeObj.dry_run?"neutral":"ok"));
  }
  if(nodeObj.last_seen){
    const hbWrap=element("span",undefined,"nq-hb-wrap");
    hbWrap.append(t("nqLastHeartbeat",""),timestamp(nodeObj.last_seen,true));
    metaNodes.push(hbWrap);
  }
  meta.replaceChildren(...metaNodes);

  // Compute summary (prefer backend full summary; fallback to overview slice while loading)
  const fallbackEvents=scopedEvents.filter(e=>e.node_id===currentNode.node_id);
  const eventsList=rec?.events??fallbackEvents;
  const dispList=rec?.dispositions??fallbackEvents.filter(e=>e.status==="resolved"||e.status==="ignored"||e.status==="investigating");
  const bansList=rec?.bans??((currentNode.bans??[]).filter(b=>!b.dry_run&&(b.permanent||Date.parse(b.expires_at)>Date.now())));
  const cmdsList=rec?.commands??((overview?.commands??[]).filter(c=>c.node_id===currentNode.node_id));
  const auditsList=rec?.audits??[];
  const dispCount=dispList.length;
  const sum=rec?.summary||{
    total_events: fallbackEvents.length,
    pending_events: fallbackEvents.filter(isPendingAlert).length,
    handled_events: fallbackEvents.filter(e=>!isPendingAlert(e)).length,
    p0_total: fallbackEvents.filter(e=>e.severity==="P0").length,
    p0_pending: fallbackEvents.filter(e=>e.severity==="P0"&&isPendingAlert(e)).length,
    p1_total: fallbackEvents.filter(e=>e.severity==="P1").length,
    p1_pending: fallbackEvents.filter(e=>e.severity==="P1"&&isPendingAlert(e)).length,
    p2_total: fallbackEvents.filter(e=>e.severity==="P2").length,
    p2_pending: fallbackEvents.filter(e=>e.severity==="P2"&&isPendingAlert(e)).length,
    active_bans: bansList.length,
    command_count: cmdsList.length,
    audit_count: auditsList.length,
    handled_count: dispCount+cmdsList.length+bansList.length+auditsList.length,
  };
  const handledTotal=rec?sum.handled_count:(dispCount+cmdsList.length+bansList.length+auditsList.length);
  const kpiDispCount=rec?Math.max(sum.handled_count-sum.command_count-sum.active_bans-sum.audit_count,0):dispCount;

  // 4 Interactive KPI cards
  const kpiDefs=[
    {key:"P0",cls:"sev-p0",title:t("sevP0Title"),badge:"P0",badgeTone:"danger",val:sum.p0_pending,unit:t("pendingUnit"),sub:t("nqTotalUnit",number(sum.p0_total)),active:nodeQueryView==="alerts"&&nodeQuerySev==="P0",onClick:()=>{nodeQueryView="alerts";nodeQuerySev=nodeQuerySev==="P0"?"":"P0";renderOverview();maybeTriggerNodeQueryServerSearch();}},
    {key:"P1",cls:"sev-p1",title:t("sevP1Title"),badge:"P1",badgeTone:"warn",val:sum.p1_pending,unit:t("pendingUnit"),sub:t("nqTotalUnit",number(sum.p1_total)),active:nodeQueryView==="alerts"&&nodeQuerySev==="P1",onClick:()=>{nodeQueryView="alerts";nodeQuerySev=nodeQuerySev==="P1"?"":"P1";renderOverview();maybeTriggerNodeQueryServerSearch();}},
    {key:"P2",cls:"sev-p2",title:t("sevP2Title"),badge:"P2",badgeTone:"info",val:sum.p2_pending,unit:t("pendingUnit"),sub:t("nqTotalUnit",number(sum.p2_total)),active:nodeQueryView==="alerts"&&nodeQuerySev==="P2",onClick:()=>{nodeQueryView="alerts";nodeQuerySev=nodeQuerySev==="P2"?"":"P2";renderOverview();maybeTriggerNodeQueryServerSearch();}},
    {key:"handled",cls:"handled",title:t("nqViewHandled"),badge:number(sum.active_bans)+" "+t("activeBans"),badgeTone:sum.active_bans>0?"danger":"neutral",val:handledTotal,unit:"",sub:t("nqHandledBreakdown",number(kpiDispCount),number(sum.command_count),number(sum.active_bans),number(sum.audit_count)),active:nodeQueryView==="handled",onClick:()=>{nodeQueryView="handled";renderOverview();}},
  ];
  $("nq-kpis").replaceChildren(...kpiDefs.map(k=>{
    const btn=element("button",undefined,`nq-kpi ${k.cls}`);
    btn.type="button";
    btn.setAttribute("aria-pressed",String(k.active));
    const lbl=element("span",undefined,"nq-kpi-label");
    lbl.append(element("span",k.title),pill(k.badge,k.badgeTone));
    const valRow=element("span",undefined,"nq-kpi-value");
    valRow.append(element("strong",number(k.val)));
    if(k.unit)valRow.append(element("span",k.unit,"muted"));
    const subEl=element("span",undefined,"nq-kpi-sub");
    for(const part of String(k.sub).split(" · ")){
      subEl.append(element("span",part,"nq-kpi-sub-item"));
    }
    btn.append(lbl,valRow,subEl);
    btn.addEventListener("click",k.onClick);
    return btn;
  }));

  // Sub-view segmented switcher
  const viewDefs=[
    {id:"alerts",label:t("nqViewAlerts"),count:sum.total_events},
    {id:"handled",label:t("nqViewHandled"),count:handledTotal},
  ];
  $("nq-view-pills").replaceChildren(...viewDefs.map(v=>{
    const btn=element("button",undefined,"nq-seg-btn");
    btn.type="button";
    btn.setAttribute("aria-pressed",String(nodeQueryView===v.id));
    btn.append(element("span",v.label),element("span",number(v.count),"nq-seg-count"));
    btn.addEventListener("click",()=>{
      if(nodeQueryView===v.id)return;
      nodeQueryView=v.id;
      nodeQueryConfirmUnbanIp="";
      renderOverview();
      maybeTriggerNodeQueryServerSearch();
    });
    return btn;
  }));

  const filterBar=$("nq-filter-bar");
  const scopeNote=$("nq-scope-note");
  const recordsBody=$("nq-records-body");
  const kw=($("nq-keyword")?.value||"").trim().toLocaleLowerCase(lang);

  if(scopeNote){
    const notes=[];
    if(rec?.warnings?.length)notes.push(t("nqPartialWarn"));
    const tr=rec?.truncated;
    if(tr&&(tr.events||tr.dispositions||tr.bans||tr.commands||tr.audits))notes.push(t("nqTruncatedHint"));
    scopeNote.hidden=!notes.length;
    scopeNote.textContent=notes.join(" ");
  }

  if(nodeQueryLoading&&!rec){
    filterBar.replaceChildren();
    recordsBody.replaceChildren(element("div",t("nqLoadingNode"),"empty"));
    return;
  }

  if(nodeQueryView==="alerts"){
    renderNodeQueryAlertFilters(filterBar, eventsList, sum);
    renderNodeQueryAlertCards(recordsBody, nodeObj, eventsList, cmdsList, kw);
  }else{
    renderNodeQueryHandledFilters(filterBar, dispList, cmdsList, bansList, auditsList);
    renderNodeQueryHandledCards(recordsBody, nodeObj, dispList, cmdsList, bansList, auditsList, kw);
  }
}

function renderNodeQueryAlertFilters(container, eventsList, sum){
  const sevWrap=element("div",undefined,"nq-filter-group");
  sevWrap.append(element("span",t("nqSeverityFilter"),"nq-filter-label"));
  const sevSeg=element("div",undefined,"nq-seg-group");
  sevSeg.setAttribute("role","group");
  sevSeg.setAttribute("aria-label",t("nqSeverityFilter"));
  const sevTotals={"":sum.total_events,P0:sum.p0_total,P1:sum.p1_total,P2:sum.p2_total};
  for(const [val,lbl] of [["",t("all")],["P0","P0"],["P1","P1"],["P2","P2"]]){
    const cnt=nodeQueryServerFiltered?sevTotals[val]:(val?eventsList.filter(e=>e.severity===val).length:eventsList.length);
    const btn=element("button",undefined,"nq-seg-btn");
    btn.type="button";
    btn.setAttribute("aria-pressed",String(nodeQuerySev===val));
    btn.append(element("span",lbl),element("span",number(cnt),"nq-seg-count"));
    btn.addEventListener("click",()=>{nodeQuerySev=val;renderOverview();maybeTriggerNodeQueryServerSearch();});
    sevSeg.append(btn);
  }
  sevWrap.append(sevSeg);

  const stWrap=element("div",undefined,"nq-filter-group");
  stWrap.append(element("span",t("nqStatusFilter"),"nq-filter-label"));
  const stSeg=element("div",undefined,"nq-seg-group");
  stSeg.setAttribute("role","group");
  stSeg.setAttribute("aria-label",t("nqStatusFilter"));
  const isEvPending=e=>!e.archived&&(alertStatusOf(e)==="open"||alertStatusOf(e)==="investigating");
  const isEvHandled=e=>e.status==="resolved"||e.status==="ignored";
  for(const [val,lbl,cnt] of [
    ["",t("all"),nodeQueryServerFiltered?sum.total_events:eventsList.length],
    ["pending",t("stPending"),nodeQueryServerFiltered?sum.pending_events:eventsList.filter(isEvPending).length],
    ["handled",t("nqStatusHandled"),nodeQueryServerFiltered?sum.handled_events:eventsList.filter(isEvHandled).length],
  ]){
    const btn=element("button",undefined,"nq-seg-btn");
    btn.type="button";
    btn.setAttribute("aria-pressed",String(nodeQueryStatus===val));
    btn.append(element("span",lbl),element("span",number(cnt),"nq-seg-count"));
    btn.addEventListener("click",()=>{nodeQueryStatus=val;renderOverview();maybeTriggerNodeQueryServerSearch();});
    stSeg.append(btn);
  }
  stWrap.append(stSeg);
  container.replaceChildren(sevWrap,stWrap);
}

function renderNodeQueryAlertCards(container, nodeObj, eventsList, cmdsList, kw){
  const writable=canWriteAdmin();
  const isEvPending=e=>!e.archived&&(alertStatusOf(e)==="open"||alertStatusOf(e)==="investigating");
  const isEvHandled=e=>e.status==="resolved"||e.status==="ignored";

  const filtered=nodeQueryServerFiltered?eventsList:eventsList.filter(e=>{
    if(nodeQuerySev&&e.severity!==nodeQuerySev)return false;
    if(nodeQueryStatus==="pending"&&!isEvPending(e))return false;
    if(nodeQueryStatus==="handled"&&!isEvHandled(e))return false;
    if(kw){
      const geo=formatIPGeo(e.target_ip);
      const hay=[
        e.id,e.rule,...(rules.get(e.rule)??[]),e.target_ip,geo?.loc,geo?.isp,geo?.asn,
        e.message,eventMessage(e),e.note,e.updated_by,e.resolution,e.status,resolutionLabel(e.resolution),
        e.evidence?.method,e.evidence?.path,e.evidence?.file_owner,e.evidence?.git_commit,e.ai?.summary
      ].filter(Boolean).join(" ").toLocaleLowerCase(lang);
      if(!hay.includes(kw))return false;
    }
    return true;
  });

  if(!filtered.length){
    container.replaceChildren(element("div",t("nqNoNodeEvents"),"empty"));
    return;
  }

  container.replaceChildren(...filtered.map(e=>{
    const card=element("article",undefined,`nq-card sev-${e.severity||"P2"}`);
    const head=element("div",undefined,"nq-card-head");
    const left=element("div",undefined,"nq-card-left");
    left.append(
      pill(e.severity,{P0:"danger",P1:"warn",P2:"info"}[e.severity]??"neutral"),
      element("span",ruleLabel(e.rule),"nq-card-title")
    );
    if(e.archived&&!e.status){
      left.append(pill(t("nqArchivedBadge"),"neutral"));
    }else{
      const st=alertStatusOf(e);
      left.append(pill(t(statusCopyKey[st]??"stOpen"),statusTone[st]??"neutral"));
      const resText=resolutionLabel(e.resolution);
      if(resText)left.append(pill(resText,"neutral"));
      if(e.archived)left.append(pill(t("nqArchivedBadge"),"neutral"));
    }
    head.append(left,timestamp(e.at));
    card.append(head);

    const meta=element("div",undefined,"nq-card-meta");
    if(e.target_ip){
      meta.append(mono(e.target_ip));
      const geo=formatIPGeo(e.target_ip);
      if(geo?.summary)meta.append(element("span",geo.summary,"ip-geo-inline"));
    }
    if(e.id)meta.append(element("span",e.id,"mono"));
    if(meta.childNodes.length)card.append(meta);

    const msg=eventMessage(e);
    if(msg)card.append(element("div",msg,"nq-card-msg"));

    const evRow=buildEvidenceRow(e);
    if(evRow)card.append(evRow);

    const latestIpCmd=e.target_ip?cmdsList.find(c=>c.target_ip===e.target_ip):null;
    if(latestIpCmd){
      const cmdTone={pending:"info",applied:"ok",dry_run:"warn",failed:"danger",expired:"neutral"}[latestIpCmd.status]??"neutral";
      const cmdKey={pending:"cmdStatusPending",applied:"cmdStatusApplied",dry_run:"cmdStatusDryRun",failed:"cmdStatusFailed",expired:"cmdStatusExpired"}[latestIpCmd.status]??"cmdStatusPending";
      const actKey=latestIpCmd.action==="unban"?"cmdActionUnban":"cmdActionBan";
      const cmdBar=element("div",undefined,"nq-recent-cmd");
      cmdBar.append(
        element("span",t("nqRecentIpCmd")),
        pill(`${t(actKey)} · ${t(cmdKey)}`,cmdTone),
        timestamp(latestIpCmd.updated_at||latestIpCmd.created_at,true)
      );
      card.append(cmdBar);
    }

    if(e.note||e.updated_by||e.resolution||e.ai){
      const chain=element("div",undefined,"nq-chain");
      const chHead=element("div",undefined,"nq-chain-head");
      const chLeft=element("div",undefined,"nq-chain-left");
      chLeft.append(element("strong",t("nqDispositionLabel")));
      const resText=resolutionLabel(e.resolution);
      if(resText)chLeft.append(pill(resText,"ok"));
      chHead.append(chLeft);
      if(e.updated_by||e.updated_at){
        const parts=[];
        if(e.updated_by)parts.push(e.updated_by);
        if(e.updated_at)parts.push(relative(e.updated_at));
        chHead.append(element("span",parts.join(" · "),"muted mono"));
      }
      chain.append(chHead);
      if(e.note)chain.append(element("div",e.note,"nq-chain-note"));
      if(e.ai){
        const det=element("details",undefined,"nq-ai-details");
        const [vKey,vTone]=verdictMeta[e.ai.verdict]??["verdictReview","info"];
        const sumEl=element("summary",t("nqAiDetails"));
        det.append(sumEl);
        const aiBox=element("div",undefined,"ai-inline");
        const aiHead=element("div",undefined,"ai-inline-head");
        aiHead.append(pill(t(vKey),vTone),element("span",e.ai.model||e.ai.provider_name||"AI","muted mono"));
        aiBox.append(aiHead,element("div",e.ai.summary,"ai-inline-summary"));
        if(e.ai.steps?.length){
          const ol=element("ol",undefined,"ai-inline-steps");
          for(const s of e.ai.steps)ol.append(element("li",s));
          aiBox.append(ol);
        }
        det.append(aiBox);
        chain.append(det);
      }
      card.append(chain);
    }

    if(writable&&e.id&&!e.archived){
      const foot=element("div",undefined,"nq-card-foot");
      const ops=element("div",undefined,"row-actions");
      const st=alertStatusOf(e);
      if(isEvPending(e)){
        if(e.severity==="P0"){
          const bHandle=element("button",t("btnHandle"),"primary");bHandle.type="button";
          bHandle.addEventListener("click",()=>openResolveDialog([e],"resolved"));
          ops.append(bHandle);
          if(st!=="investigating"){
            const bInv=element("button",t("markInvestigating"));bInv.type="button";
            bInv.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"investigating"},bInv,"node-query-message"));
            ops.append(bInv);
          }
        }else{
          const bRes=element("button",t("markResolved"));bRes.type="button";
          bRes.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"resolved",resolution:e.severity==="P2"?"normal_deploy":""},bRes,"node-query-message"));
          const bIgn=element("button",t("markIgnored"));bIgn.type="button";
          bIgn.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"ignored",resolution:"false_positive"},bIgn,"node-query-message"));
          const bNote=element("button",t("btnHandle"));bNote.type="button";
          bNote.addEventListener("click",()=>openResolveDialog([e],"resolved"));
          ops.append(bRes,bIgn,bNote);
        }
      }else{
        const bReopen=element("button",t("reopenAlert"));bReopen.type="button";
        bReopen.addEventListener("click",()=>submitAlertStatus({event_ids:[e.id],status:"open"},bReopen,"node-query-message"));
        const bEdit=element("button",t("editNote"));bEdit.type="button";
        bEdit.addEventListener("click",()=>openResolveDialog([e],st));
        ops.append(bReopen,bEdit);
      }
      if(overview?.ai_ready&&!e.ai&&isEvPending(e)){
        const bAI=element("button",t("runAiTriage"));bAI.type="button";
        bAI.addEventListener("click",()=>runSingleAlertAI(e,bAI,false,false));
        ops.append(bAI);
      }
      if(e.target_ip){
        const inAllowlist=(overview?.allowlist??[]).some(a=>a.cidr===e.target_ip);
        if(inAllowlist){
          ops.append(pill(t("allowlistedBadge"),"ok"));
        }else{
          const bBan=element("button",t("banIpBtn"),"danger-btn");bBan.type="button";
          bBan.addEventListener("click",()=>openBanDialog(nodeObj,e.target_ip,ruleLabel(e.rule)));
          ops.append(bBan);
        }
      }
      foot.append(ops);
      card.append(foot);
    }

    return card;
  }));
}

function renderNodeQueryHandledFilters(container, dispList, cmdsList, bansList, auditsList){
  const dispCount=dispList.length;
  const totalCount=dispCount+cmdsList.length+bansList.length+auditsList.length;
  const wrap=element("div",undefined,"nq-filter-group");
  wrap.append(element("span",t("nqRecordKind"),"nq-filter-label"));
  const seg=element("div",undefined,"nq-seg-group");
  seg.setAttribute("role","group");
  seg.setAttribute("aria-label",t("nqRecordKind"));
  for(const [val,lblKey,cnt] of [
    ["all","nqKindAll",totalCount],
    ["disposition","nqKindDisposition",dispCount],
    ["command","nqKindCommand",cmdsList.length],
    ["ban","nqKindBan",bansList.length],
    ["audit","nqKindAudit",auditsList.length],
  ]){
    const btn=element("button",undefined,"nq-seg-btn");
    btn.type="button";
    btn.setAttribute("aria-pressed",String(nodeQueryKind===val));
    btn.append(element("span",t(lblKey)),element("span",number(cnt),"nq-seg-count"));
    btn.addEventListener("click",()=>{nodeQueryKind=val;nodeQueryConfirmUnbanIp="";renderOverview();});
    seg.append(btn);
  }
  wrap.append(seg);
  container.replaceChildren(wrap);
}

function renderNodeQueryHandledCards(container, nodeObj, dispList, cmdsList, bansList, auditsList, kw){
  const writable=canWriteAdmin();
  const entries=[];
  const filterKw=nodeQueryServerFiltered?"":kw;

  if(nodeQueryKind==="all"||nodeQueryKind==="disposition"){
    for(const e of dispList){
      const at=e.updated_at||e.at;
      if(filterKw){
        const geo=formatIPGeo(e.target_ip);
        const hay=[e.id,e.rule,...(rules.get(e.rule)??[]),e.target_ip,geo?.summary,e.note,e.updated_by,e.resolution,resolutionLabel(e.resolution),e.message,eventMessage(e),e.evidence?.path,e.evidence?.method,e.evidence?.git_commit].filter(Boolean).join(" ").toLocaleLowerCase(lang);
        if(!hay.includes(filterKw))continue;
      }
      entries.push({kind:"disposition",at,data:e});
    }
  }
  if(nodeQueryKind==="all"||nodeQueryKind==="command"){
    for(const c of cmdsList){
      const at=c.updated_at||c.created_at;
      if(filterKw){
        const geo=formatIPGeo(c.target_ip);
        const hay=[c.id,c.action,c.target_ip,geo?.summary,c.status,c.reason,c.message,c.requested_by,c.ttl].filter(Boolean).join(" ").toLocaleLowerCase(lang);
        if(!hay.includes(filterKw))continue;
      }
      entries.push({kind:"command",at,data:c});
    }
  }
  if(nodeQueryKind==="all"||nodeQueryKind==="ban"){
    for(const b of bansList){
      const at=b.created_at;
      if(filterKw){
        const geo=formatIPGeo(b.ip);
        const hay=[b.ip,geo?.summary,b.rule,...(rules.get(b.rule)??[]),b.reason,b.backend].filter(Boolean).join(" ").toLocaleLowerCase(lang);
        if(!hay.includes(filterKw))continue;
      }
      entries.push({kind:"ban",at,data:b});
    }
  }
  if(nodeQueryKind==="all"||nodeQueryKind==="audit"){
    for(const a of auditsList){
      const at=a.at;
      if(filterKw){
        const actLabel=actions.has(a.action)?actions.get(a.action).join(" "):a.action;
        const hay=[a.action,actLabel,a.actor,a.source_ip,a.result,a.detail,a.level].filter(Boolean).join(" ").toLocaleLowerCase(lang);
        if(!hay.includes(filterKw))continue;
      }
      entries.push({kind:"audit",at,data:a});
    }
  }

  entries.sort((a,b)=>(Date.parse(b.at)||0)-(Date.parse(a.at)||0));

  if(!entries.length){
    container.replaceChildren(element("div",t("nqNoHandledRecords"),"empty"));
    return;
  }

  container.replaceChildren(...entries.map(item=>{
    const card=element("article",undefined,`nq-card kind-${item.kind}`);
    const head=element("div",undefined,"nq-card-head");
    const left=element("div",undefined,"nq-card-left");

    if(item.kind==="disposition"){
      const e=item.data;
      const st=alertStatusOf(e);
      left.append(
        pill(t("nqKindDisposition"),"ok"),
        pill(e.severity,{P0:"danger",P1:"warn",P2:"info"}[e.severity]??"neutral"),
        element("span",ruleLabel(e.rule),"nq-card-title"),
        pill(t(statusCopyKey[st]??"stResolved"),statusTone[st]??"ok")
      );
      const resText=resolutionLabel(e.resolution);
      if(resText)left.append(pill(resText,"neutral"));
      head.append(left,timestamp(item.at));
      card.append(head);

      const meta=element("div",undefined,"nq-card-meta");
      if(e.target_ip){
        meta.append(mono(e.target_ip));
        const geo=formatIPGeo(e.target_ip);
        if(geo?.summary)meta.append(element("span",geo.summary,"ip-geo-inline"));
      }
      if(e.updated_by)meta.append(element("span",`${t("actor")}: ${e.updated_by}`));
      if(meta.childNodes.length)card.append(meta);
      const msg=e.note||eventMessage(e);
      if(msg)card.append(element("div",msg,"nq-card-msg"));
    }else if(item.kind==="command"){
      const c=item.data;
      const cmdTone={pending:"info",applied:"ok",dry_run:"warn",failed:"danger",expired:"neutral"}[c.status]??"neutral";
      const cmdKey={pending:"cmdStatusPending",applied:"cmdStatusApplied",dry_run:"cmdStatusDryRun",failed:"cmdStatusFailed",expired:"cmdStatusExpired"}[c.status]??"cmdStatusPending";
      left.append(
        pill(t("nqKindCommand"),"info"),
        pill(t(c.action==="unban"?"cmdActionUnban":"cmdActionBan"),c.action==="ban"?"danger":"info"),
        pill(t(cmdKey),cmdTone)
      );
      if(c.ttl)left.append(pill(c.ttl==="permanent"?t("banPermanent"):c.ttl,"neutral mono"));
      head.append(left,timestamp(item.at));
      card.append(head);

      const meta=element("div",undefined,"nq-card-meta");
      if(c.target_ip){
        meta.append(mono(c.target_ip));
        const geo=formatIPGeo(c.target_ip);
        if(geo?.summary)meta.append(element("span",geo.summary,"ip-geo-inline"));
      }
      if(c.requested_by)meta.append(element("span",`${t("actor")}: ${c.requested_by}`));
      if(c.id)meta.append(element("span",c.id,"mono"));
      card.append(meta);
      if(c.message||c.reason)card.append(element("div",c.message||c.reason,"nq-card-msg"));
    }else if(item.kind==="ban"){
      const b=item.data;
      left.append(
        pill(t("nqKindBan"),"danger"),
        element("span",b.ip,"nq-card-title mono"),
        pill(b.permanent?t("banPermanent"):`${t("expires")}: ${date(b.expires_at)}`,b.permanent?"danger":"warn"),
        pill(b.backend,"neutral mono")
      );
      head.append(left,timestamp(b.created_at));
      card.append(head);

      const meta=element("div",undefined,"nq-card-meta");
      const geo=formatIPGeo(b.ip);
      if(geo?.summary)meta.append(element("span",geo.summary,"ip-geo-inline"));
      if(b.rule)meta.append(element("span",ruleLabel(b.rule)));
      if(meta.childNodes.length)card.append(meta);
      if(b.reason)card.append(element("div",b.reason,"nq-card-msg"));

      if(writable){
        const foot=element("div",undefined,"nq-card-foot");
        const ops=element("div",undefined,"row-actions");
        if(nodeQueryConfirmUnbanIp===b.ip){
          const box=element("div",undefined,"nq-confirm-inline");
          box.append(element("span",t("nqConfirmUnban")));
          const bYes=element("button",t("nqConfirmBtn"),"danger-btn");bYes.type="button";
          bYes.addEventListener("click",()=>executeNodeQueryUnban(nodeObj,b.ip,bYes));
          const bNo=element("button",t("btnCancel"));bNo.type="button";
          bNo.addEventListener("click",()=>{nodeQueryConfirmUnbanIp="";renderOverview();});
          box.append(bYes,bNo);
          ops.append(box);
        }else{
          const bUnban=element("button",t("unbanIpBtn"));bUnban.type="button";
          bUnban.addEventListener("click",()=>{nodeQueryConfirmUnbanIp=b.ip;renderOverview();});
          ops.append(bUnban);
        }
        foot.append(ops);
        card.append(foot);
      }
    }else{
      const a=item.data;
      const actLabel=actions.has(a.action)?actions.get(a.action)[localeIndex()]:a.action;
      left.append(
        pill(t("nqKindAudit"),"info"),
        pill(t(a.level==="security"?"security":"normal"),a.level==="security"?"warn":"neutral"),
        element("span",actLabel,"nq-card-title"),
        pill(t({success:"success",failure:"failure",locked:"rateLimited"}[a.result]??"success"),{success:"ok",failure:"danger",locked:"warn"}[a.result]??"neutral")
      );
      head.append(left,timestamp(a.at));
      card.append(head);

      const meta=element("div",undefined,"nq-card-meta");
      if(a.actor)meta.append(element("span",`${t("actor")}: ${a.actor}`));
      if(a.source_ip)meta.append(mono(a.source_ip));
      meta.append(element("span",a.action,"mono"));
      card.append(meta);
      if(a.detail)card.append(element("div",a.detail,"nq-card-msg mono"));
    }

    return card;
  }));
}

function render(){if(!session?.authenticated)return;renderOverview();if(activeTab==="audit")renderAudit();if(activeTab==="notifications")renderNotifications();if(activeTab==="ai")renderAI();if(activeTab==="retention")renderRetention();for(const id of ["dashboard-message","group-message","node-query-message","alerts-message","bans-message","notify-message","ai-message","retention-message","triage-message"])renderNotice(id);}
function setLoginDisabled(disabled){for(const btn of document.querySelectorAll('#password-form [type="submit"], #token-form [type="submit"]'))btn.disabled=disabled;}
function lockout(seconds){lockUntil=Date.now()+seconds*1000;setLoginDisabled(true);const update=()=>{const remaining=Math.max(0,Math.ceil((lockUntil-Date.now())/1000));if(remaining){notice("login-message","locked","danger",()=>number(remaining));setTimeout(update,Math.min(1000,remaining*1000));}else{loginBusy=false;setLoginDisabled(false);notice("login-message","lockEnded","info");}};update();}
function renderLogin(){const enabled=session?.password_login_enabled===true;$("password-form").hidden=!enabled;$("token-details").hidden=false;$("token-details").open=!enabled;$("token-form").hidden=false;$("login").hidden=false;$("startup").hidden=true;$("dashboard").hidden=true;}
function expireSession(){sessionGen++;abortNodeQuery();session={authenticated:false,password_login_enabled:Boolean(session?.password_login_enabled),version:session?.version??""};overview=null;audit=null;retention=null;triageData=null;triageDirty=false;notificationsData=null;aiData=null;nodeQueryData=null;nodeQuerySelectedId="";nodeQueryFetchedId="";nodeQueryServerFiltered=false;nodeQueryConfirmUnbanIp="";updated=null;selectedNodeIDs.clear();selectedAlertIDs.clear();groupMgrOpen=false;renamingGroupId=null;$("account").hidden=true;renderLogin();}
async function checkSession(){try{session=await request(api.session);$("version").textContent=session.version?`v${session.version}`:"";$("retention-form").hidden=false;$("version").hidden=!session.version;if(session.authenticated){$("startup").hidden=true;$("login").hidden=true;$("dashboard").hidden=false;$("account").hidden=false;$("username-badge").textContent=session.username||t("tokenUser");requestAnimationFrame(scrollActiveTabIntoView);if(!overview)await refreshAll();else render();}else{$("account").hidden=true;renderLogin();}}catch{session=null;$("startup-message").textContent=t("sessionError");$("retry").hidden=false;}}
async function refreshOverview(){const gen=sessionGen;const next=await request(api.overview);if(gen!==sessionGen)return;overview=next;updated=new Date().toISOString();const prevReq=nodeQueryRequest;render();if(activeTab==="node-query"&&nodeQuerySelectedId&&nodeQueryRequest===prevReq)await loadNodeQueryRecords(nodeQuerySelectedId,{silent:true,serverFilter:nodeQueryServerFiltered});}
async function refreshPanel(){if(panelRequest)panelRequest.abort();panelRequest=new AbortController();if(activeTab==="audit")audit=await request(api.audit,{signal:panelRequest.signal});else if(activeTab==="notifications")notificationsData=await request(api.notifications,{signal:panelRequest.signal});else if(activeTab==="ai")aiData=await request(api.aiSettings,{signal:panelRequest.signal});else if(activeTab==="retention"){const [r,tp]=await Promise.all([request(api.retention,{signal:panelRequest.signal}),request(api.triageSettings,{signal:panelRequest.signal})]);retention=r;triageData=tp;}render();}
async function refreshAll(){if(refreshRequest)return;refreshRequest=true;notice("dashboard-message");if(!overview)render();try{await refreshOverview();if(["audit","notifications","ai","retention"].includes(activeTab))await refreshPanel();}catch(e){if(e.status===401){notice("login-message","expired");expireSession();}else if(e.name!=="AbortError")notice("dashboard-message","loadError");}finally{refreshRequest=false;render();}}
function initTabs(){const tabs=[...document.querySelectorAll('[role="tab"]')];const nav=$("tabs-nav");const activate=tab=>{activeTab=tab.id.slice(4);$("dashboard").dataset.tab=activeTab;for(const item of tabs){const selected=item===tab;item.setAttribute("aria-selected",String(selected));item.tabIndex=selected?0:-1;$(item.getAttribute("aria-controls")).hidden=!selected;}tab.scrollIntoView({behavior:"instant",block:"nearest",inline:"center"});requestAnimationFrame(syncTabsScroll);render();if(["audit","notifications","ai","retention"].includes(activeTab))refreshPanel().catch(e=>{if(e.status===401){notice("login-message","expired");expireSession();}else if(e.name!=="AbortError")notice("dashboard-message","loadError");});};$("dashboard").dataset.tab=activeTab;if(nav)nav.addEventListener("scroll",syncTabsScroll,{passive:true});window.addEventListener("resize",syncTabsScroll);for(const tab of tabs){tab.addEventListener("click",()=>activate(tab));tab.addEventListener("keydown",event=>{if(!["ArrowLeft","ArrowRight","Home","End"].includes(event.key))return;event.preventDefault();const index=tabs.indexOf(tab),next=event.key==="Home"?0:event.key==="End"?tabs.length-1:(index+(event.key==="ArrowRight"?1:-1)+tabs.length)%tabs.length;tabs[next].focus();activate(tabs[next]);});}}
function paintLanguage(){document.documentElement.lang=lang;for(const el of document.querySelectorAll("[data-t]")){const key=el.dataset.t;if(copy[key])el.textContent=t(key);}for(const el of document.querySelectorAll("[data-placeholder]"))el.placeholder=t(el.dataset.placeholder);for(const el of document.querySelectorAll("[data-label]"))el.setAttribute("aria-label",t(el.dataset.label));$("language").setAttribute("aria-label",lang==="zh-CN"?"Switch language to English":"切换为中文");$("password-toggle").textContent=$("password").type==="password"?t("show"):t("hide");document.title=`VPSGuard${session?.version?` · v${session.version}`:""}`;for(const id of ["login-message","dashboard-message","group-message","node-query-message","alerts-message","notify-message","ai-message","retention-message","triage-message"])renderNotice(id);render();}

document.documentElement.dataset.theme=preference("vpsguard_theme",["system","light","dark"],"system");$("theme").value=document.documentElement.dataset.theme;$("theme").addEventListener("change",()=>{document.documentElement.dataset.theme=$("theme").value;persist("vpsguard_theme",$("theme").value);});
$("language").addEventListener("click",()=>{lang=lang==="zh-CN"?"en":"zh-CN";persist("vpsguard_lang",lang);paintLanguage();});
$("retry").addEventListener("click",checkSession);
$("password-toggle").addEventListener("click",()=>{$("password").type=$("password").type==="password"?"text":"password";$("password-toggle").textContent=$("password").type==="password"?t("show"):t("hide");});
function bindLogin(form,kind){form.addEventListener("submit",async event=>{event.preventDefault();if(loginBusy||Date.now()<lockUntil)return;loginBusy=true;const button=form.querySelector('[type="submit"]');button.disabled=true;notice("login-message");const body=kind==="password"?{username:$("login-user").value,password:$("password").value,remember:$("password-remember").checked}:{token:$("token").value,remember:$("token-remember").checked};try{await request(api.login,{method:"POST",body});$("password").value="";$("token").value="";loginBusy=false;await checkSession();}catch(e){loginBusy=false;if(e.status===429){lockout(e.seconds||900);}else notice("login-message",e.status===401?(kind==="password"?"badPassword":"badToken"):"loginError");}finally{button.disabled=Date.now()<lockUntil;}});}
bindLogin($("password-form"),"password");bindLogin($("token-form"),"token");
$("logout").addEventListener("click",async()=>{if(signingOut)return;signingOut=true;sessionGen++;abortNodeQuery();$("logout").disabled=true;try{await request(api.logout,{method:"POST",body:{}});session=null;overview=null;audit=null;retention=null;triageData=null;triageDirty=false;notificationsData=null;nodeQueryData=null;nodeQuerySelectedId="";nodeQueryFetchedId="";nodeQueryServerFiltered=false;nodeQueryConfirmUnbanIp="";updated=null;selectedNodeIDs.clear();selectedAlertIDs.clear();groupMgrOpen=false;renamingGroupId=null;await checkSession();}catch(e){if(e.status===401){expireSession();}else notice("dashboard-message","logoutError");}finally{signingOut=false;$("logout").disabled=false;}});

$("toggle-group-mgr").addEventListener("click",()=>{groupMgrOpen=!groupMgrOpen;if(!groupMgrOpen){renamingGroupId=null;notice("group-message");}renderOverview();});
$("close-group-mgr").addEventListener("click",()=>{groupMgrOpen=false;renamingGroupId=null;notice("group-message");renderOverview();});
$("group-create-form").addEventListener("submit",e=>{e.preventDefault();createGroup($("group-new-name").value);});
$("batch-group-apply").addEventListener("click",()=>assignNodes([...selectedNodeIDs],$("batch-group-select").value,$("batch-group-apply")));
$("batch-group-clear").addEventListener("click",()=>{selectedNodeIDs.clear();renderOverview();});

const jumpToAlerts=()=>{alertStatusFilter="pending";$("tab-alerts").click();};
$("kpi-alerts").addEventListener("click",jumpToAlerts);
$("kpi-alerts").addEventListener("keydown",ev=>{if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();jumpToAlerts();}});

$("toggle-scan-noise").addEventListener("click",()=>{
  hideScanNoise=!hideScanNoise;
  renderOverview();
});

const selectedAlertsList=()=>{
  const evMap=new Map((overview?.events??[]).filter(e=>e.id).map(e=>[e.id,e]));
  return [...selectedAlertIDs].map(id=>evMap.get(id)).filter(Boolean);
};
$("ab-investigating").addEventListener("click",()=>{const list=selectedAlertsList();if(list.length)submitAlertStatus({event_ids:list.map(e=>e.id),status:"investigating"},$("ab-investigating"));});
$("ab-resolved").addEventListener("click",()=>{
  const list=selectedAlertsList();if(!list.length)return;
  if(list.some(e=>e.severity==="P0"))openResolveDialog(list,"resolved");
  else submitAlertStatus({event_ids:list.map(e=>e.id),status:"resolved"},$("ab-resolved"));
});
$("ab-ignored").addEventListener("click",()=>{
  const list=selectedAlertsList();if(!list.length)return;
  if(list.some(e=>e.severity==="P0"))openResolveDialog(list,"ignored");
  else submitAlertStatus({event_ids:list.map(e=>e.id),status:"ignored",resolution:"false_positive"},$("ab-ignored"));
});
$("ab-reopen").addEventListener("click",()=>{const list=selectedAlertsList();if(list.length)submitAlertStatus({event_ids:list.map(e=>e.id),status:"open"},$("ab-reopen"));});
$("ab-clear").addEventListener("click",()=>{selectedAlertIDs.clear();renderOverview();});

for(const btn of document.querySelectorAll("#rd-status-group .choice-pill")){
  btn.addEventListener("click",()=>{if(!resolveModalState)return;resolveModalState.targetStatus=btn.dataset.status;syncResolveDialogPills();});
}
for(const btn of document.querySelectorAll("#rd-res-group .choice-pill")){
  btn.addEventListener("click",()=>{if(!resolveModalState)return;resolveModalState.resolution=resolveModalState.resolution===btn.dataset.res?"":btn.dataset.res;syncResolveDialogPills();});
}
const closeResolveDialog=()=>{const dlg=$("resolve-dialog");if(dlg.open)dlg.close();resolveModalState=null;};
$("rd-close").addEventListener("click",closeResolveDialog);
$("rd-cancel").addEventListener("click",closeResolveDialog);
$("rd-ai-run").addEventListener("click",()=>{
  const single=resolveModalState?.events?.length===1?resolveModalState.events[0]:null;
  if(single)runSingleAlertAI(single,$("rd-ai-run"),Boolean(single.ai),true);
});
$("rd-ai-apply").addEventListener("click",()=>{
  const single=resolveModalState?.events?.length===1?resolveModalState.events[0]:null;
  const tr=single?.ai;
  if(!tr)return;
  if(["resolved","ignored","investigating"].includes(tr.suggested_act))resolveModalState.targetStatus=tr.suggested_act;
  resolveModalState.resolution=tr.suggested_res;
  $("rd-note").value=tr.summary.slice(0,250);
  syncResolveDialogPills();
  $("rd-error").hidden=false;
  $("rd-error").className="notice info";
  $("rd-error").textContent=t("aiApplied");
});
$("resolve-form").addEventListener("submit",async ev=>{
  ev.preventDefault();
  if(!resolveModalState||writing)return;
  const note=$("rd-note").value.trim();
  const {eventIds,hasP0,targetStatus,resolution}=resolveModalState;
  if(hasP0&&(targetStatus==="resolved"||targetStatus==="ignored")&&!resolution&&!note){
    $("rd-error").hidden=false;
    $("rd-error").className="notice danger";
    $("rd-error").textContent=t("p0NeedReason");
    return;
  }
  $("rd-error").hidden=true;
  const feedbackId=activeTab==="alerts"?"alerts-message":activeTab==="node-query"?"node-query-message":"dashboard-message";
  const ok=await submitAlertStatus({event_ids:eventIds,status:targetStatus,resolution,note},$("rd-submit"),feedbackId);
  if(ok)closeResolveDialog();
});

for(const btn of document.querySelectorAll("#bd-ttl-group .choice-pill")){
  btn.addEventListener("click",()=>{if(!banModalState)return;banModalState.ttl=btn.dataset.ttl;syncBanDialogPills();});
}
const closeBanDialog=()=>{const dlg=$("ban-dialog");if(dlg.open)dlg.close();banModalState=null;};
$("bd-close").addEventListener("click",closeBanDialog);
$("bd-cancel").addEventListener("click",closeBanDialog);
$("ban-form").addEventListener("submit",async ev=>{
  ev.preventDefault();
  if(!banModalState||writing)return;
  writing=true;$("bd-submit").disabled=true;$("bd-error").hidden=true;
  try{
    const {nodeId,nodeLabel,ip,ttl}=banModalState;
    const reason=$("bd-reason").value.trim();
    await request(`/api/v1/nodes/${encodeURIComponent(nodeId)}/actions`,{method:"POST",body:{action:"ban",target_ip:ip,ttl,reason}});
    closeBanDialog();
    await refreshOverview();
    const ttlLabel=ttl==="permanent"?t("banPermanent"):ttl;
    const banFeedbackId=activeTab==="bans"?"bans-message":activeTab==="node-query"?"node-query-message":"alerts-message";
    notice(banFeedbackId,"remoteBanQueued","ok",nodeLabel,ip,ttlLabel);
  }catch(e){
    $("bd-error").hidden=false;
    $("bd-error").textContent=t("remoteActionErr",e.detail||e.message);
  }finally{writing=false;$("bd-submit").disabled=false;}
});

$("allowlist-form").addEventListener("submit",async ev=>{
  ev.preventDefault();
  if(writing)return;
  const cidr=$("al-cidr").value.trim(), note=$("al-note").value.trim();
  if(!cidr)return;
  writing=true;$("al-submit").disabled=true;notice("allowlist-message");
  try{
    const res=await request(api.allowlist,{method:"POST",body:{cidr,note}});
    $("al-cidr").value="";$("al-note").value="";
    await refreshOverview();
    notice("allowlist-message","allowlistAdded","ok",res?.entry?.cidr||cidr);
  }catch(e){
    notice("allowlist-message","allowlistErr","danger",e.detail||e.message);
  }finally{writing=false;$("al-submit").disabled=false;}
});

$("ai-goto-alerts").addEventListener("click",()=>{alertStatusFilter="pending";$("tab-alerts").click();});
$("ai-add-toggle").addEventListener("click",()=>{resetAIProviderForm(true);renderAI();$("ai-provider-form").scrollIntoView({behavior:"smooth",block:"nearest"});});
$("ai-auto-resolve").addEventListener("change",()=>{$("ai-auto-resolve-card").dataset.selected=String($("ai-auto-resolve").checked);});
$("ap-cancel").addEventListener("click",()=>{resetAIProviderForm(false);renderAI();});
$("ap-key-toggle").addEventListener("click",()=>{$("ap-key").type=$("ap-key").type==="password"?"text":"password";$("ap-key-toggle").textContent=$("ap-key").type==="password"?t("show"):t("hide");});
$("ap-endpoint-toggle").addEventListener("click",()=>{aiEndpointExpanded=true;syncAIEndpointUI();$("ap-url").focus();});
$("ap-fetch-models").addEventListener("click",fetchAIModels);
$("ap-model").addEventListener("input",renderAIModelChips);
$("ap-model-filter").addEventListener("input",renderAIModelChips);
$("ai-mode-manual").addEventListener("change",syncAITriggerUI);
$("ai-mode-auto").addEventListener("change",syncAITriggerUI);
for(const btn of document.querySelectorAll("#ai-lang-group .choice-pill")){
  btn.addEventListener("click",()=>{aiSelectedLang=btn.dataset.lang;syncAILangPills();});
}
$("ai-policy-form").addEventListener("submit",async ev=>{
  ev.preventDefault();if(writing)return;notice("ai-message");
  const isAuto=$("ai-mode-auto").checked;
  const sevs=["P0","P1","P2"].filter(s=>$(`ai-auto-${s.toLowerCase()}`).checked);
  if(isAuto&&!sevs.length){notice("ai-message","notifyNeedSev");return;}
  writing=true;$("ai-policy-submit").disabled=true;
  try{
    aiData=await request(api.aiSettings,{method:"PUT",body:{
      default_provider_id:$("ai-default-provider").value,
      auto_analyze:isAuto,
      auto_resolve_low_risk:$("ai-auto-resolve").checked,
      auto_severities:sevs.length?sevs:["P0"],
      max_per_hour:Number($("ai-max-hour").value),
      language:aiSelectedLang,
    }});
    notice("ai-message","aiPolicySaved","ok");render();
  }catch(e){notice("ai-message","aiSaveErr","danger",e.detail||e.message);}
  finally{writing=false;$("ai-policy-submit").disabled=false;}
});
$("ai-provider-form").addEventListener("submit",ev=>{ev.preventDefault();saveAIProvider(true);});
$("ap-submit-only").addEventListener("click",()=>saveAIProvider(false));
resetAIProviderForm(false);

function resetNotifySecretForType(){ $("nf-secret").value="";$("nf-clear-secret").checked=false; }
$("nf-kind").addEventListener("change",()=>{resetNotifySecretForType();syncNotifyFormFields(true);});
$("nf-sms-format").addEventListener("change",()=>{resetNotifySecretForType();syncNotifyFormFields(false);});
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
    if(type==="feishu"||(type==="sms"&&format==="hmac-json")){const sec=$("nf-secret").value.trim();if(sec)payload.secret=sec;if($("nf-clear-secret").checked)payload.clear_secret=true;}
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
$("nq-node-search").addEventListener("input",()=>renderOverview());
$("nq-keyword").addEventListener("input",()=>{renderOverview();maybeTriggerNodeQueryServerSearch();});
$("nq-mobile-toggle").addEventListener("click",()=>{nodeQueryMobileOpen=!nodeQueryMobileOpen;renderOverview();});
$("nq-refresh-node").addEventListener("click",()=>{if(nodeQuerySelectedId){nodeQueryFetchedId="";loadNodeQueryRecords(nodeQuerySelectedId,{serverFilter:nodeQueryServerFiltered});}});
for(const id of ["severity","node","keyword"])$(id).addEventListener(id==="keyword"?"input":"change",()=>{selectedAlertIDs.clear();renderOverview();});
$("audit-level").addEventListener("change",renderAudit);
$("all-alerts").addEventListener("click",event=>{event.preventDefault();$("tab-alerts").click();});
$("retention-form").addEventListener("input",()=>{retentionDirty=true;notice("retention-message");});
$("retention-form").addEventListener("submit",async event=>{event.preventDefault();if(writing)return;const interval=$("interval").value.trim(),duration=/^(\d+)(m|h)$/.exec(interval),amount=duration?Number(duration[1])*(duration[2]==="h"?60:1):0,days=Number($("normal-days").value),max=Number($("normal-max").value);if(!Number.isInteger(days)||days<1||days>3650||!Number.isInteger(max)||max<1||max>500||amount<5||amount>10080){notice("retention-message","invalidPolicy");return;}writing=true;try{retention=await request(api.retention,{method:"PUT",body:{normal_days:days,normal_max_mb:max,cleanup_interval:interval}});retentionDirty=false;notice("retention-message","saved","ok");render();}catch(e){notice("retention-message",e.status===400?"invalidPolicy":"saveError");}finally{writing=false;}});
$("cleanup").addEventListener("click",async()=>{if(writing)return;writing=true;$("cleanup").disabled=true;try{const result=await request(api.cleanup,{method:"POST",body:{}});notice("retention-message","cleaned","ok",number(result.removed),bytes(result.freed_bytes));retention=await request(api.retention);retentionDirty=false;render();}catch{notice("retention-message","cleanupError");}finally{writing=false;$("cleanup").disabled=false;}});
$("triage-policy-form").addEventListener("input",()=>{triageDirty=true;notice("triage-message");});
$("triage-policy-form").addEventListener("submit",async event=>{
  event.preventDefault();
  if(writing||!(session?.password_login_enabled&&session?.auth_method==="password"))return;
  writing=true;
  $("tp-submit").disabled=true;
  notice("triage-message");
  const body={
    auto_archive_scan_noise:$("tp-scan-noise").checked,
    auto_archive_verified_deploy:$("tp-verified-deploy").checked,
    auto_archive_banned:$("tp-banned").checked,
    auto_archive_verified_deploy_p0:$("tp-verified-deploy-p0").checked,
    auto_resolve_banned_p0:$("tp-banned-p0").checked,
    auto_suppress_blocked_banned_p0:$("tp-suppress-blocked-banned-p0").checked,
  };
  try{
    const res=await request(api.triageSettings,{method:"PUT",body});
    triageData={policy:res.policy};
    triageDirty=false;
    if((res.auto_closed??0)>0)notice("triage-message","triageSavedClosed","ok",number(res.auto_closed));
    else notice("triage-message","triageSaved","ok");
    await refreshOverview();
  }catch(e){
    notice("triage-message","triageSaveErr","danger",e.detail||e.message);
  }finally{
    writing=false;
    $("tp-submit").disabled=false;
  }
});
initTabs();paintLanguage();checkSession();setInterval(()=>{if(session?.authenticated&&$("auto").checked&&!document.hidden)refreshAll();},15000);
