'use strict';
/* code-analyzer v3 — the evaluation page: a conversation with the agent on the left, the list on the right.
 * Every step also has a button, so the page works with the model lane off.
 * All server data is untrusted (paths, messages, source lines): it reaches the page only through
 * textContent / createTextNode / setAttribute.  No HTML strings are ever parsed. */

const $ = (id) => document.getElementById(id);

// -- language -----------------------------------------------------------------------------------
/* The page's words are written in Chinese and looked up in static/i18n.json for English and Spanish
 * (gettext style: the Chinese is the key, so a missing entry still shows something readable).
 * {name} in a key is a placeholder; an entry may be {one, other}, chosen by the n placeholder. */
const LANGS = [['zh', '中文'], ['en', 'English'], ['es', 'Español']];
const LANG_KEY = 'code-analyzer.lang';
let LANG = 'zh';
let CATALOG = {};

function pickLang() {
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (LANGS.some(([code]) => code === saved)) return saved;
  } catch (e) { /* storage unavailable: fall back to the browser's languages */ }
  for (const tag of navigator.languages || [navigator.language || '']) {
    const code = String(tag).slice(0, 2).toLowerCase();
    if (LANGS.some(([c]) => c === code)) return code;
  }
  return 'zh';
}

async function loadLang() {
  LANG = pickLang();
  document.documentElement.lang = { zh: 'zh-CN', en: 'en', es: 'es' }[LANG];
  if (LANG === 'zh') return;
  try {
    const res = await fetch('static/i18n.json', { credentials: 'same-origin' });
    CATALOG = (await res.json())[LANG] || {};
  } catch (e) {
    CATALOG = {};  // the page still works, in Chinese
  }
}

function t(key, vars) {
  let text = LANG === 'zh' ? key : (CATALOG[key] === undefined ? key : CATALOG[key]);
  if (text && typeof text === 'object') text = vars && vars.n === 1 ? text.one : text.other;
  if (!vars) return text;
  return text.replace(/\{(\w+)\}/g, (all, name) => (vars[name] === undefined ? all : String(vars[name])));
}

/** The URL with the page's language on it: the server words its answers (conclusion, timeline) in it. */
function withLang(url) {
  return `${url}${url.includes('?') ? '&' : '?'}lang=${LANG}`;
}

function setLang(code) {
  try { localStorage.setItem(LANG_KEY, code); } catch (e) { /* the choice lasts this page only */ }
  window.location.reload();
}

/** Tables of words, written in Chinese below: translated once the catalogue is in. */
function localizeTables() {
  for (const table of [LEVEL_TEXT, SFR_BASIS, STATUS, PARTS, PROFILE_STATUS, CONF, BLOCK_KIND, JOB_KIND, VERDICT,
    DEPTH, JOB_STATUS, WHY, ROLES, LEVEL_ZH, PART_ZH]) {
    for (const key of Object.keys(table)) table[key] = t(table[key]);
  }
  for (const key of Object.keys(BASIS)) BASIS[key] = BASIS[key].map((text) => t(text));
}

/** index.html is written in Chinese: data-t (text), data-t-aria, data-t-placeholder carry the key. */
function localizeStatic() {
  for (const el of document.querySelectorAll('[data-t]')) el.textContent = t(el.dataset.t);
  for (const el of document.querySelectorAll('[data-t-aria]')) el.setAttribute('aria-label', t(el.dataset.tAria));
  for (const el of document.querySelectorAll('[data-t-placeholder]')) el.placeholder = t(el.dataset.tPlaceholder);
  const pick = $('lang');
  for (const [code, name] of LANGS) pick.appendChild(h('option', { value: code }, name));
  pick.value = LANG;
  pick.addEventListener('change', () => setLang(pick.value));
}

// -- vocabulary -------------------------------------------------------------------------------
const LEVEL_TEXT = { error: 'Error', warning: 'Warning', style: 'Style', information: 'Information', unmapped: '未分级' };
const BASIS = {
  'native-exact': ['原生', '工具原生等级，精确映射'],
  'evaluator-rule': ['规则', '评估员确认的分级规则'],
  analyst: ['人工', '分析员采纳'],
  proposed: ['建议', '建议规则，未生效，需人工核实'],
  'ai-proposed': ['AI', 'AI 建议，未生效'],
};
const SFR_BASIS = {
  family: '缺陷族直接相关（强）', tsfi: 'TSFI 可达（强）', analyst: '分析员指定（强）', 'ai-confirmed': 'AI 已确认（强）',
  keyword: '路径或函数名关键词（弱）', 'module-default': 'TOE 模块默认关联（弱）',
};
const STRONG_SFR = new Set(['family', 'tsfi', 'analyst', 'ai-confirmed']);
const STATUS = { open: '未处置', confirmed: '确认', false_positive: '误报', not_exploitable: '不可利用', needs_test: '需测试' };
const PARTS = { main: '主分区', unmapped: '未分级（需人工核实）', below: '低于阈值' };
const PROFILE_STATUS = { builtin: '内置', draft: '草稿', confirmed: '已确认' };
const CONF = { client: '客户·仅本地 GPU', public: '公开代码' };
const BLOCK_KIND = {
  event: '事件', job: '任务', summary: '清单', status: '标记', export: '导出', profile: '档案',
  user: '评估员', queued: '排队', agent: 'agent', tool: '工具', approval: '批准卡', error: '出错',
};
const JOB_KIND = { quick: '自动审查', static: '跑工具', extract: '档案抽取', reindex: '重建清单', patch: '构建上下文补丁', review: 'AI 审查', compile_db: '编译数据库' };
const VERDICT = { CONFIRMED: '成立', LIKELY: '可能成立', UNCERTAIN: '无法判定', FALSE_POSITIVE: 'AI 认为误报', none: '未核实' };
const DEPTH = { quick: '只核实清单条目（T1）', normal: '核实条目 + 查看无告警的 SFR 相关代码（T1 + T2）',
  full: '全面审查：核实条目 + 每个函数都读一遍（耗时最长，可分几次跑完）' };
const JOB_STATUS = { running: '运行中', finished: '已完成', failed: '失败', stopped: '已停止' };
const WHY = { level: '等级', strong_sfr: '强 SFR 关联', tsfi_near: '靠近 TSFI', security_family: '安全相关缺陷族',
  engines_agree: '多引擎一致', build_aware: '构建感知' };
const TOOLS = ['cppcheck', 'flawfinder', 'gcc', 'splint'];
const ROLES = { security_target: 'Security Target', test_plan: '测试计划' };
const TABS = ['conclusion', 'list', 'evidence', 'profile', 'coverage', 'agents', 'tasks'];
const LAST_KEY = 'code-analyzer.lastEvaluation';
const MAX_DOCUMENT = 64 * 1024 * 1024;
const BLANK_FILTERS = { level: '', module: '', sfr: '', status: '', path: '', sort: 'priority' };

// -- the one state object -----------------------------------------------------------------------
const S = {
  app: null,          // GET /api/state
  id: null,           // the open evaluation
  ev: null,           // GET /api/e/<id>
  tab: 'conclusion',
  stream: null,
  blockIds: new Set(),
  jobStatus: new Map(),
  filters: { ...BLANK_FILTERS },
  pages: { main: 1, unmapped: 1 },
  picked: new Set(),  // unmapped entries ticked for 采纳建议等级
  listEls: null,      // {main, unmapped} section elements while 清单 is shown
  acceptBtn: null,
  exportOpen: false,
  exportResult: null,
  pvId: null,         // the entry shown in 证据
  pv: null,           // GET /pvs/<pv_id>
  source: null,
  sourceLine: 0,
  radius: 12,
  srcEl: null,
  tools: new Set(),
  runBtn: null,
  jobsEl: null,
  toml: '',
  tomlSha: '',
  tomlDirty: false,
  tomlError: '',
  confirmBy: '',
  docs: [],
  extractJob: '',
  coverage: null,     // GET /coverage while 覆盖 is shown
  reviewForm: { sfr: '', module: '', partition: '', depth: 'quick', channel: 'local', lens: '' },
  models: null,       // GET /api/models: what the local host serves, for the review-model picker
  reviewModel: '',    // the model reviews started from this page use; '' = the configured one
  lenses: null,       // GET /api/lenses (the review agents)
  agentSel: '',       // the agent shown in 审查 Agent
  agentEdit: null,    // {id, title, body, symbols, rule_families} while one is being written
  agentTarget: '',    // a unit to preview as soon as 审查 Agent opens
  reviewPlan: null,
  busy: false,        // a conversation turn is running
  live: null,         // {el, textEl, text, note}: the reply streaming in
  typingAt: 0,
  approvalEls: new Map(),  // approval id -> the element holding its buttons
};

// -- plumbing -----------------------------------------------------------------------------------
async function api(path, opts = {}) {
  const init = { method: 'GET', credentials: 'same-origin', headers: { Accept: 'application/json' } };
  path = withLang(path);
  if (opts.raw !== undefined) {
    Object.assign(init, { method: 'POST', body: opts.raw });
    Object.assign(init.headers, { 'Content-Type': 'application/octet-stream' }, opts.headers);
  } else if (opts.body !== undefined) {
    Object.assign(init, { method: 'POST', body: JSON.stringify(opts.body) });
    init.headers['Content-Type'] = 'application/json';
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (e) {
    throw apiError(0, t('无法连接 code-analyzer 服务，请确认它仍在运行。'));
  }
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  if (!res.ok) throw apiError(res.status, (data && data.error) || t('请求失败（HTTP {status}）', { status: res.status }));
  return data;
}

function apiError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

const post = (path, body = {}) => api(path, { body });
const ep = (tail) => `api/e/${encodeURIComponent(S.id)}${tail}`;

async function act(fn) {
  try {
    return await fn();
  } catch (e) {
    toast(e.message);
    return undefined;
  }
}

const PROPS = new Set(['value', 'checked', 'disabled', 'hidden']);

/** h('tag', {class, on: {event: fn}, attr: value}, ...children) — strings become text nodes. */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'on') for (const [type, fn] of Object.entries(value)) el.addEventListener(type, fn);
    else if (key === 'class') el.className = value;
    else if (PROPS.has(key)) el[key] = value;
    else el.setAttribute(key, value === true ? '' : String(value));
  }
  return add(el, children);
}

function add(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

function fill(el, ...children) {
  el.replaceChildren();
  return add(el, children);
}

function selectEl(options, value, onChange, attrs = {}) {
  const el = h('select', { ...attrs, on: { change: (ev) => onChange(ev.target.value) } },
    options.map(([v, text]) => h('option', { value: v }, text)));
  el.value = value;
  return el;
}

/** The local models a review may use, asked once per page load. */
async function loadModels() {
  if (S.models) return S.models;
  try { S.models = (await api('api/models')).models; } catch (e) { return null; }
  return S.models;
}

/** A review-model picker: filled once the model list is in, with what the choice costs said under it. */
function modelPicker(value, onChange) {
  const hint = h('span', { class: 'faint small' });
  const field = h('label', { class: 'field' }, t('审查模型'));
  const draw = (m) => {
    const chosen = value || m.default;
    const options = m.available.map((name) => [name, name === m.default ? t('{model}（默认）', { model: name }) : name]);
    const say = (name) => {
      const notes = [];
      if (!m.listed) notes.push(t('读不到模型列表（{reason}），现在只能用默认模型。', { reason: m.reason }));
      if (name !== m.default) notes.push(t('别的模型看过的代码会重新审查：一个模型的结论不能代替另一个。'));
      if (name !== m.chat) notes.push(t('和对话用的不是同一个模型：网关要来回换装，审查期间对话会明显变慢。'));
      hint.textContent = notes.join(' ');
    };
    const sel = selectEl(options, chosen, (v) => { value = v === m.default ? '' : v; onChange(value); say(v); });
    fill(field, t('审查模型'), sel, hint);
    say(chosen);
  };
  if (S.models) draw(S.models);
  else loadModels().then((m) => { if (m) draw(m); });
  return field;
}

const button = (text, onClick, cls = 'btn', attrs = {}) =>
  h('button', { class: cls, type: 'button', ...attrs, on: { click: onClick } }, text);

function section(title, body, extra) {
  return h('section', { class: 'section' },
    h('div', { class: 'section-head' }, h('h3', null, title), extra),
    h('div', { class: 'section-body' }, body));
}

function toast(message, kind = 'error') {
  const box = $('toasts');
  const item = h('div', { class: `toast ${kind}`, role: kind === 'error' ? 'alert' : 'status' },
    h('span', { class: 'toast-text' }, message));
  item.appendChild(button('×', () => item.remove(), 'toast-close', { 'aria-label': t('关闭提示') }));
  box.appendChild(item);
  while (box.children.length > 3) box.firstElementChild.remove();
  if (kind !== 'error') setTimeout(() => item.remove(), 4000);
}

function remember(id) {
  try { localStorage.setItem(LAST_KEY, id); } catch (e) { /* storage unavailable: nothing to remember */ }
}

function recall() {
  try { return localStorage.getItem(LAST_KEY); } catch (e) { return null; }
}

// -- formatting ---------------------------------------------------------------------------------
const short = (sha) => String(sha || '').slice(0, 12);
const pad = (n) => String(n).padStart(2, '0');

function fmtTime(at) {
  const d = new Date(at);
  if (!at || Number.isNaN(d.getTime())) return String(at || '');
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtElapsed(seconds) {
  const s = Math.max(0, Math.round(Number(seconds) || 0));
  const m = Math.floor(s / 60);
  if (m >= 60) return t('{h} 小时 {m} 分', { h: Math.floor(m / 60), m: m % 60 });
  return m ? t('{m} 分 {s} 秒', { m, s: s % 60 }) : t('{s} 秒', { s });
}

function levelLabel(level) {
  if (level === 'unmapped') return LEVEL_TEXT.unmapped;
  const found = S.ev && (S.ev.profile.levels || []).find((l) => l.id === level);
  return (found && found.label) || LEVEL_TEXT[level] || String(level || '—');
}

const levelChip = (level) =>
  h('span', { class: `lv ${LEVEL_TEXT[level] ? `lv-${level}` : 'lv-other'}` }, levelLabel(level));

function basisMark(basis) {
  const b = BASIS[basis];
  return b ? h('span', { class: 'basis', title: t('依据：{text}', { text: b[1] }) }, b[0]) : null;
}

function levelCell(r) {
  return [levelChip(r.level), basisMark(r.level_basis),
    r.level === 'unmapped' && r.proposed_level ? h('span', { class: 'proposed' }, t('建议: {level}', { level: levelLabel(r.proposed_level) })) : null];
}

const verdictChip = (verdict) => (verdict
  ? h('span', { class: `vd vd-${String(verdict).toLowerCase()}`, title: t('AI 意见（建议，不移除条目）') }, VERDICT[verdict] || verdict)
  : h('span', { class: 'faint' }, '—'));

function sfrTags(list, max = 2) {
  const items = [...(list || [])].sort((a, b) => STRONG_SFR.has(b.basis) - STRONG_SFR.has(a.basis));
  const tags = items.slice(0, max).map((s) => h('span', {
    class: STRONG_SFR.has(s.basis) ? 'sfr' : 'sfr weak', title: `${s.id} · ${SFR_BASIS[s.basis] || s.basis}`,
  }, s.id));
  if (items.length > max) {
    tags.push(h('span', { class: 'faint small', title: items.slice(max).map((s) => s.id).join(t('、')) }, `+${items.length - max}`));
  }
  return tags.length ? tags : h('span', { class: 'faint' }, '—');
}

const toolsText = (tools) => (Array.isArray(tools) ? tools : String(tools || '').split(',')).filter(Boolean).join(t('、'));
const pathText = (r) => `${r.path}:${r.line_start}`;
const pathCell = (text) => h('td', { class: 'cell-path', title: text }, h('bdi', null, text));
const whenEnter = (fn) => (ev) => { if (ev.key === 'Enter' && ev.target === ev.currentTarget) fn(); };

function levelTotals(byLevel) {
  const rank = (id) => ({ error: 4, warning: 3, style: 2, information: 1 })[id] || 0;
  return Object.entries(byLevel || {}).sort((a, b) => rank(b[0]) - rank(a[0]))
    .map(([level, n]) => h('span', null, levelChip(level), ` ${n}`));
}

// -- picker: no evaluation open -----------------------------------------------------------------
async function showPicker(auto = false) {
  closeStream();
  Object.assign(S, { id: null, ev: null, listEls: null, jobsEl: null, srcEl: null });
  $('workspace').hidden = true;
  $('switch-eval').hidden = true;
  fill($('eval-head'));
  fill($('badges'));
  fill($('stages'));
  document.title = t('code-analyzer · 评估');
  const picker = $('picker');
  try {
    S.app = await api('api/state');
  } catch (e) {
    picker.hidden = false;
    fill(picker, h('div', { class: 'empty' }, h('p', null, t('无法载入评估列表：')), h('p', { class: 'error-box' }, e.message)));
    return;
  }
  const last = auto ? recall() : null;
  if (last && S.app.evaluations.some((e) => e.id === last)) {
    openEval(last);
    return;
  }
  picker.hidden = false;
  renderPicker(picker);
}

function renderPicker(picker) {
  const evs = S.app.evaluations;
  const rows = evs.map((e) => h('tr', {
    class: 'clickable', tabindex: 0, on: { click: () => openEval(e.id), keydown: whenEnter(() => openEval(e.id)) },
  },
  h('td', null, h('div', null, e.name), h('div', { class: 'small muted' }, CONF[e.confidentiality] || e.confidentiality, ' · ', fmtTime(e.created_at))),
  pathCell(e.source),
  h('td', null, e.profile.name, ' ', h('span', { class: `badge ${e.profile.status}` }, PROFILE_STATUS[e.profile.status] || e.profile.status)),
  h('td', { class: 'nowrap small' }, e.counts ? t('主分区 {main} · 未分级 {unmapped}', { main: e.counts.partition_main, unmapped: e.counts.partition_unmapped }) : t('尚未跑工具'),
    e.running_job ? h('div', { class: 'muted' }, t('{kind} 运行中', { kind: JOB_KIND[e.running_job.kind] || e.running_job.kind })) : null)));
  const list = evs.length
    ? h('div', { class: 'table-wrap' }, h('table', { class: 'grid' },
      h('thead', null, h('tr', null, ['评估', '源码', '档案', '清单'].map((c) => h('th', { scope: 'col' }, t(c))))),
      h('tbody', null, rows)))
    : h('p', { class: 'empty' }, t('还没有评估。用右侧的表单新建一个。'));
  const settings = S.app.settings || {};
  fill(picker, h('div', { class: 'picker-inner' },
    h('div', { class: 'card' }, h('h3', null, t('打开评估')), list),
    h('div', { class: 'card' }, h('h3', null, t('新建评估')), newEvalForm(),
      h('p', { class: 'settings' }, t('本地模型 {name} · {url}', { name: settings.model_name || '—', url: settings.local_model || '—' }), h('br'),
        t('数据目录 {dir}', { dir: settings.data_root || '—' })))));
}

function newEvalForm() {
  const archive = h('input', { type: 'file', accept: '.zip,.tar,.tgz,.tar.gz,.tbz2,.tar.bz2,.txz,.tar.xz', 'aria-label': t('选择压缩包') });
  const folder = h('input', { type: 'file', webkitdirectory: '', multiple: true, 'aria-label': t('选择文件夹') });
  const chosen = h('div', { class: 'small muted' }, t('还没有选择源码'));
  const status = h('div', { class: 'small', role: 'status', 'aria-live': 'polite' });
  const submit = h('button', { class: 'btn primary', type: 'submit' }, t('上传并创建'));
  // One of the two pickers is the source; choosing in one clears the other.
  archive.addEventListener('change', () => {
    folder.value = '';
    const f = archive.files[0];
    chosen.textContent = f ? t('压缩包 {name} · {size}', { name: f.name, size: fmtBytes(f.size) }) : t('还没有选择源码');
  });
  folder.addEventListener('change', () => {
    archive.value = '';
    const packed = folderFiles(folder.files);
    chosen.textContent = packed.files.length
      ? t('文件夹 {root} · {n} 个文件 · {size}', { root: packed.root, n: packed.files.length, size: fmtBytes(packed.bytes) })
        + (packed.dropped ? t('（不含 .git 的 {n} 个文件）', { n: packed.dropped }) : '')
      : t('还没有选择源码');
  });
  const radio = (value, text) => h('label', { class: 'check' },
    h('input', { type: 'radio', name: 'confidentiality', value, checked: value === 'client' }), text);
  const profiles = S.app.builtin_profiles || [];
  const profile = selectEl(profiles.map((p) => [p, p]), profiles.includes('generic-sesip') ? 'generic-sesip' : profiles[0] || '', () => {});
  let uploadModel = S.reviewModel;
  const carry = selectEl([['', t('默认（新的构建上下文）')], ...(S.app.evaluations || []).map((e) => [e.id, t('沿用 {name}（路径改到新源码树）', { name: e.name })])], '', () => {});
  const form = h('form', { class: 'stack', on: { submit: async (ev) => {
    ev.preventDefault();
    let body;
    let name;
    if (archive.files[0]) {
      body = archive.files[0];
      name = body.name;
    } else if (folder.files.length) {
      const packed = folderFiles(folder.files);
      if (!packed.files.length) { toast(t('这个文件夹里没有可上传的文件。')); return; }
      body = tarBlob(packed.files);
      name = `${packed.root}.tar`;
    } else {
      toast(t('请先选择一个压缩包或一个文件夹。'));
      return;
    }
    const limit = (S.app.settings || {}).max_upload || 0;
    if (limit && body.size > limit) { toast(t('源码超过 {limit} 上限，请去掉构建产物后再试。', { limit: fmtBytes(limit) })); return; }
    const confidentiality = form.querySelector('input[name="confidentiality"]:checked').value;
    const q = new URLSearchParams({ confidentiality, profile: profile.value });
    if (carry.value) q.set('buildctx_from', carry.value);
    if (uploadModel) q.set('model', uploadModel);
    submit.disabled = true;
    try {
      const res = await sendUpload(withLang(`api/evaluations/upload?${q}`), body, name, (text) => { status.textContent = text; });
      toast(t('已创建 {id}：{n} 个文件', { id: res.id, n: res.files }), 'info');
      openEval(res.id);
    } catch (e) {
      status.textContent = '';
      toast(e.message);
    } finally {
      submit.disabled = false;
    }
  } } },
  h('div', { class: 'field' }, t('源码：选一个压缩包（.zip / .tar.gz 等），或者直接选整个文件夹'),
    h('label', { class: 'field' }, t('压缩包'), archive),
    h('label', { class: 'field' }, t('或文件夹'), folder),
    chosen),
  h('div', { class: 'field', role: 'radiogroup', 'aria-label': t('机密性') }, t('机密性'),
    h('div', { class: 'row center' }, radio('client', CONF.client), radio('public', CONF.public))),
  h('details', null, h('summary', { class: 'small muted' }, t('高级选项（一般不用改）')),
    h('label', { class: 'field' }, t('档案（内置，之后可在「档案」页更换或上传）'), profile),
    h('label', { class: 'field' }, t('构建上下文（复评时沿用上一版本的，省去重新补丁）'), carry),
    modelPicker(uploadModel, (v) => { uploadModel = v; S.reviewModel = v; })),
  h('p', { class: 'small muted' }, t('上传后会自动跑工具并让 AI 通读代码，完成后给出一页结论。')),
  h('div', null, submit), status);
  return form;
}

function fmtBytes(n) {
  const units = ['B', 'KB', 'MB', 'GB'];
  let v = Number(n) || 0;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return i ? `${v.toFixed(1)} ${units[i]}` : `${v} B`;
}

/** The picked folder's files, minus anything inside a .git directory. */
function folderFiles(list) {
  const files = [];
  let bytes = 0;
  let dropped = 0;
  let root = '';
  for (const f of Array.from(list)) {
    const path = f.webkitRelativePath || f.name;
    if (!root) root = path.split('/')[0];
    if (path.split('/').includes('.git')) { dropped += 1; continue; }
    files.push({ path, file: f });
    bytes += f.size;
  }
  return { files, bytes, dropped, root: root || 'folder' };
}

/** A POSIX tar (pax headers for long or non-ASCII paths) built from File parts, never copied into memory. */
function tarBlob(entries) {
  const enc = new TextEncoder();
  const parts = [];
  const now = Math.floor(Date.now() / 1000);
  const header = (name, size, type) => {
    const b = new Uint8Array(512);
    const put = (text, off, len) => b.set(enc.encode(text).subarray(0, len), off);
    const oct = (n, len) => n.toString(8).padStart(len - 1, '0');
    put(name, 0, 100);
    put(oct(type === '5' ? 0o755 : 0o644, 8), 100, 8);
    put(oct(0, 8), 108, 8);
    put(oct(0, 8), 116, 8);
    put(oct(size, 12), 124, 12);
    put(oct(now, 12), 136, 12);
    put('        ', 148, 8);
    put(type, 156, 1);
    put('ustar', 257, 6);
    put('00', 263, 2);
    let sum = 0;
    for (const x of b) sum += x;
    put(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8);
    return b;
  };
  const pad = (size) => (size % 512 ? new Uint8Array(512 - (size % 512)) : null);
  const pax = (path) => {
    // "<len> path=<value>\n", where <len> counts its own digits too.
    const body = enc.encode(`path=${path}\n`).length;
    let len = body + 2;
    while (String(len).length + 1 + body !== len) len = String(len).length + 1 + body;
    const record = enc.encode(`${len} path=${path}\n`);
    parts.push(header('PaxHeader', record.length, 'x'), record);
    const tail = pad(record.length);
    if (tail) parts.push(tail);
  };
  for (const { path, file } of entries) {
    const bytes = enc.encode(path);
    const ascii = /^[\x20-\x7e]*$/.test(path);
    if (bytes.length > 100 || !ascii) pax(path);
    parts.push(header(ascii ? path.slice(0, 100) : 'file', file.size, '0'), file);
    const tail = pad(file.size);
    if (tail) parts.push(tail);
  }
  parts.push(new Uint8Array(1024));
  return new Blob(parts, { type: 'application/octet-stream' });
}

/** POST a big body with upload progress (fetch has none); resolves with the JSON reply. */
function sendUpload(path, body, filename, onStatus) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', path);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('X-Filename', encodeURIComponent(filename));
    xhr.setRequestHeader('Accept', 'application/json');
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onStatus(t('上传中 {pct}%（{done} / {total}）', { pct: Math.floor((e.loaded / e.total) * 100), done: fmtBytes(e.loaded), total: fmtBytes(e.total) }));
    };
    xhr.upload.onload = () => onStatus(t('上传完成，服务器正在解包…'));
    xhr.onerror = () => reject(apiError(0, t('上传中断：连接断开了，请确认服务仍在运行后重试。')));
    xhr.onload = () => {
      let data = null;
      try { data = JSON.parse(xhr.responseText); } catch (e) { data = null; }
      if (xhr.status >= 200 && xhr.status < 300 && data) resolve(data);
      else reject(apiError(xhr.status, (data && data.error) || t('上传失败（HTTP {status}）', { status: xhr.status })));
    };
    onStatus(t('开始上传…'));
    xhr.send(body);
  });
}

// -- one evaluation -----------------------------------------------------------------------------
async function openEval(id) {
  closeStream();
  Object.assign(S, {
    id, ev: null, filters: { ...BLANK_FILTERS }, pages: { main: 1, unmapped: 1 }, picked: new Set(),
    exportOpen: false, exportResult: null, pvId: null, pv: null, source: null, toml: '', tomlSha: '',
    tomlDirty: false, tomlError: '', docs: [], extractJob: '', blockIds: new Set(), jobStatus: new Map(),
    busy: false, live: null, typingAt: 0, approvalEls: new Map(), coverage: null, reviewPlan: null,
    tab: 'conclusion', conclusion: null, concShow: { risks: 10, parts: 8, improve: 8, dismissed: 0 },
  });
  $('picker').hidden = true;
  $('workspace').hidden = false;
  $('switch-eval').hidden = false;
  if (!(await loadEval())) {
    showPicker(false);
    return;
  }
  remember(id);
  openStream();
}

async function loadEval() {
  const id = S.id;
  const data = await act(() => api(ep('')));
  if (!data || id !== S.id) return false;
  S.ev = data;
  S.busy = Boolean(data.agent && data.agent.busy);
  for (const job of data.jobs) S.jobStatus.set(job.id, job.status);
  renderTop();
  renderTimeline();
  renderComposer();
  if (!panelBusy()) renderTab();
  return true;
}

/** True while the analyst is typing in the panel: a background refresh must not wipe that. */
function panelBusy() {
  const a = document.activeElement;
  return Boolean(a && $('panel').contains(a) && (a.tagName === 'TEXTAREA' || (a.tagName === 'INPUT' && a.type === 'text')));
}

function reviewStage(jobs) {
  const running = jobs.some((j) => j.status === 'running' && j.kind === 'review');
  const r = S.ev.review || { verified: 0, listed: 0 };
  const li = (cls, state) => h('li', { class: cls }, h('span', { class: 'stage-name' }, t('AI 审查')), h('span', { class: 'stage-state' }, state));
  if (running) return li('running', t('运行中'));
  if (r.verified) return li(r.verified >= r.listed ? 'done' : 'current', t('已核实 {done}/{total}', { done: r.verified, total: r.listed }));
  return li(S.ev.triage ? 'current' : '', t('未开始'));
}

function renderTop() {
  const { evaluation: e, profile: p, triage, jobs } = S.ev;
  document.title = `${e.name} · code-analyzer`;
  fill($('eval-head'), h('span', { class: 'eval-name', title: e.name }, e.name),
    h('span', { class: 'eval-source', title: e.source }, h('bdi', null, e.source)));
  const settings = (S.app && S.app.settings) || {};
  fill($('badges'),
    h('span', { class: `badge ${p.status}`, title: `sha256 ${p.sha256}` }, t('档案 {name} · {status}', { name: p.name, status: PROFILE_STATUS[p.status] || p.status })),
    h('span', { class: `badge ${e.confidentiality === 'client' ? 'client' : 'public'}` }, CONF[e.confidentiality] || e.confidentiality),
    settings.model_name ? h('span', { class: 'badge model', title: settings.local_model }, t('本地 GPU · {name}', { name: settings.model_name })) : null);
  const running = jobs.find((j) => j.status === 'running');
  const tools = running && running.kind === 'static';
  const stage = (name, cls, state) => h('li', { class: cls }, h('span', { class: 'stage-name' }, name),
    state ? h('span', { class: 'stage-state' }, state) : null);
  fill($('stages'),
    stage(t('档案'), p.status === 'confirmed' ? 'done' : 'current', PROFILE_STATUS[p.status] || p.status),
    stage(t('工具'), tools ? 'running' : triage ? 'done' : '', tools ? t('运行中') : triage ? '' : t('未运行')),
    reviewStage(jobs),
    stage(t('清单'), triage ? 'done' : '', triage ? t('{n} 条', { n: triage.listed }) : '—'));
  $('tab-tasks').classList.toggle('busy', Boolean(running));
}

// -- timeline -----------------------------------------------------------------------------------
function renderTimeline() {
  S.blockIds = new Set();
  S.approvalEls = new Map();
  S.live = null;
  fill($('timeline'));
  appendBlocks(S.ev.blocks);
}

function appendBlocks(blocks) {
  const box = $('timeline');
  const stick = box.scrollHeight - box.scrollTop - box.clientHeight < 48;
  for (const b of blocks) {
    if (S.blockIds.has(b.id)) continue;
    S.blockIds.add(b.id);
    if (S.live && (b.kind === 'agent' || b.kind === 'tool' || b.kind === 'approval')) clearLive();
    const item = blockItem(b);
    if (S.live) box.insertBefore(item, S.live.el); else box.appendChild(item);
  }
  if (stick) box.scrollTop = box.scrollHeight;
}

function blockItem(b) {
  const kind = BLOCK_KIND[b.kind] ? b.kind : 'event';
  const refs = b.refs || {};
  const links = [];
  if (typeof refs.pv === 'string') links.push(button(t('查看 {pv}', { pv: refs.pv }), () => openPv(refs.pv), 'btn small ghost'));
  const card = refs.card && typeof refs.card === 'object' ? refs.card : null;
  if (refs.call || refs.job || (card && card.kind === 'job')) links.push(button(t('查看任务'), () => setTab('tasks'), 'btn small ghost'));
  if (refs.export || (card && card.kind === 'export')) links.push(button(t('查看导出'), () => { S.exportOpen = true; setTab('list'); }, 'btn small ghost'));
  if (card && card.kind === 'profile') links.push(button(t('查看档案'), () => setTab('profile'), 'btn small ghost'));
  let body = null;
  if (kind === 'agent') body = agentText(b.detail || '');
  else if (kind === 'tool') body = b.detail ? h('details', { class: 'tool-result' }, h('summary', null, t('工具结果')), h('pre', null, b.detail)) : null;
  else if (b.detail) body = h('div', { class: 'block-detail' }, b.detail);
  const meta = [refs.calls ? t('调用 {calls}', { calls: refs.calls }) : '', typeof refs.meta === 'string' ? refs.meta : ''].filter(Boolean).join(' · ');
  if (kind === 'status' && typeof refs.approval === 'string') closeApproval(refs.approval, b.title);
  return h('li', { class: `block k-${kind}` },
    h('div', { class: 'block-head' },
      h('span', { class: 'block-kind' }, BLOCK_KIND[kind]),
      h('span', { class: 'block-title' }, kind === 'agent' ? '' : b.title),
      h('time', { class: 'block-at', datetime: b.at }, fmtTime(b.at))),
    body,
    meta ? h('div', { class: 'block-detail faint' }, meta) : null,
    kind === 'approval' ? approvalActions(b) : null,
    links.length ? h('div', { class: 'block-refs' }, links) : null);
}

/** The agent's words as text; ``` fences become monospace blocks.  Nothing is parsed as HTML. */
function agentText(text) {
  const box = h('div', { class: 'agent-text' });
  const parts = String(text).split(/^```[^\n]*\n?/m);
  parts.forEach((part, i) => {
    const chunk = i % 2 ? part.replace(/\n$/, '') : part.replace(/^\n+|\n+$/g, '');
    if (chunk) box.appendChild(i % 2 ? h('pre', { class: 'agent-code' }, chunk) : h('p', null, inline(chunk)));
  });
  return box;
}

/** **bold**, `code` and PV-0042 inside the agent's prose, built as nodes (never as HTML). */
function inline(text) {
  return String(text).split(/(\*\*[^*\n]+\*\*|`[^`\n]+`|\bPV-\d{4,}\b)/).map((part, i) => {
    if (!(i % 2)) return part;
    if (part.startsWith('**')) return h('strong', null, inline(part.slice(2, -2)));
    if (part.startsWith('`')) return h('code', null, part.slice(1, -1));
    return h('a', { href: '#', class: 'pv-link', on: { click: (ev) => { ev.preventDefault(); openPv(part); } } }, part);
  });
}

// -- approval cards: only these buttons approve; typed text never does --------------------------
function approvalActions(b) {
  const refs = b.refs || {};
  const id = String(refs.approval || '');
  const pending = ((S.ev && S.ev.approvals) || []).find((a) => a.approval_id === id);
  const args = refs.arguments && typeof refs.arguments === 'object' ? JSON.stringify(refs.arguments, null, 1) : '';
  const box = h('div', { class: 'approval' },
    args ? h('pre', { class: 'approval-args' }, `${refs.tool || ''} ${args}`) : null);
  if (!pending) {
    box.appendChild(h('div', { class: 'approval-state faint' }, t('已处理或已失效')));
    return box;
  }
  const actions = h('div', { class: 'approval-actions' },
    button(t('批准'), () => decide(pending, 'approve', actions), 'btn small primary'),
    button(t('拒绝'), () => decide(pending, 'reject', actions), 'btn small'),
    h('span', { class: 'faint', 'data-expires': String(pending.expires_at) }, expiresText(pending.expires_at)));
  S.approvalEls.set(id, actions);
  box.appendChild(actions);
  return box;
}

/** A card shown while the page is open is pending until a status block says otherwise. */
function pendingFromBlock(b) {
  const refs = b.refs || {};
  const id = String(refs.approval || '');
  if (!id || !refs.sha || S.ev.approvals.some((a) => a.approval_id === id)) return;
  S.ev.approvals.push({ approval_id: id, sha: refs.sha, tool: refs.tool, arguments: refs.arguments,
    expires_at: Number(refs.expires_at) || Date.now() / 1000 + 1800 });
}

function expiresText(epoch) {
  const left = Number(epoch) - Date.now() / 1000;
  return left > 0 ? t('{time}后失效', { time: fmtElapsed(left) }) : t('已失效');
}

async function decide(card, decision, actions) {
  for (const el of actions.querySelectorAll('button')) el.disabled = true;
  const out = await act(() => post(ep(`/approvals/${encodeURIComponent(card.approval_id)}/decide`),
    { decision, sha: card.sha }));
  if (!out) {
    for (const el of actions.querySelectorAll('button')) el.disabled = false;
    return;
  }
  closeApproval(card.approval_id, t(decision === 'approve' ? '已批准' : '已拒绝'));
  if (out.card && out.card.kind === 'export') { S.exportResult = out.card.export; S.exportOpen = true; }
  if (out.result) toast(String(out.result), 'info');
}

function closeApproval(id, text) {
  if (S.ev) S.ev.approvals = (S.ev.approvals || []).filter((a) => a.approval_id !== id);
  const actions = S.approvalEls.get(id);
  if (!actions) return;
  S.approvalEls.delete(id);
  fill(actions, h('span', { class: 'approval-state faint' }, text));
}

// -- the conversation ---------------------------------------------------------------------------
function renderComposer() {
  const agent = (S.ev && S.ev.agent) || { available: false, reason: '' };
  const input = $('composer-input');
  const send = $('composer-send');
  input.disabled = !agent.available;
  send.disabled = !agent.available;
  input.placeholder = agent.available
    ? (S.busy ? t('agent 正在回答；现在发送会排队到本回合之后')
      : t('和 agent 说话（{model}）。Enter 发送，Shift+Enter 换行', { model: agent.model || t('本地模型') }))
    : (agent.reason || t('模型通道不可用；每一步都可以用按钮完成。'));
  $('composer-stop').hidden = !S.busy;
}

function setBusy(busy) {
  S.busy = busy;
  if (S.ev && S.ev.agent) S.ev.agent.busy = busy;
  // The final block can reach the page just after "end": keep the streamed text until it does.
  if (!busy && S.live) {
    const live = S.live;
    live.done = true;
    if (!live.text) clearLive();
    else setTimeout(() => { if (S.live === live) clearLive(); }, 5000);
  }
  renderComposer();
}

async function say(ev) {
  if (ev) ev.preventDefault();
  const input = $('composer-input');
  const text = input.value.trim();
  if (!text || input.disabled) return;
  const out = await act(() => post(ep('/say'), { text }));
  if (!out) return;
  input.value = '';
  if (!out.queued) setBusy(true);
}

function composerKeys(ev) {
  if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing && ev.keyCode !== 229) say(ev);
}

function typing() {
  const now = Date.now();
  if (!S.id || now - S.typingAt < 2000 || $('composer-input').disabled) return;
  S.typingAt = now;
  post(ep('/typing')).catch(() => { /* a lost typing note only lets background work resume sooner */ });
}

async function interrupt() {
  await act(() => post(ep('/interrupt')));
}

/** The reply as it streams: one provisional item at the end of the timeline, replaced by the real block. */
function onDelta(d) {
  if (!d || !S.ev) return;
  if (d.kind === 'end') { setBusy(false); return; }
  if (!S.busy) setBusy(true);
  if (S.live && S.live.done) clearLive();
  if (!S.live) {
    const textEl = h('div', { class: 'agent-text live-text' });
    const note = h('div', { class: 'block-detail faint' }, '');
    const el = h('li', { class: 'block k-agent live' },
      h('div', { class: 'block-head' }, h('span', { class: 'block-kind' }, 'agent'),
        h('span', { class: 'block-title' }, ''), h('span', { class: 'block-at' }, t('回答中…'))),
      textEl, note);
    S.live = { el, textEl, note, text: '' };
    $('timeline').appendChild(el);
  }
  if (d.kind === 'text') {
    S.live.text += d.text || '';
    S.live.textEl.textContent = S.live.text;
  } else if (d.kind === 'reasoning') {
    S.live.note.textContent = t('思考中…');
  } else if (d.kind === 'tool') {
    S.live.note.textContent = t('准备调用 {tool}…', { tool: d.text || t('工具') });
  }
  const box = $('timeline');
  if (box.scrollHeight - box.scrollTop - box.clientHeight < 120) box.scrollTop = box.scrollHeight;
}

function clearLive() {
  if (S.live) S.live.el.remove();
  S.live = null;
}

// -- live updates -------------------------------------------------------------------------------
function openStream() {
  const last = Math.max(0, ...S.ev.blocks.map((b) => Number(b.id) || 0));
  const es = new EventSource(withLang(ep(`/stream?after=${last}`)));
  S.stream = es;
  const parse = (ev) => { try { return JSON.parse(ev.data); } catch (e) { return null; } };
  es.addEventListener('block', (ev) => {
    const b = parse(ev);
    if (b && S.ev && S.stream === es && !S.blockIds.has(b.id)) {
      S.ev.blocks.push(b);
      if (b.kind === 'approval') pendingFromBlock(b);
      appendBlocks([b]);
    }
  });
  es.addEventListener('delta', (ev) => {
    if (S.stream === es) onDelta(parse(ev));
  });
  es.addEventListener('job', (ev) => {
    const job = parse(ev);
    if (job && S.stream === es) upsertJob(job);
  });
  es.addEventListener('triage', (ev) => {
    const tri = parse(ev);
    if (!tri || !S.ev || S.stream !== es) return;
    S.ev.triage = Object.keys(tri).length ? tri : null;
    renderTop();
    if (S.tab === 'coverage') renderTab();
    else if (S.tab === 'list') refreshList();
    else if (S.tab === 'conclusion') loadConclusion();
  });
  es.addEventListener('error', () => {
    if (es.readyState === EventSource.CLOSED && S.stream === es) toast(t('实时连接已断开；刷新页面可重新连接。'));
  });
}

function closeStream() {
  if (S.stream) S.stream.close();
  S.stream = null;
}

function upsertJob(job) {
  if (!S.ev) return;
  const i = S.ev.jobs.findIndex((j) => j.id === job.id);
  if (i >= 0) S.ev.jobs[i] = job; else S.ev.jobs.push(job);
  const was = S.jobStatus.get(job.id);
  S.jobStatus.set(job.id, job.status);
  renderTop();
  renderJobs();
  if (S.tab === 'conclusion') conclusionProgress();
  if (was === 'running' && job.status !== 'running') {
    const text = t('{kind} {id}：{status}', { kind: JOB_KIND[job.kind] || job.kind, id: job.id, status: JOB_STATUS[job.status] || job.status });
    toast(job.status === 'failed' ? `${text}${job.error ? ` — ${job.error}` : ''}` : text, job.status === 'failed' ? 'error' : 'info');
    loadEval();
  }
}

// -- tabs ---------------------------------------------------------------------------------------
function setTab(tab) {
  S.tab = tab;
  renderTab();
  $('panel').scrollTop = 0;
}

function renderTab() {
  for (const b of document.querySelectorAll('#tabs [role="tab"]')) {
    const on = b.dataset.tab === S.tab;
    b.setAttribute('aria-selected', String(on));
    b.tabIndex = on ? 0 : -1;
  }
  const panel = $('panel');
  panel.setAttribute('aria-labelledby', `tab-${S.tab}`);
  Object.assign(S, { listEls: null, acceptBtn: null, srcEl: null, jobsEl: null, runBtn: null });
  ({ conclusion: renderConclusion, list: renderList, evidence: renderEvidence, profile: renderProfile, coverage: renderCoverage, agents: renderAgents, tasks: renderTasks })[S.tab](panel);
}

function tabKeys(ev) {
  const i = TABS.indexOf(S.tab);
  const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: TABS.length - 1 }[ev.key];
  if (next === undefined) return;
  ev.preventDefault();
  setTab(TABS[(next + TABS.length) % TABS.length]);
  $(`tab-${S.tab}`).focus();
}

const noList = (message) => h('div', { class: 'empty' }, h('p', null, t('还没有清单。')),
  h('p', { class: 'small' }, message), button(t('去跑工具'), () => setTab('tasks'), 'btn primary'));

// -- 结论 ---------------------------------------------------------------------------------------
const LEVEL_ZH = { high: '高', medium: '中', unrated: '待定级', low: '低' };
const PART_ZH = { clear: '已查', partial: '部分检查', tools_only: '仅工具', unchecked: '未检查' };
const runningJob = () => (S.ev ? S.ev.jobs.find((j) => j.status === 'running') : null);

function renderConclusion(panel) {
  const progress = h('div', { id: 'concl-progress' });
  const body = h('div', { id: 'concl-body', class: 'concl' }, S.conclusion ? null : h('p', { class: 'empty' }, t('正在载入结论…')));
  fill(panel, progress, body);
  conclusionProgress();
  if (S.conclusion) drawConclusion();
  loadConclusion();
}

/** While a job runs, say what it is doing in one line; refresh the conclusion as results land. */
function conclusionProgress() {
  const box = $('concl-progress');
  if (!box) return;
  const job = runningJob();
  if (!job) { fill(box); return; }
  const last = job.progress && job.progress.length ? job.progress[job.progress.length - 1] : '';
  fill(box, h('div', { class: 'concl-running', role: 'status' },
    h('b', null, t('{kind}进行中', { kind: JOB_KIND[job.kind] || job.kind })), t(' · 已用 {time}', { time: fmtElapsed(job.elapsed_seconds) }),
    h('div', { class: 'small muted' }, progressText(last)),
    h('div', { class: 'small muted' }, t('下面的结论会随着审查推进更新；完成前“未发现风险”一栏还不完整。'))));
  const now = Date.now();
  if (now - (S.concAt || 0) > 15000) loadConclusion();
}

/** The job's own log lines are English and for the record; say the same thing in a few plain words. */
function progressText(line) {
  let m = /(\d+)\/(\d+) reviewed/.exec(line);
  if (m) return t('AI 已完成 {done} / {total} 项审查', { done: m[1], total: m[2] });
  m = /plan: (\d+) entries to verify, (\d+) unit look/.exec(line);
  if (m) return t('AI 审查计划：复核 {t1} 条工具告警，通读 {t2} 个函数单元', { t1: m[1], t2: m[2] });
  m = /translate: (\d+)\/(\d+) sentences/.exec(line);
  if (m) return t('正在翻译 AI 的说明：{done} / {total} 句', { done: m[1], total: m[2] });
  if (/^translate:/.test(line)) return t('正在翻译 AI 的说明');
  if (/indexing functions/.test(line)) return t('正在建立函数索引');
  if (/applying what the tree proves|re-running \d+ failed file|analysis reached/.test(line)) return t('正在给 splint 补上头文件路径并重新分析');
  if (/^list:|run finished/.test(line)) return t('工具分析完成，正在整理结果');
  if (/AI review skipped/.test(line)) return t('AI 没有运行，只有工具结果');
  return line ? t('工具正在分析（{line}）', { line: line.slice(0, 80) }) : t('正在启动');
}

async function loadConclusion() {
  const id = S.id;
  S.concAt = Date.now();
  let res;
  try { res = await api(ep('/conclusion')); } catch (e) { return; }
  if (id !== S.id || S.tab !== 'conclusion') return;
  S.conclusion = res.conclusion;
  drawConclusion();
}

function drawConclusion() {
  const box = $('concl-body');
  const c = S.conclusion;
  if (!box || !c) return;
  if (!c.ready) {
    fill(box, runningJob()
      ? h('p', { class: 'empty' }, t('工具正在分析，稍后这里会出现结论。'))
      : h('div', { class: 'empty' }, h('p', null, t('还没有审查结果。')),
        button(t('开始自动审查'), startQuick, 'btn primary')));
    return;
  }
  const n = c.counts;
  const show = S.concShow;
  const more = (key, total, step) => (total > show[key]
    ? button(t('展开其余 {n} 条', { n: total - show[key] }), () => { show[key] += step; drawConclusion(); }, 'btn small ghost') : null);
  const stat = (value, label, sub) => h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, label),
    h('div', { class: 'stat-value' }, value, sub ? h('span', { class: 'small muted' }, ` ${sub}`) : null));
  const kv = (k, v) => (v ? [h('span', { class: 'muted' }, k), h('span', null, v)] : []);
  // A sentence the page could not show in its own language says so (the AI wrote it in Chinese, or in English).
  const said = (text, lang) => (text && lang ? [text, ' ', h('span', { class: 'faint small' },
    t(lang === 'zh' ? '（中文原文）' : '（英文原文）'))] : text);
  const loc = (r) => h('span', null, h('code', null, `${r.path}:${r.line}`), r.function ? [' · ', h('code', null, `${r.function}()`)] : null);
  const risk = (r) => h('div', { class: 'concl-item', id: `concl-${r.pv_id}` },
    h('div', null, h('span', { class: `pill lv-${r.level}` }, LEVEL_ZH[r.level] || r.level), h('b', null, r.title), ' ',
      r.opposed ? h('span', { class: 'pill lv-unrated' }, t(r.decided ? '模型结论相反 · 评估员已确认' : '模型结论相反 · 待人确认'))
        : r.disputed ? h('span', { class: 'pill lv-unrated' }, t('AI 认为不成立 · 待人确认')) : null,
      r.unbuilt ? h('span', { class: 'pill lv-unrated' }, t('没有文件包含')) : null,
      button(t('明细'), () => openPv(r.pv_id), 'btn small ghost')),
    h('div', { class: 'concl-kv' }, kv(t('位置'), loc(r)), kv(t('构建（程序）'), r.unbuilt),
      r.reason ? kv(t(r.reason_from === 'ai' ? '原因（AI）' : '原因（工具）'), said(r.reason, r.reason_lang)) : [],
      r.disputed && !r.opposed ? kv(t('AI 意见'), said(r.ai_opinion, r.ai_opinion_lang)) : [],
      !r.opposed && (r.models || []).length > 1 ? kv(t('各模型结论'), r.models.map((m) => `${m.model} ${VERDICT[m.verdict] || m.verdict}`).join(t('；'))) : [],
      kv('SESIP', r.sfr.join(t('、'))), kv(t(r.fix_from === 'ai' ? '建议（AI）' : '建议（通用）'), said(r.fix, r.fix_lang)),
      kv(t('依据'), r.basis)),
    r.opposed ? modelEvidence(r, said) : null);
  // Entries the models disagree on wait for the evaluator: say how many, and take the reader to each.
  const pending = c.risks.filter((r) => r.opposed && !r.decided);
  const goto = (r) => {
    const at = c.risks.indexOf(r);
    if (at >= show.risks) { show.risks = at + 1; drawConclusion(); }
    const el = document.getElementById(`concl-${r.pv_id}`);
    if (el) { el.scrollIntoView({ behavior: 'smooth', block: 'start' }); el.focus?.(); }
  };
  const waiting = pending.length ? h('div', { class: 'error-box' },
    h('p', null, t('{n} 条各模型结论相反，要由评估员判断。每个模型的判断、引用的代码和理由都列在该条目下。', { n: pending.length })),
    h('div', { class: 'row center' }, pending.map((r) => button(`${r.pv_id} · ${r.path}:${r.line}`, () => goto(r), 'btn small')))) : null;
  const riskRows = c.risks.slice(0, show.risks).map(risk);
  const dismissed = c.dismissed.length ? h('div', { class: 'small muted' },
    t('另有 {n} 条工具告警被判为不成立（AI {ai}，人工 {person}），没有列在上面。', { n: c.dismissed.length, ai: n.dismissed_by_ai, person: n.dismissed_by_analyst }), ' ',
    show.dismissed ? null : button(t('展开'), () => { show.dismissed = 1; drawConclusion(); }, 'btn small ghost'),
    show.dismissed ? h('ul', null, c.dismissed.map((d) => h('li', null, h('code', null, `${d.path}:${d.line}`), ` ${d.title} — `,
      t(d.dismissed_by === 'ai' ? (d.rechecked === 'agreed' ? 'AI（两次复核）：' : 'AI：') : '人工：'), d.reason.slice(0, 200), ' ',
      d.rechecked === 'pending' ? h('span', { class: 'muted' }, t('（还没有二次复核）'), ' ') : null, button(t('明细'), () => openPv(d.pv_id), 'btn small ghost')))) : null) : null;

  const listed = c.parts.filter((p) => p.state !== 'risk');
  const partRow = (p) => h('div', { class: 'concl-part' },
    h('span', null, h('span', { class: `pill st-${p.state}` }, PART_ZH[p.state]), h('code', null, p.path)),
    h('span', { class: 'small muted' }, p.state === 'clear'
      ? t('{tools} + AI，{n} 个函数全部看过', { tools: p.tools.join(' + '), n: p.functions })
      : [p.functions ? t('AI 看过 {looked}/{n} 个函数', { looked: p.looked, n: p.functions }) : '', p.why].filter(Boolean).join(t('；'))));
  const other = c.other_files.map((o) => h('div', { class: 'concl-part' },
    h('span', null, h('span', { class: `pill st-${o.kind === 'binary' ? 'unchecked' : 'other'}` }, t(o.kind === 'binary' ? '未检查' : '未分析')),
      t(o.kind === 'binary' ? '{n} 个二进制文件' : '{n} 个其他文件', { n: o.count }),
      o.examples.length ? h('span', { class: 'small muted' }, t('（如 {examples}）', { examples: o.examples.slice(0, 2).join(t('、')) })) : null),
    h('span', { class: 'small muted' }, o.why)));
  const improve = c.improve.slice(0, show.improve).map((g) => h('div', null, t('{n} 处{title}', { n: g.count, title: g.title }),
    h('span', { class: 'small muted' }, ' · ', g.files > 1 ? t('分布在 {n} 个文件，最多的是 ', { n: g.files }) : t('在 '), h('code', null, g.top_file),
      g.fix ? ` · ${g.fix}` : '')));

  fill(box,
    h('p', { class: 'concl-headline' }, c.headline),
    c.ai === 'none' && !runningJob() ? h('p', { class: 'error-box' }, t('AI 没有运行，下面只有静态工具的结果。模型可用后可以 '),
      button(t('重新运行自动审查'), startQuick, 'btn small')) : null,
    translateNote(c),
    h('div', { class: 'stats' },
      stat(n.high + n.medium + n.unrated, t('有风险'), [n.high ? t('高 {n}', { n: n.high }) : '', n.medium ? t('中 {n}', { n: n.medium }) : '', n.unrated ? t('待定级 {n}', { n: n.unrated }) : ''].filter(Boolean).join(' · ')),
      stat(n.clear, t('未发现风险'), t('个文件')),
      stat(n.partial + n.tools_only + n.unchecked, t('没查完或没法查'), t('个文件')),
      stat(n.improve_kinds, t('可以优化'), t('类，共 {n} 处', { n: n.improve_items }))),
    section(t('有风险'), [waiting, riskRows.length ? riskRows : h('p', { class: 'muted' }, t('没有达到清单阈值的风险。')),
      more('risks', c.risks.length, 20), dismissed]),
    section(t('未发现风险'), [
      h('p', { class: 'small muted' }, t('只有工具分析过、AI 把每个函数都看过、并且没有任何未决问题的文件，才算“已查”。')),
      h('p', { class: 'small muted' }, t('“已查”表示工具和 AI 都看过、没有发现问题，不等于证明没有缺陷：实测中 AI 通读会漏掉一部分缺陷。')),
      listed.length || other.length ? [listed.slice(0, show.parts).map(partRow), more('parts', listed.length, 40), other]
        : h('p', { class: 'muted' }, t('所有文件都有未处理的风险，见上面。'))]),
    section(t('可以优化'), [improve.length ? improve : h('p', { class: 'muted' }, t('没有低于阈值的提示。')), more('improve', c.improve.length, 20)]),
    h('div', { class: 'concl-foot' },
      h('div', { class: 'small muted' }, h('b', null, t('分析情况：')), c.notes.join(' ')),
      h('div', { class: 'row center' },
        h('a', { class: 'btn', href: withLang(ep('/conclusion.md')), download: `${S.id}-conclusion${LANG === 'zh' ? '' : `-${LANG}`}.md` }, t('导出结论')),
        button(t('查看全部明细'), () => setTab('list')))));
}

/** For an entry the models disagree on: what each model said and rested on, side by side, and -- until the
 *  evaluator has decided -- the two answers the evaluator can give (saved as the entry's 处置). */
function modelEvidence(r, said) {
  const english = LANG === 'en' ? '' : 'en';     // the model's own rationale is in English
  const view = (m) => h('div', { class: 'model-view' },
    h('div', null, h('code', null, m.model || '?'), ' ', verdictChip(m.verdict),
      m.confidence == null ? null : h('span', { class: 'muted small' }, t(' 置信度 {n}', { n: m.confidence })),
      m.line ? h('span', { class: 'muted small' }, ' · ', t('决定行 {n}', { n: m.line })) : null),
    m.quote ? h('code', { class: 'quote' }, m.quote) : null,
    m.summary ? h('p', { class: 'prose' }, said(m.summary, m.summary_lang)) : null,
    m.rationale ? h('details', null, h('summary', { class: 'small' }, t('完整理由')), h('p', { class: 'prose small' }, said(m.rationale, english))) : null,
    m.exploit ? h('p', { class: 'prose small' }, h('span', { class: 'muted' }, t('可利用性：')), said(m.exploit, english)) : null,
    h('div', { class: 'faint small' }, t('{lens} 透镜 · {job} · {at}', { lens: m.lens || '?', job: m.job || '?', at: fmtTime(m.at) })));
  const note = h('input', { type: 'text', class: 'small', placeholder: t('备注（可选）'), 'aria-label': t('{pv} 备注', { pv: r.pv_id }) });
  const decide = async (status) => {
    if (await saveStatus(r.pv_id, status, note.value.trim())) loadConclusion();
  };
  return h('div', { class: 'model-evidence' },
    h('p', { class: 'small muted' }, t(r.decided ? '各模型的证据（评估员已确认成立）：' : '各模型的证据：')),
    h('div', { class: 'model-views' }, (r.models || []).map(view)),
    r.decided ? null : h('div', { class: 'row center' }, h('span', { class: 'small' }, t('评估员判断：')), note,
      button(t('确认成立'), () => decide('confirmed'), 'btn small primary'),
      button(t('不成立'), () => decide('false_positive'), 'btn small')));
}

/** In English or Spanish: what the AI wrote in Chinese is translated by the local model, once, on request
 * (or at the end of the upload's own review).  Until then those sentences show marked as Chinese. */
function translateNote(c) {
  const waiting = (c.untranslated || []).length;
  if (LANG === 'zh' || !waiting) return null;
  const job = runningJob();
  const busy = job && job.kind === 'translate';
  return h('p', { class: 'note' }, t('AI 写的说明有 {n} 句还是中文。', { n: waiting }), ' ',
    busy ? h('span', { class: 'muted' }, t('正在用本地模型翻译…'))
      : button(t('用本地模型翻译'), startTranslate, 'btn small', { disabled: Boolean(job) }));
}

async function startTranslate() {
  const res = await act(() => post(ep('/translate'), {}));
  if (res) { upsertJob(res.job); drawConclusion(); }
}

async function startQuick() {
  const res = await act(() => post(ep('/quick'), { model: S.reviewModel }));
  if (res) { toast(t('自动审查已开始'), 'info'); loadEval(); }
}

// -- 清单 ---------------------------------------------------------------------------------------
function renderList(panel) {
  const p = S.ev.profile;
  const f = S.filters;
  const filter = (key, label, options) => h('label', { class: 'field' }, label,
    selectEl([['', t('全部')], ...options], f[key], (v) => { f[key] = v; applyFilters(); }));
  const path = h('input', { type: 'text', value: f.path, placeholder: t('如 src/boot/*'), spellcheck: 'false' });
  const exportBox = h('div', { hidden: !S.exportOpen });
  const toolbar = h('form', { class: 'toolbar filters', on: { submit: (ev) => { ev.preventDefault(); f.path = path.value.trim(); applyFilters(); } } },
    filter('level', t('等级'), [...p.levels.map((l) => [l.id, l.label || l.id]), ['unmapped', LEVEL_TEXT.unmapped]]),
    filter('module', t('TOE 模块'), p.toe_modules.map((m) => [m.id, m.id])),
    filter('sfr', 'SFR', p.sfr.map((s) => [s.id, s.id])),
    filter('status', t('状态'), Object.entries(STATUS)),
    h('label', { class: 'field' }, t('路径（glob）'), path),
    h('label', { class: 'field' }, t('排序'), selectEl([['priority', t('优先级')], ['level', t('等级')], ['path', t('路径')]], f.sort,
      (v) => { f.sort = v; applyFilters(); })),
    h('button', { class: 'btn', type: 'submit' }, t('筛选')),
    button(t('清除'), () => { S.filters = { ...BLANK_FILTERS }; S.pages = { main: 1, unmapped: 1 }; renderList(panel); }, 'btn ghost'),
    h('span', { class: 'spacer' }),
    button(t('导出…'), (ev) => {
      S.exportOpen = !S.exportOpen;
      exportBox.hidden = !S.exportOpen;
      ev.currentTarget.setAttribute('aria-expanded', String(S.exportOpen));
    }, 'btn', { 'aria-expanded': String(S.exportOpen) }));
  renderExport(exportBox);
  S.listEls = { main: h('section', { class: 'section' }), unmapped: h('section', { class: 'section' }) };
  fill(panel, toolbar, exportBox, S.listEls.main, S.listEls.unmapped);
  refreshList();
}

function applyFilters() {
  S.pages = { main: 1, unmapped: 1 };
  S.picked.clear();
  refreshList();
}

function refreshList() {
  if (!S.listEls) return;
  if (!S.ev.triage) {  // nothing indexed yet: say so without asking the server for a 409
    const running = S.ev.jobs.some((j) => j.status === 'running');
    fill(S.listEls.main, noList(running ? t('任务正在运行，结束后清单自动出现。') : t('先跑一次工具（只占 CPU），清单由工具结果生成。')));
    S.listEls.unmapped.hidden = true;
    return;
  }
  loadPart('main');
  loadPart('unmapped');
}

async function loadPart(part) {
  const els = S.listEls;
  const q = new URLSearchParams({ partition: part, page: String(S.pages[part]), sort: S.filters.sort });
  for (const key of ['level', 'module', 'sfr', 'status', 'path']) if (S.filters[key]) q.set(key, S.filters[key]);
  let res;
  try {
    res = await api(ep(`/pvs?${q}`));
  } catch (e) {
    if (els !== S.listEls) return;
    if (e.status === 409) {
      fill(els.main, noList(e.message));
      els.unmapped.hidden = true;
    } else {
      toast(e.message);
    }
    return;
  }
  if (els !== S.listEls) return;
  const pages = Math.max(1, Math.ceil(res.total / res.page_size));
  if (S.pages[part] > pages) {
    S.pages[part] = pages;
    loadPart(part);
    return;
  }
  els[part].hidden = false;
  fill(els[part], partSection(part, res, pages));
}

function partSection(part, res, pages) {
  const unmapped = part === 'unmapped';
  let accept = null;
  if (unmapped) {
    accept = button('', acceptProposed, 'btn small');
    S.acceptBtn = accept;
    updateAccept();
  }
  const head = h('div', { class: 'section-head' }, h('h3', null, PARTS[part]),
    h('span', { class: 'totals' }, t('共 {n} 条', { n: res.total }), levelTotals(res.by_level)), h('span', { class: 'spacer' }), accept);
  if (!res.rows.length) {
    return [head, h('p', { class: 'empty' }, res.total ? t('这一页没有条目。') : unmapped ? t('没有需要人工核实的条目。') : t('没有符合条件的条目。'))];
  }
  const tbody = h('tbody', null, res.rows.map((r) => pvRow(r, unmapped)));
  const all = unmapped ? h('input', { type: 'checkbox', 'aria-label': t('全选本页有建议等级的条目'), on: { change: (ev) => {
    for (const box of tbody.querySelectorAll('input[type="checkbox"]')) {
      box.checked = ev.target.checked;
      box.dispatchEvent(new Event('change'));
    }
  } } }) : null;
  const cols = ['条目', '标题', '模块', 'SFR', '等级', '位置', '引擎', 'AI', '状态', '优先级'];
  const table = h('table', { class: 'grid' },
    h('thead', null, h('tr', null, unmapped ? h('th', { scope: 'col' }, all) : null,
      cols.map((c) => h('th', { scope: 'col', class: c === '优先级' ? 'num' : null }, t(c))))), tbody);
  const go = (n) => { S.pages[part] = n; loadPart(part); };
  const pager = h('div', { class: 'pager' },
    button(t('‹ 上一页'), () => go(res.page - 1), 'btn small', { disabled: res.page <= 1 }),
    h('span', null, t('第 {page} / {pages} 页 · 每页 {size} 条', { page: res.page, pages, size: res.page_size })),
    button(t('下一页 ›'), () => go(res.page + 1), 'btn small', { disabled: res.page >= pages }));
  return [head, h('div', { class: 'table-wrap' }, table), pager];
}

function pvRow(r, unmapped) {
  const open = () => openPv(r.pv_id);
  const tr = h('tr', { class: `clickable${S.pvId === r.pv_id ? ' selected' : ''}`, tabindex: 0, on: { click: open, keydown: whenEnter(open) } });
  const inert = { click: (ev) => ev.stopPropagation() };
  const title = h('td', { class: 'cell-title' }, h('span', { class: 'fn' }, r.function || r.path.split('/').pop()),
    h('span', { class: 'sub' }, r.family || '—', r.members > 1 ? t(' · {n} 个发现', { n: r.members }) : ''));
  const sel = selectEl(Object.entries(STATUS), r.status, (v) => openNoteRow(r, tr, sel, v),
    { class: 'small', 'aria-label': t('{pv} 状态', { pv: r.pv_id }) });
  return add(tr, [
    unmapped ? h('td', { on: inert }, r.proposed_level ? h('input', {
      type: 'checkbox', checked: S.picked.has(r.pv_id), 'aria-label': t('选择 {pv}', { pv: r.pv_id }),
      on: { change: (ev) => { if (ev.target.checked) S.picked.add(r.pv_id); else S.picked.delete(r.pv_id); updateAccept(); } },
    }) : null) : null,
    h('td', { class: 'cell-id' }, r.pv_id),
    title,
    h('td', { class: 'nowrap' }, r.module || '—'),
    h('td', { class: 'cell-sfr' }, sfrTags(r.sfr)),
    h('td', { class: 'nowrap' }, levelCell(r)),
    pathCell(pathText(r)),
    h('td', { class: 'cell-tools' }, toolsText(r.tools)),
    h('td', { class: 'nowrap' }, verdictChip(r.ai_verdict)),
    h('td', { class: 'nowrap', on: inert }, sel, r.note ? h('span', { class: 'row-note', title: r.note }, r.note) : null),
    h('td', { class: 'num' }, r.priority),
  ]);
}

/** A status change asks for an optional note in a row under the entry, then saves both. */
function openNoteRow(r, tr, sel, status) {
  const next = tr.nextElementSibling;
  if (next && next.classList.contains('note-row')) next.remove();
  const note = h('input', { type: 'text', class: 'small', value: r.note || '', placeholder: t('备注（可选）'), 'aria-label': t('{pv} 备注', { pv: r.pv_id }) });
  const cancel = () => { sel.value = r.status; row.remove(); sel.focus(); };
  const save = async () => {
    if (await saveStatus(r.pv_id, status, note.value.trim())) loadPart(r.partition);
  };
  note.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') { ev.preventDefault(); save(); }
    if (ev.key === 'Escape') cancel();
  });
  const row = h('tr', { class: 'note-row' }, h('td', { colspan: tr.children.length },
    h('div', { class: 'row center' }, t('{pv} 标为「{status}」', { pv: r.pv_id, status: STATUS[status] }), note,
      button(t('保存'), save, 'btn small primary'), button(t('取消'), cancel, 'btn small ghost'))));
  tr.after(row);
  note.focus();
}

async function saveStatus(pvId, status, note) {
  const res = await act(() => post(ep(`/pvs/${encodeURIComponent(pvId)}/status`), { status, note }));
  if (!res) return false;
  if (S.pv && S.pv.pv.pv_id === pvId) Object.assign(S.pv.pv, { status, note });
  toast(t('{pv} 已标为「{status}」', { pv: pvId, status: STATUS[status] }), 'info');
  return true;
}

function updateAccept() {
  if (!S.acceptBtn) return;
  S.acceptBtn.disabled = !S.picked.size;
  S.acceptBtn.textContent = t('采纳建议等级（{n}）', { n: S.picked.size });
}

async function acceptProposed() {
  const res = await act(() => post(ep('/pvs/accept_proposed'), { pv_ids: [...S.picked] }));
  if (!res) return;
  toast(t('已采纳 {n} 条的建议等级，已移入主分区。', { n: res.accepted }), 'info');
  S.picked.clear();
  refreshList();
}

function renderExport(box) {
  const variant = (value, text) => h('label', { class: 'check' },
    h('input', { type: 'radio', name: 'export-variant', value, checked: value === 'internal' }), text);
  const format = (value) => h('label', { class: 'check' }, h('input', { type: 'checkbox', value, checked: true }), value);
  const form = h('form', { class: 'stack', on: { submit: async (ev) => {
    ev.preventDefault();
    const formats = [...form.querySelectorAll('input[type="checkbox"]:checked')].map((i) => i.value);
    const chosen = form.querySelector('input[name="export-variant"]:checked').value;
    if (!formats.length) { toast(t('至少选一种格式。')); return; }
    const res = await act(() => post(ep('/export'), { variant: chosen, formats }));
    if (!res) return;
    S.exportResult = res.export;
    renderExport(box);
  } } },
  h('div', { class: 'row center' }, h('span', { class: 'muted small' }, t('版本')),
    variant('internal', t('内部版（含源码摘录）')), variant('shareable', t('可分享版（扣留摘录，做泄露复验）'))),
  h('div', { class: 'row center' }, h('span', { class: 'muted small' }, t('格式')), ['xlsx', 'md', 'csv'].map(format),
    h('span', { class: 'spacer' }), h('button', { class: 'btn primary', type: 'submit' }, t('生成导出'))));
  const x = S.exportResult;
  const result = x ? h('div', { class: 'stack' },
    h('p', null, t('导出 {id} · 泄露复验：', { id: x.id }), h('span', { class: x.leak_check === 'passed' ? 'ok-text' : 'error-text' },
      x.leak_check === 'passed' ? t('通过') : String(x.leak_check))),
    h('ul', { class: 'list-plain' }, x.files.map((f) => h('li', null,
      h('a', { href: ep(`/exports/${encodeURIComponent(x.id)}/${encodeURIComponent(f.name)}`), download: f.name }, f.name),
      h('span', { class: 'muted small' }, t(' · {n} 字节 · sha256 {sha}', { n: f.bytes, sha: short(f.sha256) })))))) : null;
  fill(box, section(t('导出清单'), [form, result]));
}

// -- 证据 ---------------------------------------------------------------------------------------
async function openPv(pvId) {
  S.pvId = pvId;
  setTab('evidence');
  const res = await act(() => api(ep(`/pvs/${encodeURIComponent(pvId)}`)));
  if (!res || S.pvId !== pvId) return;
  Object.assign(S, { pv: res, source: res.source, sourceLine: Number(res.pv.line_start) || 1, radius: 12 });
  if (S.tab === 'evidence') renderTab();
}

function renderEvidence(panel) {
  if (!S.pvId) {
    fill(panel, h('p', { class: 'empty' }, t('在「清单」中点击一个条目，这里会显示它的证据。')));
    return;
  }
  if (!S.pv || S.pv.pv.pv_id !== S.pvId) {
    fill(panel, h('p', { class: 'empty' }, t('正在载入 {pv}…', { pv: S.pvId })));
    return;
  }
  const { pv, members } = S.pv;
  const fact = (label, ...value) => [h('dt', null, label), h('dd', null, value)];
  const facts = h('dl', { class: 'facts' },
    fact(t('分区'), PARTS[pv.partition] || pv.partition),
    fact(t('等级'), levelCell(pv)),
    fact(t('TOE 模块'), pv.module || '—'),
    fact('SFR', sfrTags(pv.sfr, Infinity)),
    fact(t('位置'), h('span', { class: 'mono' }, `${pv.path}:${pv.line_start}${pv.line_end !== pv.line_start ? `–${pv.line_end}` : ''}`)),
    fact(t('函数'), h('span', { class: 'mono' }, pv.function || '—')),
    fact(t('缺陷族'), pv.family || '—'),
    fact(t('引擎'), toolsText(pv.tools)),
    fact(t('状态'), STATUS[pv.status] || pv.status, pv.note ? h('span', { class: 'muted' }, ` — ${pv.note}`) : null));
  const status = selectEl(Object.entries(STATUS), pv.status, () => {}, { 'aria-label': t('状态') });
  const note = h('input', { type: 'text', value: pv.note || '', placeholder: t('备注（可选）'), 'aria-label': t('备注') });
  const dispose = h('form', { class: 'row', on: { submit: async (ev) => {
    ev.preventDefault();
    if (await saveStatus(pv.pv_id, status.value, note.value.trim())) renderTab();
  } } }, h('label', { class: 'field' }, t('处置'), status), h('label', { class: 'field spacer' }, t('备注'), note),
  h('button', { class: 'btn primary', type: 'submit' }, t('保存')));
  fill(panel,
    section(`${pv.pv_id} · ${pv.family || ''} ${pv.function || ''}`, [facts, dispose],
      button(t('‹ 回到清单'), () => setTab('list'), 'btn small ghost')),
    section(t('优先级构成'), whyList(pv)),
    treeFacts(S.pv.tree),
    section(t('AI 意见'), aiOpinion(pv)),
    section(t('成员发现（{n}）', { n: members.length }), membersTable(members)),
    section(t('源码'), sourcePanel()));
}

/** What the program read off the whole source tree about this entry's unit: is the file built at all, which
 *  #if arms enclose it, how the macros they test are defined.  Computed, shown above what any model said, so
 *  a rationale can be checked against it.  Worded by the server (aireview/facts.py describe()). */
function treeFacts(tree) {
  if (!tree || !(tree.statement || (tree.outer || []).length || (tree.macros || []).length)) return null;
  const fact = (label, ...value) => [h('dt', null, label), h('dd', null, value)];
  const macro = (m) => h('div', null, h('code', null, m.name),
    h('ul', { class: 'small' }, m.definitions.map((d) => h('li', null,
      h('span', { class: 'faint' }, `${d.path}:${d.line} `), h('code', { class: 'quote' }, d.text),
      d.guard ? h('span', { class: 'muted' }, ' ', t('位于 {guard} 内', { guard: d.guard })) : null)),
    m.notes.map((n) => h('li', { class: 'muted' }, n))));
  return section(t('项目事实（程序算出，不是 AI 的意见）'), [
    h('dl', { class: 'facts' },
      tree.statement ? fact(t('构建'), tree.state === 'unreferenced' ? h('span', { class: 'pill lv-unrated' }, t('没有文件包含')) : null,
        ' ', h('span', { class: 'prose' }, tree.statement)) : null,
      (tree.outer || []).length ? fact(t('所在条件'), h('ul', { class: 'small' }, tree.outer.map((a) => h('li', null,
        h('span', { class: 'faint' }, t('第 {n} 行', { n: a.line }), ' '), h('code', { class: 'quote' }, a.text))))) : null,
      (tree.macros || []).length ? fact(t('相关宏'), tree.macros.map(macro),
        tree.macros_more ? h('p', { class: 'small muted' }, t('还有 {n} 个宏没有列出', { n: tree.macros_more })) : null) : null),
    h('p', { class: 'note' }, tree.note)]);
}

/** The AI's grounded verdict on an entry, or a way to ask for one.  Advice only: it never moves the entry. */
function aiOpinion(pv) {
  const ai = pv.ai;
  if (!ai) {
    const box = h('div', { class: 'row center' }, h('span', { class: 'muted' }, t('还没有经过接地校验的 AI 意见。')));
    box.appendChild(button(t('让 AI 核实这一条'), () => planReview({ targets: [pv.pv_id], depth: 'quick', model: S.reviewModel }, box), 'btn small'));
    return box;
  }
  const line = Number(ai.decisive_line) || 0;
  const fact = (label, ...value) => [h('dt', null, label), h('dd', null, value)];
  if (ai.opposed) {
    // Opposite verdicts: no model speaks for the entry, so none of them gets the headline -- the latest
    // answer with the highest confidence is not the better argued one.
    return [
      h('dl', { class: 'facts' }, fact(t('判断'), h('span', { class: 'pill lv-unrated' }, t('各模型结论相反')),
        h('span', { class: 'muted' }, ' ', t('没有哪一个模型的结论代表这一条；置信度是各模型自己报的，不同模型之间不能比较。'))),
        ai.lens ? fact(t('来源'), button(t('看提示词'), () => showAgent(ai.lens, pv.pv_id), 'btn small ghost')) : null),
      modelVerdicts(ai, (n) => loadSource(n)),
      h('p', { class: 'note' }, t('AI 意见只是建议：条目仍在清单中，处置由评估员决定。')),
    ];
  }
  return [
    h('dl', { class: 'facts' },
      fact(t('判断'), verdictChip(ai.verdict), h('span', { class: 'muted' }, t(' 置信度 {n}', { n: ai.confidence }))),
      fact(t('决定行'), line ? button(String(line), () => loadSource(line), 'btn small ghost', { title: t('在源码中定位') }) : '—',
        ai.evidence_quote ? h('code', { class: 'quote' }, ai.evidence_quote) : null),
      fact(t('理由'), h('span', { class: 'prose' }, ai.rationale || '—')),
      ai.exploit_note ? fact(t('可利用性'), h('span', { class: 'prose' }, ai.exploit_note)) : null,
      ai.level_suggestion ? fact(t('建议等级'), levelChip(ai.level_suggestion)) : null,
      fact(t('来源'), h('span', { class: 'muted' }, t('{lens} 透镜 v{version} · {model} · {job} · {at}', { lens: ai.lens, version: ai.lens_version, model: ai.model, job: ai.job, at: fmtTime(ai.at) })),
        ai.lens ? button(t('看提示词'), () => showAgent(ai.lens, pv.pv_id), 'btn small ghost') : null)),
    modelVerdicts(ai, (n) => loadSource(n)),
    h('p', { class: 'note' }, t('AI 意见只是建议：条目仍在清单中，处置由评估员决定。')),
  ];
}

/** Every model's own latest verdict on an entry, when more than one model judged it -- the entry shows the
 *  latest, and a second model's answer must not quietly replace the first's. */
function modelVerdicts(ai, goto) {
  const views = ai.models || [];
  if (views.length < 2) return null;
  return h('div', { class: ai.opposed ? 'error-box' : 'note' },
    h('p', null, ai.opposed ? t('各模型结论相反：这一条要由评估员判断。') : t('各模型结论不同；上面显示的是最近一次的结论。')),
    h('table', { class: 'grid small' },
      h('thead', null, h('tr', null, [t('模型'), t('判断'), t('置信度'), t('决定行'), t('理由'), t('来源')].map((c) => h('th', null, c)))),
      h('tbody', null, views.map((v) => h('tr', null,
        h('td', null, h('code', null, v.model || '?')),
        h('td', null, verdictChip(v.verdict)),
        h('td', null, v.confidence == null ? '—' : String(v.confidence)),
        h('td', null, v.decisive_line ? button(String(v.decisive_line), () => goto(Number(v.decisive_line)), 'btn small ghost') : '—',
          v.evidence_quote ? h('code', { class: 'quote' }, v.evidence_quote) : null),
        h('td', { class: 'prose' }, v.summary_zh || v.rationale || '—',
          v.summary_zh && v.rationale ? h('details', null, h('summary', { class: 'small' }, t('完整理由')), h('p', { class: 'small' }, v.rationale)) : null,
          v.exploit_note ? h('p', { class: 'small' }, h('span', { class: 'muted' }, t('可利用性：')), v.exploit_note) : null),
        h('td', { class: 'faint' }, `${v.job || ''} · ${fmtTime(v.at)}`))))));
}

/** Ask the server for a review plan, show it where the button was, start only on a second click. */
async function planReview(args, box) {
  const res = await act(() => post(ep('/review/plan'), args));
  if (!res) return;
  const plan = res.plan;
  if (!plan.targets) {
    fill(box, h('span', { class: 'muted' }, t('没有需要审查的单元（{why}）。', { why: Object.entries(plan.skipped).map(([k, n]) => `${k} ${n}`).join(t('；')) || t('范围为空') })));
    return;
  }
  const max = plan.max_minutes || 240;
  const minutes = h('input', { type: 'number', min: '1', max: String(max), value: String(plan.budget_minutes), class: 'small num-input', 'aria-label': t('GPU 额度（分钟）') });
  // Longer than one run may take: say so, and that the next run of the same review carries on.
  const runs = plan.needed_minutes > max ? Math.ceil(plan.needed_minutes / max) : 1;
  const start = button(t('开始审查'), async () => {
    start.disabled = true;
    const out = await act(() => post(ep('/review/start'), { ...args, budget_minutes: Number(minutes.value) }));
    if (!out) { start.disabled = false; return; }
    upsertJob(out.job);
    fill(box, h('span', { class: 'muted' }, t('已开始 {id}；结果会出现在时间线和清单里。', { id: out.job.id })));
  }, 'btn small primary');
  fill(box,
    h('span', null, t('核实 {t1} 条、查看 {t2} 个单元；约 {time} GPU', { t1: plan.counts.T1, t2: plan.counts.T2, time: fmtElapsed(plan.estimate_seconds) })),
    plan.model ? h('span', { class: 'small muted' }, t('模型 {model}', { model: plan.model })) : null,
    h('span', { class: 'faint small' }, estimateText(plan.basis)),
    runs > 1 ? h('span', { class: 'small' }, t('超过单次上限 {max} 分钟，要分约 {runs} 次跑完：再开一次同样的审查会接着做，做过的不重做。', { max, runs })) : null,
    h('label', { class: 'row center small' }, t('GPU 额度'), minutes, t('分钟')), start);
}

/** The plan's estimate is labelled by lens_job in Chinese; say it in the page's language. */
function estimateText(basis) {
  const text = basis || '';
  let head = null;
  let m = /最近 (\d+) 次审查平均 (\d+) 秒/.exec(text);
  if (m) head = t('估算：本评估最近 {n} 次审查平均 {s} 秒/次', { n: m[1], s: m[2] });
  m = /按实测 (\d+) token\/s 读入、每次回答约 (\d+) 秒/.exec(text);
  if (m) head = t('估算：按实测 {rate} token/s 读入、每次回答约 {s} 秒', { rate: m[1], s: m[2] });
  if (head === null) return basis;
  m = /核实按最近 (\d+) 次核实平均 (\d+) 秒/.exec(text);
  if (m) head += t('，核实按最近 {n} 次核实平均 {s} 秒/次', { n: m[1], s: m[2] });
  m = /初看按最近 (\d+) 次初看平均 (\d+) 秒/.exec(text);
  if (m) head += t('，初看按最近 {n} 次初看平均 {s} 秒/次', { n: m[1], s: m[2] });
  m = /另留 (\d+) 次 AI 发现的二次复核（(\d+) 秒/.exec(text);
  if (m) head += t('；另留 {n} 次 AI 发现的二次复核（{s} 秒/次）', { n: m[1], s: m[2] });
  m = /；(\S+) 在本评估还没有足够的实测/.exec(text);
  if (m) head += t('；{model} 在本评估还没有足够的实测，按其他模型的耗时估', { model: m[1] });
  return head;
}

function whyList(pv) {
  const parts = Object.entries(pv.priority_why || {});
  return h('dl', { class: 'why' },
    parts.map(([key, n]) => [h('dt', null, WHY[key] || key), h('dd', { class: n ? null : 'zero' }, `+${n}`)]),
    h('dt', { class: 'total' }, t('优先级')), h('dd', { class: 'total' }, pv.priority));
}

function membersTable(members) {
  const cols = ['引擎', '规则', '行', '等级', '原始严重度', 'CWE', '消息', '上下文'];
  return h('div', { class: 'table-wrap' }, h('table', { class: 'grid' },
    h('thead', null, h('tr', null, cols.map((c) => h('th', { scope: 'col' }, t(c))))),
    h('tbody', null, members.map((m) => {
      const line = parseInt(m.line, 10) || 0;
      return h('tr', null,
        h('td', { class: 'nowrap' }, m.tool),
        h('td', { class: 'cell-id' }, m.rule_id),
        h('td', { class: 'nowrap' }, line
          ? button(`${m.line}${m.column ? `:${m.column}` : ''}`, () => loadSource(line), 'btn small ghost', { title: t('在源码中定位') })
          : m.line),
        h('td', null, m.review_level ? levelChip(m.review_level) : '—'),
        h('td', { class: 'nowrap' }, m.original_severity || '—'),
        h('td', { class: 'nowrap' }, m.cwe || '—'),
        h('td', { class: 'cell-msg' }, m.message),
        h('td', { class: 'small muted' }, m.evidence_context || '—'));
    }))));
}

function sourcePanel() {
  const radius = selectEl([6, 12, 20, 40].map((n) => [String(n), t('上下 {n} 行', { n })]), String(S.radius),
    (v) => { S.radius = Number(v); loadSource(S.sourceLine); }, { class: 'small', 'aria-label': t('显示范围') });
  S.srcEl = h('div');
  drawSource();
  return [h('div', { class: 'row center' }, h('span', { class: 'mono' }, S.source ? S.source.path : S.pv.pv.path),
    h('span', { class: 'spacer' }), radius), S.srcEl];
}

function drawSource() {
  const src = S.source;
  if (!S.srcEl || !src) return;
  const marks = new Set(S.pv.members.map((m) => parseInt(m.line, 10)));
  const box = h('div', { class: 'source', tabindex: 0, 'aria-label': t('源码 {path}', { path: src.path }) }, h('table', null, h('tbody', null,
    src.lines.map((l) => h('tr', { class: l.marked || marks.has(l.n) ? 'marked' : null, 'data-n': l.n },
      h('td', { class: 'src-n' }, l.n), h('td', null, l.text))))));
  fill(S.srcEl, src.lines.length ? box : h('p', { class: 'empty' }, t('这个文件在该范围内没有内容。')));
  requestAnimationFrame(() => {
    const row = box.querySelector(`tr[data-n="${Number(S.sourceLine)}"]`);
    if (row) box.scrollTop = Math.max(0, row.offsetTop - box.clientHeight / 3);
  });
}

async function loadSource(line) {
  const pv = S.pv;
  const q = new URLSearchParams({ path: pv.pv.path, line: String(line), radius: String(S.radius) });
  const res = await act(() => api(ep(`/source?${q}`)));
  if (!res || S.pv !== pv) return;
  Object.assign(S, { source: res, sourceLine: line });
  drawSource();
}

// -- 档案 ---------------------------------------------------------------------------------------
async function pinModel() {
  const out = await act(() => post(ep('/pin_model')));
  if (!out) return;
  toast(t('已钉住 {host}:{port}（{model}）', { host: out.model_pin.host, port: out.model_pin.port, model: out.model_pin.model }), 'info');
  loadEval();
}

function renderProfile(panel) {
  const p = S.ev.profile;
  if (S.tomlSha !== p.sha256 && !S.tomlDirty) Object.assign(S, { toml: p.text, tomlSha: p.sha256 });
  const builtins = S.app ? S.app.builtin_profiles : [];
  const builtin = selectEl(builtins.map((b) => [b, b]), builtins.includes(p.name) ? p.name : builtins[0], () => {},
    { 'aria-label': t('内置档案') });
  const by = h('input', { type: 'text', value: S.confirmBy, placeholder: t('确认人姓名'), 'aria-label': t('确认人'),
    on: { input: (ev) => { S.confirmBy = ev.target.value; } } });
  const confirm = p.status === 'confirmed'
    ? h('p', { class: 'ok-text' }, t('档案已确认。再改动会生成新的草稿版本，需要重新确认。'))
    : h('form', { class: 'row', on: { submit: (ev) => { ev.preventDefault(); confirmProfile(); } } },
      h('label', { class: 'field' }, t('确认人'), by),
      h('button', { class: 'btn primary', type: 'submit' }, t('确认档案')),
      h('span', { class: 'muted small' }, p.status === 'builtin' ? t('内置档案会先复制进本评估，再标为已确认。') : t('确认后按此档案重算分级和清单。')));
  const pin = S.ev.model_pin;
  const pinRow = h('div', { class: 'row center' }, h('span', { class: 'muted' }, t('模型主机')),
    pin ? h('span', { class: 'mono' }, `${pin.host}:${pin.port} · ${pin.model} · ${(pin.addresses || []).join(', ')}`)
      : h('span', { class: 'error-text' }, t('未钉住：对话和 AI 审查都不会发出请求')),
    button(pin ? t('重新钉住') : t('钉住本地模型主机'), pinModel, pin ? 'btn small ghost' : 'btn small primary'));
  const pub = S.ev.public_model || {};
  const pubRow = S.ev.evaluation.confidentiality === 'public' && pub.configured
    ? h('div', { class: 'row center' }, h('span', { class: 'muted' }, t('公开模型')),
      h('span', null, `${pub.model} @ ${pub.host}`, t('：'), pub.switched_on ? h('b', null, t('已允许')) : t('未允许'),
        h('span', { class: 'muted small' }, t('（只用于本评估的批量 AI 审查，逐次在计划里选择；对话始终走本地 GPU；外发并按量计费）'))),
      button(pub.switched_on ? t('关闭') : t('允许使用'), async () => {
        const out = await act(() => post(ep('/allow_public_model'), { allow: !pub.switched_on }));
        if (out) loadEval();
      }, pub.switched_on ? 'btn small ghost' : 'btn small'))
    : null;
  fill(panel,
    section(t('档案'), [
      pinRow,
      pubRow,
      h('p', null, h('b', null, p.name), ' ', h('span', { class: `badge ${p.status}` }, PROFILE_STATUS[p.status] || p.status),
        h('span', { class: 'muted small mono' }, `  sha256 ${short(p.sha256)}`)),
      h('div', { class: 'row' }, h('label', { class: 'field' }, t('内置档案'), builtin),
        button(t('使用内置档案'), () => useBuiltin(builtin.value))),
      confirm,
      h('p', { class: 'note' }, t('更换或确认档案后，如果已经跑过工具，清单会按新档案自动重建（见「任务」）。')),
    ]),
    h('div', { class: 'two-col' },
      section(t('SFR（{n}）', { n: p.sfr.length }), h('ul', { class: 'list-plain' },
        p.sfr.map((s) => h('li', null, h('span', { class: 'mono' }, s.id), s.title ? h('span', { class: 'muted' }, ` — ${s.title}`) : null)))),
      section(t('等级（{n}）', { n: p.levels.length }), h('ul', { class: 'list-plain' },
        [...p.levels].sort((a, b) => (b.rank || 0) - (a.rank || 0)).map((l) => h('li', null, levelChip(l.id),
          h('span', { class: 'muted small' }, t(' 秩 {n}', { n: l.rank })), l.description ? h('div', { class: 'small muted' }, l.description) : null))))),
    section(t('TOE 模块（{n}）', { n: p.toe_modules.length }), [
      h('ul', { class: 'list-plain' }, p.toe_modules.map((m) => h('li', null, h('b', null, m.id), ' ',
        h('span', { class: 'mono muted' }, (m.paths || []).join('  '))))),
      p.excludes.length ? h('h4', null, t('排除')) : null,
      p.excludes.length ? h('ul', { class: 'list-plain' }, p.excludes.map((x) => h('li', null,
        h('span', { class: 'mono' }, (x.paths || []).join('  ')), x.reason ? h('span', { class: 'muted' }, ` — ${x.reason}`) : null))) : null,
    ]),
    section(t('分级规则（{n}）', { n: p.grading_rules.length }), rulesTable(p.grading_rules)),
    section(t('上传 TOML'), tomlEditor()),
    section(t('从文档抽取档案'), documentsForm()));
}

function rulesTable(rules) {
  const match = (m) => Object.entries(m || {}).map(([k, v]) =>
    `${k} = ${Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v}`).join(t('；')) || t('（任意）');
  return h('div', { class: 'table-wrap' }, h('table', { class: 'grid' },
    h('thead', null, h('tr', null, ['匹配', '等级', '依据'].map((c) => h('th', { scope: 'col' }, t(c))))),
    h('tbody', null, rules.map((r) => h('tr', null,
      h('td', { class: 'mono' }, match(r.match)),
      h('td', null, levelChip(r.level)),
      h('td', { class: 'small' }, BASIS[r.basis] ? BASIS[r.basis][1] : r.basis))))));
}

function tomlEditor() {
  const area = h('textarea', { class: 'toml', spellcheck: 'false', 'aria-label': t('档案 TOML'), value: S.toml,
    on: { input: (ev) => { S.toml = ev.target.value; S.tomlDirty = true; } } });
  const file = h('input', { type: 'file', accept: '.toml,text/plain', 'aria-label': t('从文件载入 TOML'), on: { change: async (ev) => {
    const chosen = ev.target.files[0];
    if (!chosen) return;
    Object.assign(S, { toml: await chosen.text(), tomlDirty: true });
    area.value = S.toml;
  } } });
  const error = h('pre', { class: 'error-box', hidden: !S.tomlError }, S.tomlError);
  const save = async () => {
    try {
      const res = await post(ep('/profile'), { toml: area.value });
      Object.assign(S, { tomlError: '', tomlDirty: false });
      toast(t('已保存为档案草稿 {name}', { name: res.profile.name }), 'info');
      loadEval();
    } catch (e) {
      S.tomlError = e.message;
      fill(error, e.message);
      error.hidden = false;
    }
  };
  return [h('p', { class: 'muted small' }, t('下面是当前档案的 TOML。可以直接编辑，或从文件载入；保存时先校验，通过后成为下一版草稿。')),
    h('div', { class: 'row center' }, h('label', { class: 'field' }, t('从文件载入'), file)), area, error,
    h('div', { class: 'row center' }, button(t('校验并保存'), save, 'btn primary'),
      button(t('还原为当前档案'), () => { Object.assign(S, { toml: S.ev.profile.text, tomlDirty: false, tomlError: '' }); renderTab(); }, 'btn ghost'))];
}

async function useBuiltin(name) {
  const res = await act(() => post(ep('/profile'), { builtin: name }));
  if (!res) return;
  S.tomlDirty = false;
  toast(t('已使用内置档案 {name}', { name: res.profile.name }), 'info');
  loadEval();
}

async function confirmProfile() {
  if (!S.confirmBy.trim()) {
    toast(t('请先填写确认人姓名。'));
    return;
  }
  const res = await act(() => post(ep('/profile/confirm'), { by: S.confirmBy.trim() }));
  if (!res) return;
  toast(t('档案 {name} 已确认', { name: res.profile.name }), 'info');
  loadEval();
}

function documentsForm() {
  const file = h('input', { type: 'file', accept: '.pdf,.docx', 'aria-label': t('选择文档') });
  const role = selectEl(Object.entries(ROLES), 'security_target', () => {}, { 'aria-label': t('文档角色') });
  const upload = async () => {
    const chosen = file.files[0];
    if (!chosen) { toast(t('请先选择一个 .pdf 或 .docx 文件。')); return; }
    if (chosen.size > MAX_DOCUMENT) { toast(t('文件超过 64 MB 上限。')); return; }
    // Header values must be Latin-1; a non-ASCII name travels percent-encoded.
    const name = /^[\x20-\x7e]*$/.test(chosen.name) ? chosen.name : encodeURIComponent(chosen.name);
    const res = await act(() => api(ep('/documents'), { raw: chosen, headers: { 'X-Filename': name, 'X-Role': role.value } }));
    if (!res) return;
    S.docs.push(res.document);
    file.value = '';
    toast(t('已上传 {name}', { name: res.document.name }), 'info');
    renderTab();
  };
  const extract = async () => {
    try {
      const res = await post(ep('/extract'), {});
      S.extractJob = res.job.id;
      upsertJob(res.job);
      renderTab();
    } catch (e) {
      toast(e.status === 409 ? t('已有任务在运行，请等它结束或先停止。') : e.message);
    }
  };
  return [
    h('p', { class: 'muted small' }, t('上传 Security Target 和测试计划（pdf 或 docx，≤64 MB），再从中抽取一版档案草稿。')),
    h('div', { class: 'row' }, h('label', { class: 'field' }, t('文档'), file), h('label', { class: 'field' }, t('角色'), role),
      button(t('上传'), upload)),
    S.docs.length ? h('ul', { class: 'list-plain' }, S.docs.map((d) => h('li', null, d.name,
      h('span', { class: 'muted small' }, ` · ${ROLES[d.role] || d.role || ''} · sha256 ${short(d.sha256)}`)))) : null,
    h('div', { class: 'row center' }, button(t('从文档抽取档案'), extract, 'btn primary'),
      h('span', { class: 'muted small' }, t('在本地 GPU 上运行，可能需要数分钟；进度见「任务」。结果是一版草稿，逐项核对后再确认。'))),
    S.extractJob ? h('p', { class: 'note' }, t('抽取任务 {id} 已开始。', { id: S.extractJob }), button(t('查看任务'), () => setTab('tasks'), 'btn small ghost')) : null,
  ];
}

// -- 覆盖 ---------------------------------------------------------------------------------------
function renderCoverage(panel) {
  const tri = S.ev.triage;
  if (!tri) {
    fill(panel, noList(t('跑完工具后，这里显示分诊守恒：TOE 内的每个簇都落在主分区、未分级或低于阈值之一。')));
    return;
  }
  const sum = tri.partition_main + tri.partition_unmapped + tri.partition_below;
  const stat = (value, label) => h('div', { class: 'stat' }, h('div', { class: 'stat-value' }, value), h('div', { class: 'stat-label' }, label));
  const aiBox = h('div', null, h('p', { class: 'empty' }, t('正在载入覆盖情况…')));
  fill(panel,
    section(t('分诊守恒'), [
      h('p', { class: 'equation' }, t('TOE 内 '), h('b', null, tri.in_toe), t(' = 主分区 '), h('b', null, tri.partition_main),
        t(' + 未分级 '), h('b', null, tri.partition_unmapped), t(' + 低于阈值 '), h('b', null, tri.partition_below), '  ',
        sum === tri.in_toe ? h('span', { class: 'ok-text' }, t('✓ 守恒')) : h('span', { class: 'error-text' }, t('✗ 相差 {n}', { n: tri.in_toe - sum }))),
      h('p', { class: 'muted' }, t('另有 TOE 外 {outside} 个簇；共 {clusters} 个簇，来自 {findings} 条发现。', { outside: tri.outside_toe, clusters: tri.clusters, findings: tri.findings })),
      h('div', { class: 'stats' }, stat(tri.findings, t('发现')), stat(tri.clusters, t('簇')), stat(tri.in_toe, t('TOE 内')),
        stat(tri.outside_toe, t('TOE 外')), stat(tri.listed, t('列入清单')), stat(tri.kept, t('保持编号')), stat(tri.new, t('新增编号')),
        stat(tri.retired, t('退役编号'))),
    ]),
    section(t('开始 AI 审查'), reviewForm()),
    aiBox,
    section(t('版本对比（复评）'), diffForm()));
  loadCoverage(aiBox);
}

/** Compare this evaluation's list with another evaluation of an earlier version of the code. */
function diffForm() {
  const others = (S.app.evaluations || []).filter((e) => e.id !== S.id);
  if (!others.length) return h('p', { class: 'empty' }, t('没有其他评估可以对比。'));
  const pick = selectEl(others.map((e) => [e.id, `${e.name} · ${e.source}`]), others[0].id, () => {}, { 'aria-label': t('基准评估') });
  const out = h('div');
  const run = async (ev) => {
    ev.preventDefault();
    const res = await act(() => api(ep(`/diff?against=${encodeURIComponent(pick.value)}`)));
    if (!res) return;
    const d = res.diff;
    const matched = { fingerprint: '同一发现', anchor: '同一锚点', moved: '移动' };
    const how = Object.entries(d.counts.how).map(([k, n]) => `${matched[k] ? t(matched[k]) : k} ${n}`).join(t('，'));
    const table = (rows, cols, cells) => rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'grid' },
      h('thead', null, h('tr', null, cols.map((c) => h('th', { scope: 'col' }, t(c))))),
      h('tbody', null, rows.map((r) => h('tr', null, cells(r).map((c) => h('td', null, c))))))) : h('p', { class: 'empty' }, t('无'));
    fill(out,
      h('p', { class: 'equation' }, t('基准 {base} 条 → 本评估 {head} 条：保留 ', { base: d.base.listed, head: d.head.listed }), h('b', null, d.counts.kept),
        t('（{how}），新增 ', { how: how || '—' }), h('b', null, d.counts.new), t('，消失 '), h('b', null, d.counts.gone),
        t('；可沿用的处置 {n} 条', { n: d.counts.dispositions_to_reuse })),
      h('h4', null, t('新增（基准里没有）')), table(d.new, ['条目', '等级', '位置', '缺陷族'],
        (r) => [r.pv_id, levelChip(r.level), `${r.path}:${r.line_start}`, r.family]),
      h('h4', null, t('消失（修复、删除或无法辨认的移动）')), table(d.gone, ['基准条目', '等级', '位置', '缺陷族', '基准处置'],
        (r) => [r.pv_id, levelChip(r.level), `${r.path}:${r.line_start}`, r.family, STATUS[r.status] || r.status]),
      h('h4', null, t('保留且基准已处置')), table(d.kept.filter((r) => r.base_status && r.base_status !== 'open'),
        ['条目', '基准条目', '匹配', '基准处置', '备注'], (r) => [r.pv_id, r.base_pv_id, r.how, STATUS[r.base_status] || r.base_status, r.base_note]),
      d.kept.length + d.new.length + d.gone.length >= d.truncated_to ? h('p', { class: 'note' }, t('每类最多显示 {n} 条。', { n: d.truncated_to })) : null);
  };
  return [h('form', { class: 'toolbar filters', on: { submit: run } }, h('label', { class: 'field' }, t('基准评估（旧版本）'), pick),
    h('button', { class: 'btn', type: 'submit' }, t('对比'))), out];
}

async function loadCoverage(box) {
  const id = S.id;
  const res = await act(() => api(ep('/coverage')));
  if (!res || id !== S.id || !box.isConnected) return;
  const c = res.coverage;
  S.coverage = c;
  const stat = (value, label) => h('div', { class: 'stat' }, h('div', { class: 'stat-value' }, value), h('div', { class: 'stat-label' }, label));
  const verdicts = Object.entries(c.verdicts).map(([v, n]) => stat(n, VERDICT[v] || v));
  const matrix = c.sfr.length && c.modules.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'grid matrix' },
    h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'SFR'), c.modules.map((m) => h('th', { scope: 'col', class: 'num' }, m)))),
    h('tbody', null, c.sfr.map((sfr) => h('tr', null, h('th', { scope: 'row', title: sfr.title }, sfr.id),
      c.modules.map((m) => {
        const cell = c.matrix[sfr.id][m];
        const text = cell.listed || cell.looked ? `${cell.verified}/${cell.listed}${cell.looked ? t(' · 看 {n}', { n: cell.looked }) : ''}` : '—';
        return h('td', { class: `num${cell.listed && cell.verified === cell.listed ? ' ok-text' : ''}` }, text);
    })))))) : h('p', { class: 'empty' }, t('档案里没有 SFR 或 TOE 模块。'));
  const lenses = Object.entries(c.lenses);
  const lensTable = lenses.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'grid' },
    h('thead', null, h('tr', null, ['透镜', '请求', '已答', '失败', '未排上', '论断', '接地失败率', 'GPU 秒'].map((x) => h('th', { scope: 'col' }, t(x))))),
    h('tbody', null, lenses.map(([name, l]) => h('tr', null, h('td', { class: 'cell-id' }, name),
      [l.asked, l.answered, l.failed, l.unscheduled, l.claims].map((n) => h('td', { class: 'num' }, n)),
      h('td', { class: 'num' }, l.grounding_failure_rate === null ? '—' : `${Math.round(l.grounding_failure_rate * 100)}%`),
      h('td', { class: 'num' }, l.gpu_seconds)))))) : h('p', { class: 'empty' }, t('还没有 AI 审查。'));
  const unreviewed = Object.entries(c.unreviewed);
  const g = c.granted_seconds;
  fill(box,
    section(t('AI 审查'), [
      h('p', { class: 'equation' }, t('清单 '), h('b', null, c.listed), t(' 条，AI 已核实 '), h('b', null, c.verified),
        t(' 条；经二次复核进入清单的 AI 新发现 '), h('b', null, c.promoted), t(' 条')),
      h('div', { class: 'stats' }, verdicts),
      h('p', { class: 'muted' }, t('GPU 额度：已批准 {granted}，已用 {used}，剩余 {left}。', { granted: fmtElapsed(g.granted), used: fmtElapsed(g.used), left: fmtElapsed(g.left) })),
    ]),
    section(t('SFR × TOE 模块（已核实/清单条目 · 查看过的无告警单元）'), matrix),
    section(t('透镜与接地'), [lensTable, h('p', { class: 'note' }, t('接地失败：AI 引用的行号或原文不在它看到的代码里。这样的论断不会进入清单。'))]),
    section(t('没有审查到的单元'), unreviewed.length
      ? h('ul', { class: 'plain' }, unreviewed.map(([reason, n]) => h('li', null, `${reason}${t('：')}${n}`)))
      : h('p', { class: 'empty' }, t('没有：计划内的单元都已审查。'))));
}

function reviewForm() {
  const f = S.reviewForm;
  const p = S.ev.profile;
  const pub = S.ev.public_model;
  const box = h('div', { class: 'review-plan' });
  // The agents that read functions; '' lets the plan choose by SFR (the automatic review's way).
  const agentPick = selectEl([['', t('自动（按 SFR 选择）')]], '', (v) => { f.lens = v; }, { 'aria-label': t('审查 Agent') });
  loadLenses().then((data) => {
    if (!data || !agentPick.isConnected) return;
    const usable = data.lenses.filter((l) => l.contract === 'findings');
    add(agentPick, [...usable.filter((l) => l.custom), ...usable.filter((l) => !l.custom)].map((l) =>
      h('option', { value: l.id }, l.custom ? t('自定义：{title}', { title: l.title }) : `${l.title} (${l.id})`)));
    if (!usable.some((l) => l.id === f.lens)) f.lens = '';
    agentPick.value = f.lens || '';
  });
  const pick = (key, label, options) => h('label', { class: 'field' }, label,
    selectEl([['', t('全部')], ...options], f[key], (v) => { f[key] = v; }));
  const form = h('form', { class: 'toolbar filters', on: { submit: (ev) => {
    ev.preventDefault();
    const focus = Object.fromEntries(['sfr', 'module', 'partition'].filter((k) => f[k]).map((k) => [k, f[k]]));
    planReview({ focus, depth: f.depth, lens: f.lens || '', model: S.reviewModel, channel: pub && pub.allowed && f.channel === 'public' ? 'public' : 'local' }, box);
  } } },
  pick('sfr', 'SFR', (p.sfr || []).map((s) => [s.id, `${s.id} ${s.title || ''}`])),
  pick('module', t('TOE 模块'), (p.toe_modules || []).map((m) => [m.id, m.id])),
  pick('partition', t('分区'), [['main', PARTS.main], ['unmapped', PARTS.unmapped]]),
  h('label', { class: 'field' }, t('深度'), selectEl(Object.entries(DEPTH), f.depth, (v) => { f.depth = v; })),
  h('label', { class: 'field' }, t('审查 Agent'), agentPick),
  modelPicker(S.reviewModel, (v) => { S.reviewModel = v; }),
  pub && pub.allowed ? h('label', { class: 'field' }, t('模型'), selectEl([['local', t('本地 GPU（{model}）', { model: S.ev.agent.model || '' })],
    ['public', t('公开模型 {model}（外发到 {host}，按量计费）', { model: pub.model, host: pub.host })]], f.channel || 'local', (v) => { f.channel = v; })) : null,
  h('button', { class: 'btn', type: 'submit', disabled: !(S.ev.agent && S.ev.agent.available) }, t('生成计划')));
  return [form, box, h('p', { class: 'note' },
    S.ev.agent && S.ev.agent.available
      ? t('计划是确定性的：先列出要看的单元和估算的 GPU 时长，你点「开始审查」才会占用 GPU；对话优先，审查在对话空闲时进行。选了审查 Agent 时，由它代替自动选择的 agent 去看函数（「只核实清单条目」不看函数，用不到它）。')
      : (S.ev.agent && S.ev.agent.reason) || t('模型通道不可用。'))];
}

// -- 审查 Agent ---------------------------------------------------------------------------------
const CONTRACT = { findings: '看代码找缺陷', verdict: '核实一条候选（决定 AI 发现能否进清单）' };
// A new agent starts from this skeleton; the answer format and the data rule are appended by the program.
const BLANK_PROMPT = `# <What this agent focuses on>

You review one security-relevant function of embedded C. Report the defects of the kind below that the numbered lines prove. Most functions are correct, and saying so is a useful result.

## What to look for
- <the pattern>: <the decisive fact that makes it a defect>

## What is not a finding here
- Anything that needs unseen code to go wrong; style and naming.

## How to report
- Report only what the numbered lines prove. Copy the defect line verbatim from the numbered lines as the evidence quote.
- One finding per defect, at the line where the fault happens.
- An empty list is a valid and good answer.
`;

async function loadLenses(force = false) {
  if (S.lenses && !force) return S.lenses;
  const res = await act(() => api('api/lenses'));
  if (res) S.lenses = res;
  return S.lenses;
}

function renderAgents(panel) {
  if (S.lenses) { drawAgents(panel); return; }
  fill(panel, h('p', { class: 'empty' }, t('正在载入审查 agent…')));
  loadLenses().then(() => { if (S.tab === 'agents' && panel.isConnected) drawAgents(panel); });
}

function drawAgents(panel) {
  const data = S.lenses;
  if (!data) { fill(panel, h('p', { class: 'empty' }, t('审查 agent 载入失败。'))); return; }
  const all = data.lenses;
  if (!all.some((l) => l.id === S.agentSel)) S.agentSel = (all.find((l) => l.id === 'memory') || all[0]).id;
  const lens = all.find((l) => l.id === S.agentSel);
  const row = (l) => {
    const open = () => { S.agentSel = l.id; S.agentEdit = null; drawAgents(panel); };
    return h('tr', { class: `clickable${l.id === S.agentSel ? ' selected' : ''}`, tabindex: 0, on: { click: open, keydown: whenEnter(open) } },
      h('td', null, l.title), h('td', { class: 'cell-id' }, l.id),
      h('td', null, l.custom ? h('span', { class: 'chip custom' }, t('自定义')) : t('内置')),
      h('td', null, t(CONTRACT[l.contract] || l.contract)), h('td', { class: 'num' }, l.words));
  };
  const ordered = [...all.filter((l) => l.custom), ...all.filter((l) => !l.custom)];
  fill(panel,
    section(t('审查 Agent'), [
      h('p', { class: 'muted' }, t('AI 审查由一组 agent 完成：每个 agent 是一段发给模型的提示词（系统消息），一次只看一个函数或一条候选。内置 agent 只读；要侧重某一类问题，把一个内置 agent 复制成自定义 agent，再改它的提示词。')),
      h('p', { class: 'note' }, t('自定义 agent 只在「覆盖」页的「开始 AI 审查」里选中它时才用：上传后的自动审查不受影响；它找到的问题照样要经内置的核实 agent 二次复核才进清单；只被它看过的文件不会因此算作「已查」。自定义 agent 所有评估共用。')),
      h('div', { class: 'table-wrap' }, h('table', { class: 'grid' },
        h('thead', null, h('tr', null, ['名称', '标识', '类型', '用途', '词数'].map((x) => h('th', { scope: 'col' }, t(x))))),
        h('tbody', null, ordered.map(row)))),
      h('div', { class: 'row' }, button(t('新建自定义 agent'), () => startEdit(panel, null), 'btn'))]),
    S.agentEdit ? agentEditor(panel) : agentDetail(panel, lens));
}

function agentDetail(panel, lens) {
  const previewBox = h('div', { class: 'prompt-preview' });
  const fact = (label, value) => [h('dt', null, t(label)), h('dd', null, value)];
  const reviews = lens.contract === 'findings';
  return section(t('{title} 的提示词', { title: lens.title }), [
    h('div', { class: 'row' },
      reviews ? button(lens.custom ? t('编辑') : t('复制为自定义 agent'), () => startEdit(panel, lens), 'btn') : null,
      reviews && S.id ? button(t('用它审查本评估'), () => useAgent(lens.id), 'btn primary') : null,
      lens.custom ? button(t('删除'), () => deleteAgent(panel, lens), 'btn danger') : null),
    h('dl', { class: 'facts' },
      fact('标识', h('span', { class: 'mono' }, lens.id)), fact('版本', lens.version),
      fact('关键词（按函数名挑函数）', lens.symbols.join(', ') || '—'),
      fact('负责的工具告警缺陷族', lens.rule_families.join(', ') || '—'),
      lens.sfr_catalogue.length ? fact('服务的 SESIP 要求', lens.sfr_catalogue.join('; ')) : null,
      lens.requires ? fact('适用条件', lens.requires === 'attacker.physical' ? t('攻击者模型包含物理攻击时') : lens.requires) : null),
    reviews ? null : h('p', { class: 'note' }, t('核实 agent 决定 AI 的发现能否进入清单，不能替换，也不能复制成自定义 agent。')),
    h('h4', null, t('提示词正文（{n} 词）', { n: lens.words })),
    lens.id === 'sfr-generic' ? h('p', { class: 'note' }, t('{sfr_id} 和 {sfr_text} 在发送时换成 Security Target 里这条 SFR 的编号和原文。')) : null,
    h('pre', { class: 'prompt-text' }, lens.body),
    h('details', null, h('summary', null, t('程序附加在正文后面的部分（回答格式和不可信数据规则；同类 agent 都一样，不能修改）')),
      h('pre', { class: 'prompt-text' }, lens.appended)),
    h('h4', null, t('预览一次完整请求')),
    S.id ? previewForm(lens, previewBox) : h('p', { class: 'muted' }, t('打开一个评估后，可以预览发给模型的完整消息。')),
    previewBox]);
}

function previewForm(lens, box) {
  const verdict = lens.contract === 'verdict';
  const listId = `agent-choices-${lens.id}`;
  const input = h('input', { type: 'text', list: listId, spellcheck: 'false', class: 'wide-input', 'aria-label': t('预览的单元'),
    placeholder: verdict ? t('清单条目，例如 PV-0001（空着：优先级最高的一条）') : t('函数 path::name（空着：第一个函数）') });
  const choices = h('datalist', { id: listId });
  const go = async (ev) => {
    ev.preventDefault();
    const res = await act(() => post(ep(`/lenses/${encodeURIComponent(lens.id)}/preview`), { target: input.value.trim() }));
    if (!res) return;
    fill(choices, res.choices.map((c) => h('option', { value: c })));
    const tg = res.target;
    const where = verdict ? `${tg.key} · ${tg.path}:${tg.focus[0]}` : `${tg.path}::${tg.function}`;
    const sent = res.sent;
    fill(box,
      h('p', { class: 'muted small' }, t('单元 {where}，约 {n} token。这只是预览，没有发给模型。', { where, n: res.tokens })),
      sent && sent.older_version ? h('p', { class: 'small' }, t('{job}（{at}）用 {lens} {old} 审查过这个单元；提示词后来改成了 {now}，旧版本的原文没有保存。下面是现在会发出的请求。', { job: sent.job, at: fmtTime(sent.at), lens: lens.id, old: sent.older_version, now: lens.version })) : null,
      sent && !sent.older_version ? h('p', { class: sent.identical ? 'ok-text small' : 'small' }, sent.identical
        ? t('这个 agent 在 {at}（{job}，{model}）看过这个单元：下面就是当时发出的请求，逐字节一致。', { at: fmtTime(sent.at), job: sent.job, model: sent.model })
        : t('这个 agent 在 {at}（{job}）看过这个单元，但当时的请求和这份预览不完全一致（例如用的是另一条模型通道）。', { at: fmtTime(sent.at), job: sent.job })) : null,
      res.messages.map((m) => [h('h4', null, m.role === 'system' ? t('系统消息') : t('用户消息')), h('pre', { class: 'prompt-text' }, m.content)]),
      h('details', null, h('summary', null, t('回答必须符合的 JSON 结构')), h('pre', { class: 'prompt-text' }, JSON.stringify(res.schema, null, 2))));
  };
  const form = h('form', { class: 'toolbar', on: { submit: go } }, input, choices, h('button', { class: 'btn', type: 'submit' }, t('生成预览')));
  if (S.agentTarget) {
    input.value = S.agentTarget;
    S.agentTarget = '';
    go({ preventDefault() {} });
  }
  return form;
}

function startEdit(panel, lens) {
  const words = (list) => (list || []).join(', ');
  if (lens && lens.custom) {
    S.agentEdit = { id: lens.id, title: lens.title, body: lens.body, symbols: words(lens.symbols), rule_families: words(lens.rule_families) };
  } else if (lens) {
    S.agentEdit = { id: '', title: t('{title}（定制）', { title: lens.title }), body: lens.body, symbols: words(lens.symbols), rule_families: words(lens.rule_families) };
  } else {
    S.agentEdit = { id: '', title: '', body: BLANK_PROMPT, symbols: '', rule_families: '' };
  }
  drawAgents(panel);
}

function agentEditor(panel) {
  const d = S.agentEdit;
  const max = S.lenses.max_words;
  const count = h('span', { class: 'faint small' });
  const recount = () => {
    const n = d.body.trim() ? d.body.trim().split(/\s+/).length : 0;
    count.textContent = t('{n} / {max} 词', { n, max });
    count.classList.toggle('error-text', n > max);
  };
  const input = (key, attrs = {}) => h('input', { type: 'text', value: d[key], spellcheck: 'false', ...attrs, on: { input: (ev) => { d[key] = ev.target.value; } } });
  const body = h('textarea', { class: 'prompt-edit', rows: 22, spellcheck: 'false', value: d.body, 'aria-label': t('提示词正文'),
    on: { input: (ev) => { d.body = ev.target.value; recount(); } } });
  recount();
  const save = async (ev) => {
    ev.preventDefault();
    const res = await act(() => post('api/lenses', { id: d.id, title: d.title, body: d.body, symbols: d.symbols, rule_families: d.rule_families }));
    if (!res) return;
    S.agentEdit = null;
    S.agentSel = res.lens.id;
    await loadLenses(true);
    toast(t('已保存 {id}（版本 {version}）', { id: res.lens.id, version: res.lens.version }), 'info');
    drawAgents(panel);
  };
  return section(d.id ? t('编辑 {id}', { id: d.id }) : t('新建自定义 agent'), h('form', { class: 'agent-form', on: { submit: save } },
    h('label', { class: 'field' }, t('名称'), input('title', { maxlength: '120', required: true })),
    h('div', { class: 'field' }, h('span', { class: 'row center' }, t('提示词正文'), count), body),
    h('p', { class: 'note' }, t('写清楚要侧重找什么、什么不算问题、什么样的代码行才算证据。回答格式、行号原文核对和不可信数据规则由程序附加，不用写。中文、英文都可以（内置 agent 用英文）。改过的提示词是新版本：用它再审查同样的代码会重新看，不沿用旧答案。')),
    h('label', { class: 'field' }, t('关键词（逗号分隔；普通深度下，函数名包含这些词的函数交给它看）'), input('symbols')),
    h('label', { class: 'field' }, t('负责的工具告警缺陷族（逗号分隔；普通深度下，工具已在函数里报过这些缺陷族时它不再看，留给核实）'), input('rule_families')),
    h('div', { class: 'row' }, h('button', { class: 'btn primary', type: 'submit' }, t('保存')),
      button(t('取消'), () => { S.agentEdit = null; drawAgents(panel); }, 'btn ghost'))));
}

async function deleteAgent(panel, lens) {
  if (!window.confirm(t('删除自定义 agent {id}？用它做过的审查记录会保留。', { id: lens.id }))) return;
  const res = await act(() => post(`api/lenses/${encodeURIComponent(lens.id)}/delete`));
  if (!res) return;
  if (S.reviewForm.lens === lens.id) S.reviewForm.lens = '';
  S.agentSel = '';
  await loadLenses(true);
  drawAgents(panel);
}

/** Open 覆盖 with this agent chosen for the next review (every function, unless a depth that reads functions was chosen). */
function useAgent(id) {
  S.reviewForm.lens = id;
  if (S.reviewForm.depth === 'quick') S.reviewForm.depth = 'full';
  setTab('coverage');
}

/** 审查 Agent with this agent open; with a unit, its preview is built at once (from 证据: the entry shown). */
function showAgent(id, target = '') {
  S.agentSel = id;
  S.agentEdit = null;
  S.agentTarget = target;
  setTab('agents');
}

// -- 任务 ---------------------------------------------------------------------------------------
function renderTasks(panel) {
  const running = S.ev.jobs.some((j) => j.status === 'running');
  const boxes = TOOLS.map((tool) => h('label', { class: 'check' }, h('input', {
    type: 'checkbox', checked: S.tools.has(tool),
    on: { change: (ev) => { if (ev.target.checked) S.tools.add(tool); else S.tools.delete(tool); } },
  }), tool));
  S.runBtn = button(t('跑工具'), runTools, 'btn primary', { disabled: running });
  S.jobsEl = h('div');
  fill(panel,
    section(t('跑工具'), [
      h('p', { class: 'muted small' }, t('不勾选则跑全部可用工具。只用 CPU；结束后清单自动更新。')),
      h('div', { class: 'row center' }, boxes, h('span', { class: 'spacer' }), S.runBtn),
    ]),
    section(t('任务'), S.jobsEl),
    section(t('编译数据库（可选，CMake 项目）'), compileDbForm()));
  renderJobs();
}

/** Preview the exact CMake configure command; it runs only on the second click, inside the sandbox. */
function compileDbForm() {
  const generator = selectEl([['', t('默认')], ['Ninja', 'Ninja'], ['Unix Makefiles', 'Unix Makefiles']], '', () => {}, { 'aria-label': t('生成器') });
  const toolchain = h('input', { type: 'text', placeholder: t('源码树内的相对路径（可选）'), spellcheck: 'false', 'aria-label': t('工具链文件') });
  const defines = h('textarea', { rows: 3, placeholder: t('每行一个 NAME=VALUE，例如 TFM_PLATFORM=arm/mps2/an521'), spellcheck: 'false', 'aria-label': t('CMake 定义') });
  const out = h('div', { class: 'review-plan' });
  const preview = async (ev) => {
    ev.preventDefault();
    const defs = {};
    for (const line of defines.value.split('\n')) {
      const [name, ...rest] = line.split('=');
      if (name.trim()) defs[name.trim()] = rest.join('=').trim();
    }
    const res = await act(() => post(ep('/compile_db/propose'), { generator: generator.value, toolchain_file: toolchain.value.trim(), defines: defs }));
    if (!res) return;
    const p = res.proposal;
    const go = button(t('在沙箱里运行'), async () => {
      go.disabled = true;
      const started = await act(() => post(ep('/compile_db/run'), { number: p.number }));
      if (!started) { go.disabled = false; return; }
      upsertJob(started.job);
      fill(out, h('span', { class: 'muted' }, t('已开始 {id}：只配置不构建，结果见任务记录。', { id: started.job.id })));
    }, 'btn small primary');
    fill(out, h('pre', { class: 'agent-code' }, p.argv.join(' ')), go);
  };
  return [
    h('form', { class: 'toolbar filters', on: { submit: preview } },
      h('label', { class: 'field' }, t('生成器'), generator), h('label', { class: 'field' }, t('工具链文件'), toolchain),
      h('label', { class: 'field' }, t('CMake 定义'), defines), h('button', { class: 'btn', type: 'submit' }, t('预览命令'))),
    out,
    h('p', { class: 'note' }, t('运行在 bubblewrap 沙箱里：无网络，除本评估的构建目录外全部只读（源码树也只读），只做 CMake 配置、不编译。成功时生成新的构建上下文版本，下次跑工具即可按编译数据库分析。')),
  ];
}

async function runTools() {
  try {
    const res = await post(ep('/run_tools'), S.tools.size ? { tools: TOOLS.filter((t) => S.tools.has(t)) } : {});
    upsertJob(res.job);
    toast(t('任务 {id} 已开始', { id: res.job.id }), 'info');
  } catch (e) {
    toast(e.status === 409 ? t('已有任务在运行，请等它结束或先停止。') : e.message);
  }
}

async function stopJob(id) {
  const res = await act(() => post(ep(`/jobs/${encodeURIComponent(id)}/stop`), {}));
  if (res) upsertJob(res.job);
}

function renderJobs() {
  const box = S.jobsEl;
  if (!box || !S.ev) return;
  if (S.runBtn) S.runBtn.disabled = S.ev.jobs.some((j) => j.status === 'running');
  const num = (id) => Number(String(id).replace(/\D/g, '')) || 0;
  const jobs = [...S.ev.jobs].sort((a, b) => num(b.id) - num(a.id));
  if (!jobs.length) {
    fill(box, h('p', { class: 'empty' }, t('本次服务运行以来还没有任务。')));
    return;
  }
  const old = new Map([...box.querySelectorAll('.job')].map((el) => [el.dataset.job, el]));
  fill(box, jobs.map((j) => jobCard(j, old.get(j.id))));
}

function jobCard(j, previous) {
  const prevLog = previous && previous.querySelector('.progress');
  const follow = !prevLog || prevLog.scrollHeight - prevLog.scrollTop - prevLog.clientHeight < 24;
  const running = j.status === 'running';
  const log = h('pre', { class: 'progress', tabindex: 0, 'aria-label': t('任务 {id} 输出', { id: j.id }) },
    (j.progress || []).join('\n') || t('（暂无输出）'));
  const card = h('article', { class: 'job', 'data-job': j.id },
    h('div', { class: 'job-head' },
      h('span', { class: 'job-title' }, `${JOB_KIND[j.kind] || j.kind} ${j.id}`),
      h('span', { class: `st st-${JOB_STATUS[j.status] ? j.status : 'stopped'}` }, JOB_STATUS[j.status] || j.status),
      h('span', { class: 'job-meta' }, t('开始 {at} · 用时 ', { at: fmtTime(j.started_at) }),
        h('span', { 'data-started': running ? j.started_at : null }, fmtElapsed(j.elapsed_seconds)),
        j.exit_code !== null && j.exit_code !== undefined ? t(' · 退出码 {code}', { code: j.exit_code }) : '',
        j.call_id ? ` · ${j.call_id}` : ''),
      h('span', { class: 'spacer' }),
      running ? button(t('停止'), () => stopJob(j.id), 'btn small danger') : null),
    j.error ? h('pre', { class: 'error-box' }, j.error) : null,
    log);
  requestAnimationFrame(() => { log.scrollTop = follow ? log.scrollHeight : prevLog.scrollTop; });
  return card;
}

/** Running jobs count their time locally between server events. */
function tick() {
  for (const el of document.querySelectorAll('[data-started]')) {
    const started = Date.parse(el.dataset.started);
    if (!Number.isNaN(started)) el.textContent = fmtElapsed((Date.now() - started) / 1000);
  }
  for (const el of document.querySelectorAll('[data-expires]')) {
    el.textContent = expiresText(el.dataset.expires);
    if (Number(el.dataset.expires) <= Date.now() / 1000) {
      for (const b of el.parentElement.querySelectorAll('button')) b.disabled = true;
    }
  }
}

// -- start --------------------------------------------------------------------------------------
async function init() {
  await loadLang();
  localizeTables();
  localizeStatic();
  $('switch-eval').addEventListener('click', () => showPicker(false));
  $('tabs').addEventListener('click', (ev) => {
    const tab = ev.target.closest('[role="tab"]');
    if (tab) setTab(tab.dataset.tab);
  });
  $('tabs').addEventListener('keydown', tabKeys);
  $('composer').addEventListener('submit', say);
  $('composer-input').addEventListener('keydown', composerKeys);
  $('composer-input').addEventListener('input', typing);
  $('composer-stop').addEventListener('click', interrupt);
  setInterval(tick, 1000);
  showPicker(true);
}

init();
